// lib/estate.js — external estate scan.
//
// Given an organisation's domain (always taken from the requester's verified
// work email, never typed in freely), finds its public hostnames and runs the
// same TLS / post-quantum check as the quick check on each one.
//
//  1. Discovery: Certificate Transparency logs list every hostname that has
//     had a public TLS certificate. Two sources are queried in parallel:
//     crt.sh, and SSLMate's Cert Spotter API (only when CERTSPOTTER_API_KEY is
//     set). Their names are merged. If both fail, a list of common hostnames
//     (www, mail, vpn, portal...) is tried instead.
//  2. Names that no longer resolve in DNS are dropped (CT logs keep old names).
//  3. Up to MAX_HOSTS hosts are scanned in one parallel round, so the whole
//     scan fits inside one serverless call. Worst case is about 26 seconds
//     (crt.sh 8s + DNS 12s + one 6s TLS round), under Netlify's 30-second
//     function limit. Typical scans take a few seconds.
//  4. Mail servers (MX) are listed but not checked: outbound port 25 is
//     usually blocked from hosting networks, so their STARTTLS can't be
//     tested from here.
//  5. SSH: port 22 on each scanned host's public IP is checked for
//     post-quantum key exchange, in the same round as the TLS checks
//     (lib/ssh.js; banner and algorithm list only, no login).
//  6. Signing keys in DNS: DNSSEC algorithms and DKIM email-signing keys on
//     common selectors, looked up in parallel with discovery (lib/dnssig.js).
//  7. Who controls it: each scanned host's provider (CNAME chain and response
//     headers), plus the mail provider (MX), DNS provider (NS) and certificate
//     authorities, in the same round as the TLS checks (lib/providers.js).

const dnsp = require("dns").promises;
const scan = require("./scan");
const ssh = require("./ssh");
const dnssig = require("./dnssig");
const providers = require("./providers");

const MAX_HOSTS = 24;
const MAX_PARALLEL = 24;        // all hosts in one round of TLS checks
const MAX_CANDIDATES = 160;     // names checked in DNS (CT logs can list thousands)
const DNS_PARALLEL = 40;        // 160 / 40 = at most 4 rounds of 3s
const CT_TIMEOUT_MS = 8000;
const DNS_TIMEOUT_MS = 3000;

const FALLBACK_NAMES = ["", "www", "mail", "webmail", "owa", "autodiscover", "remote", "vpn", "portal",
  "login", "sso", "secure", "app", "api", "intranet", "extranet", "citrix", "gateway", "shop",
  "blog", "support", "help", "my", "admin", "dev", "staging", "test"];

// Second-level suffixes where the organisation's domain has three labels
// (firm.co.uk, camden.gov.uk). Not a full public-suffix list, but covers the
// UK and the main markets Diarka sells into.
const TWO_LEVEL_SUFFIXES = new Set([
  "co.uk", "org.uk", "gov.uk", "ac.uk", "ltd.uk", "plc.uk", "me.uk", "net.uk", "nhs.uk", "police.uk", "sch.uk", "mod.uk",
  "com.au", "net.au", "org.au", "gov.au", "edu.au", "co.nz", "org.nz", "govt.nz",
  "co.in", "net.in", "org.in", "gov.in", "ac.in", "com.sg", "gov.sg", "co.za", "org.za", "com.br", "co.jp", "co.ie",
]);

function orgDomain(host) {
  const p = String(host || "").toLowerCase().replace(/\.$/, "").split(".");
  if (p.length <= 2) return p.join(".");
  const last2 = p.slice(-2).join(".");
  return (TWO_LEVEL_SUFFIXES.has(last2) ? p.slice(-3) : p.slice(-2)).join(".");
}

const SSH_STAGE_TIMEOUT_MS = 8000;      // lookup (3s) + probe (4s), with margin
const SIGNING_TIMEOUT_MS = 9000;        // two DoH tries (4s each) alongside DKIM lookups (3s)
const IDENTIFY_TIMEOUT_MS = 7000;       // per host: CNAME chain (3s) alongside one HTTPS GET (5s)

// Short error name for the report. AbortSignal.timeout() rejects with a
// DOMException whose numeric .code is 23, so a numeric code is replaced by the
// error's name ("TimeoutError").
const errName = (e) => (e && typeof e.code === "string" && e.code) || (e && e.name) || "FAILED";

function withTimeout(promise, ms, code) {
  let t;
  return Promise.race([
    promise,
    new Promise((_, rej) => { t = setTimeout(() => rej(Object.assign(new Error(code), { code })), ms); }),
  ]).finally(() => clearTimeout(t));
}

// Run fn over items with at most `limit` in flight. Keeps input order.
async function mapLimit(items, limit, fn) {
  const out = new Array(items.length);
  let next = 0;
  const worker = async () => { while (next < items.length) { const i = next++; out[i] = await fn(items[i], i); } };
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return out;
}

// Adds a certificate name to the set if it belongs to the domain.
function addName(names, raw, domain) {
  let n = String(raw || "").trim().toLowerCase().replace(/\.$/, "");
  if (n.startsWith("*.")) n = n.slice(2);            // wildcard cert covers the parent name
  if (!n || n.includes("@")) return;                   // skip email-address SANs
  if (n !== domain && !n.endsWith("." + domain)) return;
  if (!scan.validHost(n)) return;
  names.add(n);
}

const UA = { "User-Agent": "DiarkaQuantum-PQC-Check/1.0" };

// Hostnames from crt.sh. Returns a de-duplicated array.
async function ctHostnames(domain, fetchImpl = fetch) {
  const url = "https://crt.sh/?q=" + encodeURIComponent("%." + domain) + "&output=json&exclude=expired";
  const r = await fetchImpl(url, { signal: AbortSignal.timeout(CT_TIMEOUT_MS), headers: UA });
  if (!r.ok) throw Object.assign(new Error("crt.sh returned " + r.status), { code: "CT_HTTP" });
  const rows = await r.json();
  const names = new Set();
  for (const row of Array.isArray(rows) ? rows : []) {
    for (const n of String(row.name_value || "").split(/\s+/)) addName(names, n, domain);
  }
  return [...names];
}

// Hostnames from SSLMate's Cert Spotter API (unexpired certificates only).
// Needs CERTSPOTTER_API_KEY: SSLMate allows unauthenticated use only for
// personal evaluation. Reads up to CS_MAX_PAGES pages inside the same time
// budget as crt.sh. Returns {names, partial}: if a page after the first one
// fails (timeout, HTTP error, bad JSON) or the page limit is reached, the names
// already collected are kept and `partial` says why, so the report can show
// that this source was cut short. A failure on the first page throws.
const CS_MAX_PAGES = 3;
async function certSpotterHostnames(domain, fetchImpl = fetch, apiKey = process.env.CERTSPOTTER_API_KEY) {
  if (!apiKey) throw Object.assign(new Error("Cert Spotter not configured"), { code: "CS_NO_KEY" });
  const deadline = AbortSignal.timeout(CT_TIMEOUT_MS);
  const names = new Set();
  let after = "", partial = null;
  for (let page = 0; ; page++) {
    if (page >= CS_MAX_PAGES) { partial = "CS_PAGE_LIMIT"; break; }
    const url = "https://api.certspotter.com/v1/issuances?domain=" + encodeURIComponent(domain) +
      "&include_subdomains=true&expand=dns_names" + (after ? "&after=" + encodeURIComponent(after) : "");
    let rows;
    try {
      const r = await fetchImpl(url, { signal: deadline, headers: { ...UA, Authorization: "Bearer " + apiKey } });
      if (!r.ok) throw Object.assign(new Error("Cert Spotter returned " + r.status), { code: "CS_HTTP" });
      rows = await r.json();
      if (!Array.isArray(rows)) throw Object.assign(new Error("Unexpected Cert Spotter response"), { code: "CS_BAD_JSON" });
    } catch (e) {
      if (page === 0) throw e;                           // nothing collected: the source failed
      partial = errName(e);                              // keep what we have, but say so
      break;
    }
    if (!rows.length) break;                             // past the last page: complete
    for (const row of rows) for (const n of row.dns_names || []) addName(names, n, domain);
    after = rows[rows.length - 1].id;
    if (!after) break;
  }
  return { names: [...names], partial };
}

// Both sources in parallel; names merged. Throws only if both fail.
// A source cut short after its first page counts as answered, and is also
// listed in errors as "PARTIAL_<reason>".
async function discoverHostnames(domain, fetchImpl = fetch) {
  const [a, b] = await Promise.allSettled([ctHostnames(domain, fetchImpl), certSpotterHostnames(domain, fetchImpl)]);
  const sources = [], errors = {};
  if (a.status === "fulfilled") sources.push("crt.sh"); else errors["crt.sh"] = errName(a.reason);
  if (b.status === "fulfilled") {
    sources.push("certspotter");
    if (b.value.partial) errors.certspotter = "PARTIAL_" + b.value.partial;
  } else errors.certspotter = errName(b.reason);
  if (!sources.length) throw Object.assign(new Error("All CT sources failed"), { code: "CT_FAILED", errors });
  const names = [...new Set([...(a.value || []), ...(b.status === "fulfilled" ? b.value.names : [])])];
  return { names, sources, errors };
}

// Order: apex, www, then shorter names first (usually the important ones).
function prioritise(domain, names) {
  const rank = (n) => (n === domain ? 0 : n === "www." + domain ? 1 : 2);
  return [...new Set(names)].sort((a, b) => rank(a) - rank(b) || a.split(".").length - b.split(".").length || a.localeCompare(b));
}

async function resolves(host, lookup) {
  try { const a = await withTimeout(lookup(host, { all: true }), DNS_TIMEOUT_MS, "DNS_TIMEOUT"); return a.length > 0; }
  catch { return false; }
}

const ISSUE_TEXT = {
  PQ_NO: "Classical key exchange only",
  PQ_UNKNOWN: "Post-quantum support not confirmed",
  TLS_OLD: "Deprecated TLS version",
  TLS_12: "TLS 1.2 (post-quantum needs TLS 1.3)",
  RSA_WEAK: "RSA key below 2048 bits",
  CERT_EXPIRED: "Certificate expired",
  CERT_SOON: "Certificate expires within 30 days",
  SSH_PQ_NO: "SSH: classical key exchange only",
  SSH_PQ_NOT_NIST: "SSH: post-quantum, but not the NIST standard (sntrup761)",
  SSH_SHA1_KEX: "SSH: SHA-1 key exchange still offered",
  SSH_SHA1_HOSTKEY: "SSH: SHA-1 host-key signatures still offered",
  SSH_V1: "SSH protocol version 1",
  DNSSEC_WEAK: "DNSSEC: deprecated algorithm (SHA-1 or older)",
  DKIM_RSA_WEAK: "DKIM: RSA key below 2048 bits",
};

function hostIssues(r, now) {
  const issues = [];
  if (r.pqcKeyExchange === false) issues.push("PQ_NO");
  if (r.pqcKeyExchange == null) issues.push("PQ_UNKNOWN");
  if (/^TLSv1(\.0|\.1)?$/.test(r.tlsVersion || "")) issues.push("TLS_OLD");
  else if (r.tlsVersion === "TLSv1.2") issues.push("TLS_12");
  const c = r.cert || {};
  if (/^RSA/.test(c.keyType || "") && c.keySize && c.keySize < 2048) issues.push("RSA_WEAK");
  const exp = c.validToISO ? Date.parse(c.validToISO) : NaN;
  if (!isNaN(exp)) {
    if (exp < now) issues.push("CERT_EXPIRED");
    else if (exp - now < 30 * 86400000) issues.push("CERT_SOON");
  }
  return issues;
}

async function scanOne(host, inspectHost, now) {
  try {
    const r = await inspectHost(host);
    return {
      host, status: "ok",
      tlsVersion: r.tlsVersion || null,
      kx: (r.cipher && (r.cipher.kxFamily || r.cipher.name)) || null,
      pq: r.pqcKeyExchange,
      certKey: r.cert && r.cert.keyType ? r.cert.keyType + (r.cert.keySize ? "-" + r.cert.keySize : "") : null,
      issuer: (r.cert && r.cert.issuer) || null,
      certExpiry: (r.cert && r.cert.validToISO) || null,
      issues: hostIssues(r, now),
    };
  } catch (e) {
    if (e.code === "EPRIVATE") return { host, status: "private" };
    return { host, status: "no_https", reason: e.friendly ? e.message : "No secure connection on port 443" };
  }
}

async function runEstateScan(domain, deps = {}) {
  const d = {
    fetch: deps.fetch || fetch,
    lookup: deps.lookup || dnsp.lookup,
    resolveMx: deps.resolveMx || dnsp.resolveMx,
    resolveNs: deps.resolveNs || dnsp.resolveNs,
    identifyHost: deps.identifyHost || providers.identifyHost,
    inspectHost: deps.inspectHost || scan.inspectHost,
    scanSsh: deps.scanSsh || ssh.scanSsh,
    checkSigning: deps.checkSigning || dnssig.checkSigning,
    now: deps.now || Date.now,
  };
  const started = d.now();

  // Mail servers: looked up straight away, in parallel with discovery.
  const mxPromise = withTimeout(d.resolveMx(domain), DNS_TIMEOUT_MS, "DNS_TIMEOUT")
    .then(list => list.sort((a, b) => a.priority - b.priority).map(m => m.exchange.toLowerCase()))
    .catch(() => []);
  // Name servers, for the DNS provider.
  const nsPromise = withTimeout(d.resolveNs(domain), DNS_TIMEOUT_MS, "DNS_TIMEOUT").catch(() => []);
  // DNSSEC and DKIM: also independent of discovery.
  const signingPromise = withTimeout(Promise.resolve().then(() => d.checkSigning(domain)), SIGNING_TIMEOUT_MS, "SIGNING_TIMEOUT")
    .catch(() => ({ dnssec: { status: "unknown", algorithms: [], issues: [] }, dkim: { checked: 0, failed: 21, keys: [] } }));

  // 1. Discover
  // ctError keeps its original meaning (why crt.sh failed); ctErrors has the
  // detail per source. A missing Cert Spotter key isn't treated as an error.
  let source = "ct", ctError = null, ctErrors = null, ctSources = [], names;
  const keep = (errs) => { const o = { ...errs }; if (o.certspotter === "CS_NO_KEY") delete o.certspotter; return Object.keys(o).length ? o : null; };
  try {
    const found = await discoverHostnames(domain, d.fetch);
    names = found.names; ctSources = found.sources;
    ctErrors = keep(found.errors); ctError = found.errors["crt.sh"] || null;
  } catch (e) {
    source = "fallback"; names = [];
    ctErrors = keep(e.errors || {}); ctError = (e.errors && e.errors["crt.sh"]) || errName(e);
  }
  const candidates = prioritise(domain, [domain, "www." + domain, ...names,
    ...(source === "fallback" ? FALLBACK_NAMES.map(n => (n ? n + "." + domain : domain)) : [])]);

  // 2. Keep names that still exist in DNS
  const checked = candidates.slice(0, MAX_CANDIDATES);
  const alive = await mapLimit(checked, DNS_PARALLEL, async (h) => ((await resolves(h, d.lookup)) ? h : null));
  const live = alive.filter(Boolean);
  const toScan = live.slice(0, MAX_HOSTS);
  // Not scanned: live names over the host cap, plus names never DNS-checked
  // because the CT list was longer than MAX_CANDIDATES.
  const overCap = [...live.slice(MAX_HOSTS), ...candidates.slice(MAX_CANDIDATES)];

  // 3. Scan TLS + SSH + mail servers + signing keys + providers (in parallel)
  const now = d.now();
  const [hosts, mx, sshResult, signing, ns, idents] = await Promise.all([
    mapLimit(toScan, MAX_PARALLEL, (h) => scanOne(h, d.inspectHost, now)),
    mxPromise,
    // null = the SSH check itself failed, shown as "couldn't be checked", not as "no servers"
    withTimeout(Promise.resolve().then(() => d.scanSsh(toScan)), SSH_STAGE_TIMEOUT_MS).catch(() => null),
    signingPromise,
    nsPromise,
    // null per host = couldn't identify (timeout or error): shown as "not identified"
    mapLimit(toScan, MAX_PARALLEL, (h) => withTimeout(Promise.resolve().then(() => d.identifyHost(h)), IDENTIFY_TIMEOUT_MS, "ID_TIMEOUT").catch(() => null)),
  ]);
  hosts.forEach((h, i) => {
    const id = idents[i];
    h.provider = (id && id.provider) || null;
    h.kind = (id && id.kind) || null;
    h.providerEvidence = (id && id.evidence) || null;
    h.server = (id && id.server) || null;
  });
  const providerMap = providers.buildMap({ domain, hosts, mx, ns });

  // 4. Summarise
  const ok = hosts.filter(h => h.status === "ok");
  const has = (code) => ok.filter(h => h.issues.includes(code)).length;
  const sshServers = sshResult ? sshResult.servers : [];
  const summary = {
    discovered: candidates.length,
    live: live.length,
    scanned: toScan.length,
    https: ok.length,
    pqYes: ok.filter(h => h.pq === true).length,
    pqNo: has("PQ_NO"),
    pqUnknown: has("PQ_UNKNOWN"),
    tlsOld: has("TLS_OLD"),
    tls12: has("TLS_12"),
    rsaWeak: has("RSA_WEAK"),
    certExpired: has("CERT_EXPIRED"),
    certSoon: has("CERT_SOON"),
    noHttps: hosts.filter(h => h.status === "no_https").length,
    privateAddr: hosts.filter(h => h.status === "private").length,
    overCap: overCap.length,
    mailServers: mx.length,
    sshStatus: !sshResult ? "failed" : sshResult.lookupErrors ? "incomplete" : "done",
    sshServers: sshServers.length,
    sshPq: sshServers.filter(s => s.pq).length,
    sshPqNist: sshServers.filter(s => s.pq && !s.issues.includes("SSH_PQ_NOT_NIST")).length,
    sshClassical: sshServers.filter(s => s.issues.includes("SSH_PQ_NO")).length,
    sshSha1: sshServers.filter(s => s.issues.includes("SSH_SHA1_KEX") || s.issues.includes("SSH_SHA1_HOSTKEY")).length,
    sshV1: sshServers.filter(s => s.issues.includes("SSH_V1")).length,
    dnssec: signing.dnssec.status,
    dnssecWeak: signing.dnssec.issues.includes("DNSSEC_WEAK") ? 1 : 0,
    dkimFound: signing.dkim.keys.length,
    dkimIncomplete: signing.dkim.failed ? 1 : 0,
    dkimWeak: signing.dkim.keys.filter(k => k.issues.includes("DKIM_RSA_WEAK")).length,
    webProviders: providerMap.web.filter(g => g.provider).length,
    viaProvider: ok.filter(h => h.provider).length,
    pqViaProvider: ok.filter(h => h.provider && h.pq === true).length,
    mailProvider: providerMap.mail ? (providerMap.mail.provider || (providerMap.mail.self ? "self" : null)) : null,
    dnsProvider: providerMap.dns ? (providerMap.dns.provider || (providerMap.dns.self ? "self" : null)) : null,
  };

  return {
    domain, source, ctSources, ctError, ctErrors, summary,
    hosts, overCapSample: overCap.slice(0, 25), mx, ssh: sshServers, signing,
    providers: providerMap, coverage: providers.coverage(),
    durationMs: d.now() - started,
    limits: { maxHosts: MAX_HOSTS },
  };
}

module.exports = { errName, MAX_CANDIDATES, runEstateScan, orgDomain, ctHostnames, certSpotterHostnames, discoverHostnames, prioritise, hostIssues, mapLimit, ISSUE_TEXT, MAX_HOSTS };
