// lib/dnssig.js — signing keys published in DNS, for the estate scan.
//
// Two kinds of signature an organisation publishes in DNS:
//   - DNSSEC: the DNSKEY records that sign the domain's DNS answers. Read via
//     DNS-over-HTTPS (Cloudflare, then Google), because Node's resolver can't
//     ask for DNSKEY records.
//   - DKIM: the public keys that sign the organisation's outgoing email. A
//     DKIM key lives under a "selector" name that only the sender knows, so a
//     list of common selectors (Microsoft 365, Google, Zoho, Mailchimp...) is
//     tried. Keys under other selectors won't be found.
//
// Every DNSSEC and DKIM algorithm in use today is classical, which is
// expected: signatures are not a harvest-now-decrypt-later risk, and no
// post-quantum DNSSEC or DKIM algorithm is in general use yet. So this check
// reports the algorithms for the inventory and flags today's weaknesses
// (SHA-1 DNSSEC algorithms, RSA keys under 2048 bits).

const crypto = require("crypto");
const dnsp = require("dns").promises;

const DOH_URLS = [
  "https://cloudflare-dns.com/dns-query?type=DNSKEY&name=",
  "https://dns.google/resolve?type=DNSKEY&name=",
];
const DOH_TIMEOUT_MS = 4000;
const TXT_TIMEOUT_MS = 3000;

// IANA DNSSEC algorithm numbers.
const DNSSEC_ALGS = {
  1: "RSAMD5", 3: "DSA", 5: "RSASHA1", 6: "DSA-NSEC3-SHA1", 7: "RSASHA1-NSEC3-SHA1",
  8: "RSASHA256", 10: "RSASHA512", 12: "ECC-GOST", 13: "ECDSAP256SHA256",
  14: "ECDSAP384SHA384", 15: "ED25519", 16: "ED448",
};
const DNSSEC_WEAK = [1, 3, 5, 6, 7, 12];

const DKIM_SELECTORS = ["selector1", "selector2", "google", "default", "dkim", "mail", "k1", "k2", "k3",
  "s1", "s2", "zoho", "zmail", "mandrill", "mxvault", "smtp", "sig1", "fm1", "fm2", "protonmail", "pm"];

function withTimeout(promise, ms) {
  let t;
  return Promise.race([
    promise,
    new Promise((_, rej) => { t = setTimeout(() => rej(Object.assign(new Error("timeout"), { code: "TIMEOUT" })), ms); }),
  ]).finally(() => clearTimeout(t));
}

// DNSSEC. Returns {status, algorithms, issues}, where status is:
//   "signed"      DNSKEY records exist and the resolver validated the chain
//                 from the parent zone (the AD flag is set)
//   "unvalidated" DNSKEY records exist but the chain doesn't validate (no DS
//                 record at the parent, or a broken chain), so DNSSEC isn't
//                 protecting anything
//   "unsigned"    no DNSKEY records
//   "unknown"     no resolver gave a usable answer
// Both resolvers validate DNSSEC. A SERVFAIL from one moves on to the next.
async function checkDnssec(domain, fetchImpl = fetch) {
  for (const base of DOH_URLS) {
    let body;
    try {
      const r = await fetchImpl(base + encodeURIComponent(domain), {
        signal: AbortSignal.timeout(DOH_TIMEOUT_MS),
        headers: { Accept: "application/dns-json" },
      });
      if (!r.ok) continue;
      body = await r.json();
    } catch { continue; }
    if (!body || typeof body.Status !== "number") continue;
    if (body.Status !== 0) continue;                    // SERVFAIL, NXDOMAIN etc.: try the next resolver
    const nums = [...new Set((body.Answer || [])
      .filter(a => a.type === 48)
      .map(a => Number(String(a.data || "").trim().split(/\s+/)[2]))
      .filter(n => Number.isInteger(n)))].sort((a, b) => a - b);
    if (!nums.length) return { status: "unsigned", algorithms: [], issues: [] };
    return {
      status: body.AD === true ? "signed" : "unvalidated",
      algorithms: nums.map(n => DNSSEC_ALGS[n] || "Algorithm " + n),
      issues: nums.some(n => DNSSEC_WEAK.includes(n)) ? ["DNSSEC_WEAK"] : [],
    };
  }
  return { status: "unknown", algorithms: [], issues: [] };
}

// Parses one DKIM TXT record. Returns {keyType, keySize} or null.
function parseDkim(txt) {
  const tags = {};
  for (const part of String(txt).split(";")) {
    const i = part.indexOf("=");
    if (i > 0) tags[part.slice(0, i).trim().toLowerCase()] = part.slice(i + 1).replace(/\s+/g, "");
  }
  if (!("p" in tags) || (tags.v && tags.v !== "DKIM1")) return null;
  if (!tags.p) return { keyType: "revoked", keySize: null };
  const k = (tags.k || "rsa").toLowerCase();
  if (k === "ed25519") return { keyType: "Ed25519", keySize: null };
  if (k !== "rsa") return { keyType: k.slice(0, 20), keySize: null };
  const der = Buffer.from(tags.p, "base64");
  for (const type of ["spki", "pkcs1"]) {
    try {
      const key = crypto.createPublicKey({ key: der, format: "der", type });
      return { keyType: "RSA", keySize: key.asymmetricKeyDetails.modulusLength || null };
    } catch {}
  }
  return { keyType: "RSA", keySize: null };
}

// DKIM on common selectors. Returns {checked, failed, keys: [{selector, keyType, keySize, issues}]}.
// `failed` counts lookups that errored or timed out (rather than "no such
// name"), so the report can say the check was incomplete.
const NOT_FOUND = ["ENOTFOUND", "ENODATA", "NXDOMAIN", "ENONAME"];
async function checkDkim(domain, resolveTxt = dnsp.resolveTxt) {
  let failed = 0;
  const found = await Promise.all(DKIM_SELECTORS.map(async (sel) => {
    try {
      const recs = await withTimeout(resolveTxt(sel + "._domainkey." + domain), TXT_TIMEOUT_MS);
      for (const rec of recs) {
        const parsed = parseDkim(Array.isArray(rec) ? rec.join("") : rec);
        if (parsed && parsed.keyType !== "revoked") {
          const issues = parsed.keyType === "RSA" && parsed.keySize && parsed.keySize < 2048 ? ["DKIM_RSA_WEAK"] : [];
          return { selector: sel, ...parsed, issues };
        }
      }
    } catch (e) {
      if (!NOT_FOUND.includes(e && e.code)) failed++;
    }
    return null;
  }));
  return { checked: DKIM_SELECTORS.length, failed, keys: found.filter(Boolean) };
}

// Both checks in parallel. Never throws.
async function checkSigning(domain, deps = {}) {
  const [dnssec, dkim] = await Promise.all([
    checkDnssec(domain, deps.fetch || fetch).catch(() => ({ status: "unknown", algorithms: [], issues: [] })),
    checkDkim(domain, deps.resolveTxt || dnsp.resolveTxt).catch(() => ({ checked: 0, failed: DKIM_SELECTORS.length, keys: [] })),
  ]);
  return { dnssec, dkim };
}

module.exports = { checkSigning, checkDnssec, checkDkim, parseDkim, DKIM_SELECTORS, DNSSEC_ALGS };
