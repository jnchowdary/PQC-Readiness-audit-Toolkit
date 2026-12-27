// lib/providers.js — who controls each part of an organisation's public
// cryptography, for the estate scan's "who controls your quantum readiness"
// map.
//
// Everything here is passive and uses only what any visitor sees:
//   - Web endpoints: the DNS CNAME chain (names like *.cloudfront.net,
//     *.zendesk.com), a few published hosting addresses (GitHub Pages,
//     Netlify and Vercel give customers fixed IPs for apex domains), and the
//     response headers of one ordinary HTTPS GET to
//     "/" (headers like cf-ray, x-nf-request-id). The request goes only to
//     an address that lib/scan.js has already checked is public, redirects
//     aren't followed, and the body is never read.
//   - Mail: the MX host names.
//   - DNS: the NS host names.
//   - Certificates: the issuer already read by the TLS check.
//
// A provider we can't recognise is reported as "not identified", never
// guessed. The rule lists are deliberately short and only hold patterns that
// belong to one provider.

const https = require("https");
const net = require("net");
const dnsp = require("dns").promises;
const scan = require("./scan");

const HEADER_TIMEOUT_MS = 5000;
const CNAME_TIMEOUT_MS = 3000;
const MAX_CNAME_HOPS = 4;
const UA = "DiarkaQuantum-PQC-Check/1.0";

// ---------- rules ----------

// [pattern on a CNAME target, provider, kind]
const CNAME_RULES = [
  [/\.cdn\.cloudflare\.net$/, "Cloudflare", "cdn"],
  [/\.cloudfront\.net$/, "Amazon CloudFront", "cdn"],
  [/\.elb\.amazonaws\.com$/, "Amazon Web Services", "cloud"],
  [/\.amazonaws\.com$/, "Amazon Web Services", "cloud"],
  [/\.azurewebsites\.net$/, "Microsoft Azure", "cloud"],
  [/\.(azurefd|azureedge)\.net$/, "Microsoft Azure Front Door", "cdn"],
  [/\.(trafficmanager\.net|cloudapp\.azure\.com|cloudapp\.net)$/, "Microsoft Azure", "cloud"],
  [/\.(blob|web)\.core\.windows\.net$/, "Microsoft Azure", "cloud"],
  [/\.(outlook|office365)\.com$/, "Microsoft 365", "saas"],
  [/\.(edgekey|edgesuite|akamaiedge|akamaized)\.net$/, "Akamai", "cdn"],
  [/\.(fastly|fastlylb)\.net$/, "Fastly", "cdn"],
  [/\.(netlify\.app|netlify\.com|netlifyglobalcdn\.com)$/, "Netlify", "hosting"],
  [/\.(vercel-dns\.com|vercel\.app)$/, "Vercel", "hosting"],
  [/\.github\.io$/, "GitHub Pages", "hosting"],
  [/\.(herokuapp|herokudns)\.com$/, "Heroku", "hosting"],
  [/(^|\.)ghs\.googlehosted\.com$/, "Google", "hosting"],
  [/\.(appspot\.com|run\.app)$/, "Google Cloud", "cloud"],
  [/\.(wpengine|wpenginepowered)\.com$/, "WP Engine", "hosting"],
  [/\.kinsta\.cloud$/, "Kinsta", "hosting"],
  [/\.squarespace\.com$/, "Squarespace", "hosting"],
  [/\.wixdns\.net$/, "Wix", "hosting"],
  [/(^|\.)proxy-ssl\.webflow\.com$|\.webflow\.io$/, "Webflow", "hosting"],
  [/\.myshopify\.com$/, "Shopify", "saas"],
  [/\.(hubspot\.net|hs-sites\.com|hs-sites-eu1\.com)$/, "HubSpot", "saas"],
  [/\.zendesk\.com$/, "Zendesk", "saas"],
  [/\.(freshdesk|freshservice)\.com$/, "Freshworks", "saas"],
  [/\.statuspage\.io$/, "Atlassian Statuspage", "saas"],
  [/\.atlassian\.net$/, "Atlassian", "saas"],
  [/\.(okta|oktapreview)\.com$/, "Okta", "saas"],
  [/\.service-now\.com$/, "ServiceNow", "saas"],
  [/\.(force|salesforce|salesforce-sites)\.com$/, "Salesforce", "saas"],
  [/\.(b-cdn\.net|bunny\.net)$/, "Bunny", "cdn"],
  [/\.incapdns\.net$/, "Imperva", "cdn"],
  [/\.sucuri\.net$/, "Sucuri", "cdn"],
  [/\.mailgun\.org$/, "Mailgun", "saas"],
  [/\.sendgrid\.net$/, "SendGrid", "saas"],
];

// Fixed addresses that hosts publish for customers' apex domains. Checked
// before headers: GitHub Pages runs on Fastly's network, so its headers alone
// would say "Fastly" when GitHub Pages is who the customer deals with.
const ADDRESS_RULES = [
  [/^185\.199\.(108|109|110|111)\.153$/, "GitHub Pages", "hosting"],
  [/^2606:50c0:800[0-3]::153$/i, "GitHub Pages", "hosting"],
  [/^75\.2\.60\.5$/, "Netlify", "hosting"],
  [/^76\.76\.21\.21$/, "Vercel", "hosting"],
];

// Response headers (names lower-case, as Node gives them).
function headerProvider(h) {
  const server = String(h.server || "");
  const via = String(h.via || "");
  const has = (k) => h[k] != null;
  if (has("cf-ray") || /^cloudflare/i.test(server)) return ["Cloudflare", "cdn", has("cf-ray") ? "cf-ray header" : "server: " + server];
  if (has("x-nf-request-id") || /netlify/i.test(server)) return ["Netlify", "hosting", has("x-nf-request-id") ? "x-nf-request-id header" : "server: " + server];
  if (has("x-vercel-id") || /^vercel/i.test(server)) return ["Vercel", "hosting", has("x-vercel-id") ? "x-vercel-id header" : "server: " + server];
  if (has("x-amz-cf-id") || /cloudfront/i.test(via)) return ["Amazon CloudFront", "cdn", has("x-amz-cf-id") ? "x-amz-cf-id header" : "via: " + via];
  if (/^AmazonS3/i.test(server)) return ["Amazon Web Services", "cloud", "server: " + server];
  if (/^awselb/i.test(server)) return ["Amazon Web Services", "cloud", "server: " + server];
  if (has("x-azure-ref")) return ["Microsoft Azure Front Door", "cdn", "x-azure-ref header"];
  if (has("x-msedge-ref")) return ["Microsoft Azure", "cdn", "x-msedge-ref header"];
  if (/^Microsoft-Azure-Application-Gateway/i.test(server)) return ["Microsoft Azure", "cloud", "server: " + server];
  if (/AkamaiGHost|AkamaiNetStorage/i.test(server)) return ["Akamai", "cdn", "server: " + server];
  if (has("x-fastly-request-id") || /fastly/i.test(server) || (/^cache-/.test(String(h["x-served-by"] || "")) && /varnish/i.test(via)))
    return ["Fastly", "cdn", has("x-fastly-request-id") ? "x-fastly-request-id header" : "x-served-by header"];
  if (has("x-github-request-id") || /^GitHub\.com$/i.test(server)) return ["GitHub Pages", "hosting", has("x-github-request-id") ? "x-github-request-id header" : "server: " + server];
  if (/^(gws|ESF|Google Frontend|sffe)$/i.test(server) || has("x-goog-generation")) return ["Google", "cloud", "server: " + (server || "Google")];
  if (has("x-wix-request-id")) return ["Wix", "hosting", "x-wix-request-id header"];
  if (/^Squarespace/i.test(server)) return ["Squarespace", "hosting", "server: " + server];
  if (has("x-shopify-stage") || has("x-shopid")) return ["Shopify", "saas", "Shopify header"];
  if (has("x-kinsta-cache")) return ["Kinsta", "hosting", "x-kinsta-cache header"];
  if (has("wpe-backend") || /WP Engine/i.test(String(h["x-powered-by"] || ""))) return ["WP Engine", "hosting", "WP Engine header"];
  if (has("x-sucuri-id")) return ["Sucuri", "cdn", "x-sucuri-id header"];
  if (has("x-iinfo") || /Incapsula|Imperva/i.test(String(h["x-cdn"] || ""))) return ["Imperva", "cdn", "Imperva header"];
  if (/^BunnyCDN/i.test(server)) return ["Bunny", "cdn", "server: " + server];
  return null;
}

// [pattern on an MX host, provider]
const MX_RULES = [
  [/\.mail\.protection\.outlook\.com$/, "Microsoft 365"],
  [/(^|\.)(google|googlemail)\.com$/, "Google Workspace"],
  [/(^|\.)zoho\.(eu|com|in|com\.au|jp|com\.cn)$/, "Zoho Mail"],
  [/\.pphosted\.com$/, "Proofpoint"],
  [/\.mimecast\.(com|co\.za)$/, "Mimecast"],
  [/\.messagelabs\.com$/, "Broadcom Email Security.cloud"],
  [/\.barracudanetworks\.com$/, "Barracuda"],
  [/\.iphmx\.com$/, "Cisco Secure Email"],
  [/\.sophos\.com$/, "Sophos Email"],
  [/\.trendmicro\.(com|eu)$/, "Trend Micro Email Security"],
  [/\.hornetsecurity\.com$/, "Hornetsecurity"],
  [/\.mailcontrol\.com$/, "Forcepoint"],
  [/\.fireeyecloud\.com$/, "Trellix"],
  [/(^|\.)ionos\.(co\.uk|de|com|es|fr|it)$/, "IONOS"],
  [/\.secureserver\.net$/, "GoDaddy"],
  [/\.protonmail\.ch$/, "Proton Mail"],
  [/\.icloud\.com$/, "Apple iCloud Mail"],
  [/\.messagingengine\.com$/, "Fastmail"],
  [/\.emailsrvr\.com$/, "Rackspace Email"],
  [/\.amazonaws\.com$/, "Amazon SES"],
  [/\.mailgun\.org$/, "Mailgun"],
  [/(^|\.)mx\.cloudflare\.net$/, "Cloudflare Email Routing"],
];

// [pattern on an NS host, provider]
const NS_RULES = [
  [/\.ns\.cloudflare\.com$/, "Cloudflare"],
  [/\.awsdns-\d+\./, "Amazon Route 53"],
  [/\.azure-dns\./, "Microsoft Azure DNS"],
  [/\.googledomains\.com$/, "Google Cloud DNS"],
  [/\.domaincontrol\.com$/, "GoDaddy"],
  [/\.ui-dns\.(com|de|org|biz)$/, "IONOS"],
  [/\.registrar-servers\.com$/, "Namecheap"],
  [/\.nsone\.net$/, "NS1"],
  [/\.akam\.net$/, "Akamai"],
  [/\.ultradns\.(com|net|org|biz|info)$/, "UltraDNS"],
  [/\.dnsmadeeasy\.com$/, "DNS Made Easy"],
  [/\.digitalocean\.com$/, "DigitalOcean"],
  [/\.linode\.com$/, "Akamai (Linode)"],
  [/\.hetzner\.(com|de)$/, "Hetzner"],
  [/\.ovh\.net$/, "OVHcloud"],
  [/\.gandi\.net$/, "Gandi"],
  [/\.dynect\.net$/, "Oracle Dyn"],
  [/\.worldnic\.com$/, "Network Solutions"],
  [/\.wixdns\.net$/, "Wix"],
  [/\.squarespacedns\.com$/, "Squarespace"],
  [/\.123-reg\.co\.uk$/, "123 Reg"],
  [/\.name-services\.com$/, "Enom"],
  [/(^|\.)he\.net$/, "Hurricane Electric"],
  [/\.vercel-dns\.com$/, "Vercel"],
];

// Mail providers Diarka has tested by hand from a network where port 25 is
// open. Applied only when every MX host is one of the tested names, so a
// result is never stretched to servers that weren't tested. Update when
// retested.
const MAIL_TESTS = [
  {
    provider: "Zoho Mail",
    hosts: ["mx.zoho.eu", "mx2.zoho.eu", "mx3.zoho.eu"],
    date: "2026-12-06",
    pq: false,
    detail: "refused hybrid ML-KEM (X25519MLKEM768) over STARTTLS; classical X25519 only",
  },
];

const firstMatch = (rules, name) => { for (const [re, ...rest] of rules) if (re.test(name)) return rest; return null; };
const under = (name, domain) => name === domain || name.endsWith("." + domain);
const tidy = (n) => String(n || "").toLowerCase().replace(/\.$/, "");

// ---------- per-host identification ----------

// The CNAME chain from host, up to MAX_CNAME_HOPS names. Never throws.
async function cnameChain(host, resolveCname = dnsp.resolveCname) {
  const chain = [];
  let cur = host;
  const deadline = Date.now() + CNAME_TIMEOUT_MS;
  for (let i = 0; i < MAX_CNAME_HOPS; i++) {
    const left = deadline - Date.now();
    if (left <= 0) break;
    let next;
    try {
      let t;
      next = await Promise.race([resolveCname(cur), new Promise((_, rej) => { t = setTimeout(() => rej(new Error("timeout")), left); })])
        .finally(() => clearTimeout(t));
    } catch { break; }
    if (!next || !next.length) break;
    cur = tidy(next[0]);
    if (chain.includes(cur)) break;
    chain.push(cur);
  }
  return chain;
}

// Response headers of one GET / over HTTPS, or null. Connects only to an
// address resolvePublic has approved (no private addresses, including after a
// DNS change between lookups), doesn't follow redirects, and closes the
// connection as soon as the headers arrive.
function fetchHeaders(host, { resolvePublic = scan.resolvePublic, timeoutMs = HEADER_TIMEOUT_MS } = {}) {
  return new Promise((resolve) => {
    let done = false, req;
    const finish = (v) => { if (done) return; done = true; clearTimeout(timer); try { req && req.destroy(); } catch {} resolve(v); };
    const timer = setTimeout(() => finish(null), timeoutMs);
    const lookup = (hostname, opts, cb) => {
      resolvePublic(hostname).then(
        (ip) => {
          const family = net.isIPv6(ip) ? 6 : 4;
          if (opts && opts.all) cb(null, [{ address: ip, family }]); else cb(null, ip, family);
        },
        (err) => cb(err));
    };
    try {
      req = https.request({
        host, servername: host, port: 443, path: "/", method: "GET",
        headers: { "User-Agent": UA, Accept: "*/*" },
        rejectUnauthorized: false, agent: false, lookup,
      }, (res) => { const h = res.headers; res.destroy(); finish(h); });
      req.on("error", () => finish(null));
      req.end();
    } catch { finish(null); }
  });
}

// {provider, kind, evidence, server} for one host. provider is null when
// nothing recognisable was found; server then holds the Server header, if
// any, so the report can say what software answered.
async function addresses(host, resolve4 = dnsp.resolve4) {
  let t;
  try {
    return await Promise.race([resolve4(host), new Promise((_, rej) => { t = setTimeout(() => rej(new Error("timeout")), CNAME_TIMEOUT_MS); })]);
  } catch { return []; } finally { clearTimeout(t); }
}

async function identifyHost(host, deps = {}) {
  const [chain, ips, headers] = await Promise.all([
    cnameChain(host, deps.resolveCname),
    addresses(host, deps.resolve4),
    (deps.fetchHeaders || fetchHeaders)(host).catch(() => null),
  ]);
  for (const name of chain) {
    const m = firstMatch(CNAME_RULES, name);
    if (m) return { provider: m[0], kind: m[1], evidence: "CNAME " + name, server: null };
  }
  for (const ip of ips || []) {
    const m = firstMatch(ADDRESS_RULES, String(ip));
    if (m) return { provider: m[0], kind: m[1], evidence: "address " + ip, server: null };
  }
  if (headers) {
    const m = headerProvider(headers);
    if (m) return { provider: m[0], kind: m[1], evidence: m[2], server: null };
  }
  const server = headers && headers.server ? String(headers.server).slice(0, 60) : null;
  return { provider: null, kind: null, evidence: null, server };
}

// ---------- mail, DNS, certificates ----------

function mailProvider(mx, domain) {
  const hosts = (mx || []).map(tidy).filter(Boolean);
  if (!hosts.length) return null;
  const names = [...new Set(hosts.map(h => (firstMatch(MX_RULES, h) || [null])[0]).filter(Boolean))];
  const self = !names.length && hosts.every(h => under(h, domain));
  const test = MAIL_TESTS.find(t => hosts.every(h => t.hosts.includes(h))) || null;
  return {
    provider: names.length ? names.join(" + ") : null,
    self,
    servers: hosts,
    tested: test ? { date: test.date, pq: test.pq, detail: test.detail } : null,
  };
}

function dnsProvider(ns, domain) {
  const hosts = (ns || []).map(tidy).filter(Boolean).sort();
  if (!hosts.length) return null;
  const names = [...new Set(hosts.map(h => (firstMatch(NS_RULES, h) || [null])[0]).filter(Boolean))];
  const self = !names.length && hosts.every(h => under(h, domain));
  return { provider: names.length ? names.join(" + ") : null, self, servers: hosts };
}

// ---------- the map ----------

// hosts: estate host results (with .provider, .kind, .server attached).
function buildMap({ domain, hosts, mx, ns }) {
  const byProvider = new Map();
  for (const h of hosts) {
    if (h.status === "private") continue;
    const key = h.provider || "";
    if (!byProvider.has(key)) byProvider.set(key, { provider: h.provider || null, kind: h.kind || null, hosts: [], https: 0, pq: 0, classical: 0, unknown: 0, noHttps: 0, servers: [] });
    const g = byProvider.get(key);
    g.hosts.push(h.host);
    if (h.status === "ok") {
      g.https++;
      if (h.pq === true) g.pq++; else if (h.pq === false) g.classical++; else g.unknown++;
    } else g.noHttps++;
    if (!h.provider && h.server && !g.servers.includes(h.server)) g.servers.push(h.server);
  }
  // Identified providers first (most endpoints first), "not identified" last.
  const web = [...byProvider.values()].sort((a, b) => (!a.provider) - (!b.provider) || b.hosts.length - a.hosts.length || String(a.provider).localeCompare(String(b.provider)));

  const issuers = new Map();
  for (const h of hosts) if (h.status === "ok" && h.issuer) issuers.set(h.issuer, (issuers.get(h.issuer) || 0) + 1);
  const certificates = [...issuers.entries()].sort((a, b) => b[1] - a[1]).map(([issuer, count]) => ({ issuer, hosts: count }));

  return { web, mail: mailProvider(mx, domain), dns: dnsProvider(ns, domain), certificates };
}

// ---------- coverage ----------

// The 11 areas of Diarka's discovery questionnaire, and how much of each an
// external scan can see. "public" = the public part was checked; "none" = not
// visible from outside.
const AREAS = [
  ["scope", "Organisation and scope", "none"],
  ["data", "Data and how long it must stay confidential", "none"],
  ["internet", "Internet-facing services", "public"],
  ["internal", "Internal networks and VPNs", "none"],
  ["pki", "Certificates and PKI", "public"],
  ["keys", "Keys and hardware security modules", "none"],
  ["identity", "Identity and access", "none"],
  ["apps", "Applications and code signing", "none"],
  ["suppliers", "Suppliers, cloud and SaaS", "public"],
  ["devices", "Devices and operational technology", "none"],
  ["governance", "Governance and ownership", "none"],
];

function coverage() {
  const areas = AREAS.map(([id, name, seen]) => ({ id, name, seen }));
  return { total: areas.length, publicChecked: areas.filter(a => a.seen === "public").length, notVisible: areas.filter(a => a.seen === "none").length, areas };
}

// One-line summary for emails, e.g. "websites: Cloudflare (8), Netlify (2), not identified (1); mail: Zoho Mail; DNS: IONOS".
function mapLine(p) {
  if (!p) return "";
  const parts = [];
  const web = (p.web || []).map(g => (g.provider || "not identified") + " (" + g.hosts.length + ")");
  if (web.length) parts.push("websites: " + web.join(", "));
  if (p.mail) parts.push("mail: " + (p.mail.provider || (p.mail.self ? "your own servers" : "not identified")));
  if (p.dns) parts.push("DNS: " + (p.dns.provider || (p.dns.self ? "your own servers" : "not identified")));
  return parts.join("; ");
}

module.exports = {
  identifyHost, fetchHeaders, cnameChain, headerProvider, mailProvider, dnsProvider, buildMap, coverage, mapLine,
  CNAME_RULES, ADDRESS_RULES, MX_RULES, NS_RULES, MAIL_TESTS, AREAS,
};
