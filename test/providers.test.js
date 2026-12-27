// Run: node --test test/*.test.js
// Offline tests for lib/providers.js and its place in the estate scan and emails.
const test = require("node:test");
const assert = require("node:assert");
const https = require("https");
const fs = require("fs");
const os = require("os");
const path = require("path");
const { execFileSync } = require("child_process");
const providers = require("../lib/providers");
const estate = require("../lib/estate");
const mailer = require("../lib/mailer");

test("Headers: known providers are recognised, plain servers are not", () => {
  assert.strictEqual(providers.headerProvider({ "cf-ray": "8x", server: "cloudflare" })[0], "Cloudflare");
  assert.strictEqual(providers.headerProvider({ "x-nf-request-id": "01J" })[0], "Netlify");
  assert.strictEqual(providers.headerProvider({ "x-amz-cf-id": "abc" })[0], "Amazon CloudFront");
  assert.strictEqual(providers.headerProvider({ server: "GitHub.com" })[0], "GitHub Pages");
  assert.strictEqual(providers.headerProvider({ server: "AkamaiGHost" })[0], "Akamai");
  assert.strictEqual(providers.headerProvider({ server: "nginx" }), null);
  assert.strictEqual(providers.headerProvider({ server: "Microsoft-IIS/10.0" }), null);
});

test("identifyHost: CNAME wins over headers, and unknowns are never guessed", async () => {
  const cname = (map) => async (n) => { if (map[n]) return [map[n]]; throw Object.assign(new Error("no"), { code: "ENODATA" }); };
  const zd = await providers.identifyHost("help.firm.co.uk", {
    resolveCname: cname({ "help.firm.co.uk": "firm.zendesk.com" }), resolve4: async () => [],
    fetchHeaders: async () => ({ "cf-ray": "x" }),
  });
  assert.deepStrictEqual([zd.provider, zd.kind, zd.evidence], ["Zendesk", "saas", "CNAME firm.zendesk.com"]);

  const chained = await providers.identifyHost("www.firm.co.uk", {
    resolveCname: cname({ "www.firm.co.uk": "www.firm.co.uk.edgekey.net", "www.firm.co.uk.edgekey.net": "e1.a.akamaiedge.net" }),
    fetchHeaders: async () => null,
  });
  assert.strictEqual(chained.provider, "Akamai");

  const nf = await providers.identifyHost("pqc.firm.co.uk", { resolveCname: cname({}), resolve4: async () => [], fetchHeaders: async () => ({ "x-nf-request-id": "1", server: "Netlify" }) });
  assert.deepStrictEqual([nf.provider, nf.evidence], ["Netlify", "x-nf-request-id header"]);

  const own = await providers.identifyHost("vpn.firm.co.uk", { resolveCname: cname({}), resolve4: async () => [], fetchHeaders: async () => ({ server: "nginx/1.18.0" }) });
  assert.deepStrictEqual([own.provider, own.server], [null, "nginx/1.18.0"]);

  const none = await providers.identifyHost("x.firm.co.uk", { resolveCname: cname({}), resolve4: async () => [], fetchHeaders: async () => { throw new Error("boom"); } });
  assert.deepStrictEqual([none.provider, none.server], [null, null]);
});

test("identifyHost: a GitHub Pages apex is GitHub Pages, not Fastly", async () => {
  const noCname = async () => { throw Object.assign(new Error("no"), { code: "ENODATA" }); };
  const fastlyHeaders = async () => ({ "x-served-by": "cache-lhr-egll1980062-LHR", via: "1.1 varnish", "x-fastly-request-id": "abc" });
  const gh = await providers.identifyHost("firm.co.uk", { resolveCname: noCname, resolve4: async () => ["185.199.110.153", "185.199.108.153"], fetchHeaders: fastlyHeaders });
  assert.deepStrictEqual([gh.provider, gh.evidence], ["GitHub Pages", "address 185.199.110.153"]);
  const fastly = await providers.identifyHost("cdn.firm.co.uk", { resolveCname: noCname, resolve4: async () => ["151.101.1.1"], fetchHeaders: fastlyHeaders });
  assert.strictEqual(fastly.provider, "Fastly");
  const nl = await providers.identifyHost("firm.co.uk", { resolveCname: noCname, resolve4: async () => ["75.2.60.5"], fetchHeaders: async () => null });
  assert.strictEqual(nl.provider, "Netlify");
});

test("CNAME chain: loops and slow resolvers stop", async () => {
  const loop = await providers.cnameChain("a.x.com", async (n) => [n === "a.x.com" ? "b.x.com" : "a.x.com"]);
  assert.deepStrictEqual(loop, ["b.x.com", "a.x.com"]);
  const t0 = Date.now();
  const slow = await providers.cnameChain("a.x.com", () => new Promise(() => {}));
  assert.deepStrictEqual(slow, []);
  assert.ok(Date.now() - t0 < 4000);
});

test("Mail provider: named, self-hosted, unknown; test result only for tested hosts", () => {
  const z = providers.mailProvider(["mx.zoho.eu", "mx2.zoho.eu", "mx3.zoho.eu"], "firm.co.uk");
  assert.strictEqual(z.provider, "Zoho Mail");
  assert.strictEqual(z.tested.pq, false);
  assert.strictEqual(z.tested.date, "2026-12-06");
  const zcom = providers.mailProvider(["mx.zoho.com"], "firm.co.uk");
  assert.strictEqual(zcom.provider, "Zoho Mail");
  assert.strictEqual(zcom.tested, null, "zoho.com servers were never tested");
  assert.strictEqual(providers.mailProvider(["firm-co-uk.mail.protection.outlook.com."], "firm.co.uk").provider, "Microsoft 365");
  assert.strictEqual(providers.mailProvider(["aspmx.l.google.com", "alt1.aspmx.l.google.com"], "firm.co.uk").provider, "Google Workspace");
  const own = providers.mailProvider(["mail.firm.co.uk"], "firm.co.uk");
  assert.deepStrictEqual([own.provider, own.self], [null, true]);
  const odd = providers.mailProvider(["mx.unknownhost.net"], "firm.co.uk");
  assert.deepStrictEqual([odd.provider, odd.self], [null, false]);
  assert.strictEqual(providers.mailProvider([], "firm.co.uk"), null);
});

test("DNS provider", () => {
  assert.strictEqual(providers.dnsProvider(["ns1045.ui-dns.com", "ns1078.ui-dns.de"], "x.co.uk").provider, "IONOS");
  assert.strictEqual(providers.dnsProvider(["dana.ns.cloudflare.com", "rob.ns.cloudflare.com"], "x.co.uk").provider, "Cloudflare");
  assert.strictEqual(providers.dnsProvider(["ns-12.awsdns-01.com"], "x.co.uk").provider, "Amazon Route 53");
  assert.deepStrictEqual(providers.dnsProvider(["ns1.x.co.uk"], "x.co.uk").self, true);
});

test("buildMap groups hosts by provider and counts post-quantum", () => {
  const hosts = [
    { host: "x.com", status: "ok", pq: true, issuer: "Let's Encrypt", provider: "Cloudflare", kind: "cdn" },
    { host: "www.x.com", status: "ok", pq: true, issuer: "Let's Encrypt", provider: "Cloudflare", kind: "cdn" },
    { host: "vpn.x.com", status: "ok", pq: false, issuer: "DigiCert Inc", provider: null, server: "nginx" },
    { host: "old.x.com", status: "no_https", provider: null },
    { host: "int.x.com", status: "private" },
  ];
  const m = providers.buildMap({ domain: "x.com", hosts, mx: ["mx.zoho.eu"], ns: ["ns1.ui-dns.com"] });
  assert.strictEqual(m.web.length, 2);
  assert.deepStrictEqual([m.web[0].provider, m.web[0].pq, m.web[0].https], ["Cloudflare", 2, 2]);
  assert.deepStrictEqual([m.web[1].provider, m.web[1].classical, m.web[1].noHttps, m.web[1].servers], [null, 1, 1, ["nginx"]]);
  assert.deepStrictEqual(m.certificates, [{ issuer: "Let's Encrypt", hosts: 2 }, { issuer: "DigiCert Inc", hosts: 1 }]);
  assert.strictEqual(m.mail.provider, "Zoho Mail");
  assert.strictEqual(m.dns.provider, "IONOS");
  assert.strictEqual(providers.mapLine(m), "websites: Cloudflare (2), not identified (2); mail: Zoho Mail; DNS: IONOS");
});

test("Coverage: 3 of 11 areas have a public part, 8 are not visible", () => {
  const c = providers.coverage();
  assert.deepStrictEqual([c.total, c.publicChecked, c.notVisible], [11, 3, 8]);
});

test("fetchHeaders: refuses private addresses, reads headers, stops at its deadline", async () => {
  // A private address from the guard means no request at all.
  const refused = await providers.fetchHeaders("int.x.com", { resolvePublic: async () => { throw Object.assign(new Error("private"), { code: "EPRIVATE" }); } });
  assert.strictEqual(refused, null);

  // A real local HTTPS server with a throwaway self-signed certificate.
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "dq-"));
  execFileSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "1",
    "-subj", "/CN=localtest", "-keyout", path.join(dir, "k.pem"), "-out", path.join(dir, "c.pem")], { stdio: "ignore" });
  const srv = https.createServer({ key: fs.readFileSync(path.join(dir, "k.pem")), cert: fs.readFileSync(path.join(dir, "c.pem")) },
    (req, res) => { res.writeHead(200, { "x-nf-request-id": "abc", server: "Netlify" }); res.write("x".repeat(1000)); /* never ends */ });
  await new Promise(r => srv.listen(0, "127.0.0.1", r));
  const port = srv.address().port;
  // fetchHeaders always uses port 443; point the test at the local port by wrapping https.request.
  const orig = https.request;
  https.request = (opts, cb) => orig({ ...opts, port }, cb);
  try {
    const h = await providers.fetchHeaders("localtest", { resolvePublic: async () => "127.0.0.1" });
    assert.strictEqual(h["x-nf-request-id"], "abc");
    const t0 = Date.now();
    const stuck = await providers.fetchHeaders("localtest", { resolvePublic: () => new Promise(() => {}), timeoutMs: 300 });
    assert.strictEqual(stuck, null);
    assert.ok(Date.now() - t0 < 1500);
  } finally {
    https.request = orig;
    srv.closeAllConnections && srv.closeAllConnections();
    srv.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

function scanDeps(extra = {}) {
  return {
    fetch: async () => ({ ok: true, json: async () => [{ name_value: "x.com\nwww.x.com\nvpn.x.com" }] }),
    lookup: async () => [{ address: "93.184.215.14" }],
    resolveMx: async () => [{ priority: 10, exchange: "mx.zoho.eu" }, { priority: 20, exchange: "mx2.zoho.eu" }],
    resolveNs: async () => ["ns1045.ui-dns.com", "ns1078.ui-dns.de"],
    inspectHost: async (h) => h.startsWith("vpn.")
      ? { tlsVersion: "TLSv1.2", pqcKeyExchange: false, cipher: { kxFamily: "X25519" }, cert: { keyType: "RSA", keySize: 2048, issuer: "DigiCert Inc" } }
      : { tlsVersion: "TLSv1.3", pqcKeyExchange: true, cipher: { kxFamily: "X25519MLKEM768 (hybrid)" }, cert: { keyType: "EC", keySize: 256, issuer: "Let's Encrypt" } },
    scanSsh: async () => ({ servers: [] }),
    checkSigning: async () => ({ dnssec: { status: "unsigned", algorithms: [], issues: [] }, dkim: { checked: 21, failed: 0, keys: [] } }),
    identifyHost: async (h) => h.startsWith("vpn.") ? { provider: null, server: "nginx" } : { provider: "Netlify", kind: "hosting", evidence: "x-nf-request-id header" },
    ...extra,
  };
}

test("Estate scan: providers, summary counts and coverage are in the result", async () => {
  const r = await estate.runEstateScan("x.com", scanDeps());
  const s = r.summary;
  assert.deepStrictEqual([s.https, s.pqYes, s.pqNo], [3, 2, 1]);
  assert.deepStrictEqual([s.webProviders, s.viaProvider, s.pqViaProvider], [1, 2, 2]);
  assert.deepStrictEqual([s.mailProvider, s.dnsProvider], ["Zoho Mail", "IONOS"]);
  assert.strictEqual(r.providers.web[0].provider, "Netlify");
  assert.strictEqual(r.providers.web[1].provider, null);
  assert.strictEqual(r.hosts.find(h => h.host === "vpn.x.com").server, "nginx");
  assert.strictEqual(r.coverage.publicChecked, 3);
});

test("Estate scan: a provider lookup that hangs or throws doesn't block the scan", async () => {
  const t0 = Date.now();
  const r = await estate.runEstateScan("x.com", scanDeps({
    identifyHost: (h) => h.startsWith("www.") ? new Promise(() => {}) : Promise.reject(new Error("boom")),
    resolveNs: () => new Promise(() => {}),
  }));
  assert.ok(Date.now() - t0 < 9000);
  assert.strictEqual(r.summary.https, 3);
  assert.ok(r.hosts.every(h => h.provider === null));
  assert.strictEqual(r.providers.dns, null);
  assert.strictEqual(r.summary.dnsProvider, null);
});

test("CT timeout is reported by name, not as the number 23", async () => {
  const timeout = new DOMException("The operation was aborted due to timeout", "TimeoutError");
  assert.strictEqual(timeout.code, 23);
  assert.strictEqual(estate.errName(timeout), "TimeoutError");
  const out = await estate.discoverHostnames("x.com", async (url) => {
    if (url.includes("crt.sh")) throw timeout;
    return { ok: true, json: async () => [] };
  }).catch(e => e);
  // crt.sh failed with a timeout, Cert Spotter has no key in tests: both failed.
  assert.strictEqual(out.errors["crt.sh"], "TimeoutError");
});

test("Emails: customer and owner emails carry the map and coverage; old results still work", async () => {
  const r = await estate.runEstateScan("x.com", scanDeps());
  const c = mailer.estateEmail({ domain: "x.com", result: r, reportUrl: "https://e/x", contactEmail: "a@b.co" });
  assert.match(c.text, /Run by: websites: Netlify \(2\), not identified \(1\); mail: Zoho Mail; DNS: IONOS\./);
  assert.match(c.text, /public part of 3 of the 11 areas/);
  assert.match(c.html, /Run by: websites: Netlify/);
  const o = mailer.ownerEstateEmail({ email: "j@x.com", domain: "x.com", result: r, reportUrl: "https://e/x", kind: "new" });
  assert.match(o.text, /Mail servers \(not checked\): 2 \(Zoho Mail\)/);
  assert.match(o.text, /Providers: web Netlify 2 \(2 PQ\), unidentified 1 \(0 PQ\); mail Zoho Mail \(tested 2026-12-06: classical\); DNS IONOS; CA Let's Encrypt 2, DigiCert Inc 1/);

  const old = JSON.parse(JSON.stringify(r)); delete old.providers; delete old.coverage;
  const c2 = mailer.estateEmail({ domain: "x.com", result: old, reportUrl: "https://e/x", contactEmail: "a@b.co" });
  assert.doesNotMatch(c2.text, /Run by|areas in a full/);
  assert.match(c2.text, /\n\nOpen the full report/);
  const o2 = mailer.ownerEstateEmail({ email: "j@x.com", domain: "x.com", result: old, reportUrl: "https://e/x", kind: "new" });
  assert.doesNotMatch(o2.text, /Providers:/);
});
