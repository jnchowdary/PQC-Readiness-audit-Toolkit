// Run: node --test test/
// Offline tests for lib/ssh.js, lib/dnssig.js and their place in the estate scan.
const test = require("node:test");
const assert = require("node:assert");
const net = require("net");
const crypto = require("crypto");
const ssh = require("../lib/ssh");
const dnssig = require("../lib/dnssig");
const estate = require("../lib/estate");

function nameList(arr) {
  const b = Buffer.from(arr.join(","), "latin1");
  const len = Buffer.alloc(4); len.writeUInt32BE(b.length);
  return Buffer.concat([len, b]);
}
function kexinitPacket(kex, hostKeys) {
  const others = Array(8).fill(nameList(["none"]));
  const payload = Buffer.concat([Buffer.from([20]), crypto.randomBytes(16), nameList(kex), nameList(hostKeys), ...others, Buffer.from([0, 0, 0, 0, 0])]);
  let pad = 8 - ((payload.length + 5) % 8);             // whole frame a multiple of 8 bytes
  if (pad < 4) pad += 8;                                 // with at least 4 padding bytes
  const len = Buffer.alloc(4); len.writeUInt32BE(1 + payload.length + pad);
  return Buffer.concat([len, Buffer.from([pad]), payload, Buffer.alloc(pad)]);
}
function fakeServer({ banner = "SSH-2.0-OpenSSH_9.9", preamble = "", kex, hostKeys, waitForClient = true, split = false }) {
  return new Promise((resolve) => {
    const srv = net.createServer((sock) => {
      sock.on("error", () => {});
      sock.write(preamble + banner + "\r\n");
      const pkt = kexinitPacket(kex, hostKeys);
      const send = () => {
        if (split) { sock.write(pkt.subarray(0, 7)); setTimeout(() => sock.write(pkt.subarray(7)), 30); }
        else sock.write(pkt);
      };
      if (waitForClient) sock.once("data", (d) => { srv.clientSaid = d.toString(); send(); }); else send();
    });
    srv.listen(0, "127.0.0.1", () => resolve(srv));
  });
}

test("SSH: ML-KEM server is post-quantum", async () => {
  const srv = await fakeServer({ kex: ["mlkem768x25519-sha256", "sntrup761x25519-sha512", "curve25519-sha256"], hostKeys: ["ssh-ed25519", "rsa-sha2-512"] });
  const r = await ssh.probe("127.0.0.1", { port: srv.address().port });
  srv.close();
  assert.ok(r.ok);
  assert.strictEqual(r.banner, "SSH-2.0-OpenSSH_9.9");
  assert.ok(srv.clientSaid.startsWith("SSH-2.0-DiarkaQuantum"));
  const c = ssh.classify(r);
  assert.strictEqual(c.pq, true);
  assert.strictEqual(c.pqAlg, "mlkem768x25519-sha256");
  assert.deepStrictEqual(c.issues, []);
});

test("SSH: sntrup-only server is PQ but not NIST; preamble lines and split packets handled", async () => {
  const srv = await fakeServer({ preamble: "Welcome\r\nAuthorised use only\r\n", kex: ["sntrup761x25519-sha512@openssh.com", "curve25519-sha256"], hostKeys: ["ssh-ed25519"], split: true });
  const r = await ssh.probe("127.0.0.1", { port: srv.address().port });
  srv.close();
  const c = ssh.classify(r);
  assert.strictEqual(c.pq, true);
  assert.deepStrictEqual(c.issues, ["SSH_PQ_NOT_NIST"]);
});

test("SSH: old server is classical with SHA-1 findings", async () => {
  const srv = await fakeServer({ banner: "SSH-2.0-OpenSSH_7.4", kex: ["curve25519-sha256", "diffie-hellman-group14-sha1"], hostKeys: ["ssh-rsa", "ecdsa-sha2-nistp256"], waitForClient: false });
  const r = await ssh.probe("127.0.0.1", { port: srv.address().port });
  srv.close();
  const c = ssh.classify(r);
  assert.strictEqual(c.pq, false);
  assert.deepStrictEqual(c.issues, ["SSH_PQ_NO", "SSH_SHA1_KEX", "SSH_SHA1_HOSTKEY"]);
});

test("SSH: closed port and non-SSH service return not ok", async () => {
  const srv = net.createServer(s => { s.on("error", () => {}); s.end("HTTP/1.1 400 Bad Request\r\n\r\n"); });
  await new Promise(r => srv.listen(0, "127.0.0.1", r));
  const port = srv.address().port;
  const r1 = await ssh.probe("127.0.0.1", { port, timeoutMs: 1000 });
  srv.close();
  assert.strictEqual(r1.ok, false);
  const r2 = await ssh.probe("127.0.0.1", { port, timeoutMs: 1000 });
  assert.strictEqual(r2.ok, false);
});

test("SSH: scanSsh probes each IP once and drops private hosts", async () => {
  const calls = [];
  const out = await ssh.scanSsh(["a.example.com", "b.example.com", "c.example.com", "int.example.com"], {
    resolvePublicAll: async (h) => { if (h === "int.example.com") throw Object.assign(new Error("private"), { code: "EPRIVATE" }); return h === "c.example.com" ? ["93.184.215.15"] : ["93.184.215.14"]; },
    probe: async (ip) => { calls.push(ip); return ip === "93.184.215.14" ? { ok: true, banner: "SSH-2.0-x", kex: ["curve25519-sha256"], hostKeys: ["ssh-ed25519"] } : { ok: false, code: "ECONNREFUSED" }; },
  });
  assert.deepStrictEqual(calls.sort(), ["93.184.215.14", "93.184.215.15"]);
  assert.strictEqual(out.lookupErrors, 0);
  const res = out.servers;
  assert.strictEqual(res.length, 1);
  assert.deepStrictEqual(res[0].hosts, ["a.example.com", "b.example.com"]);
  assert.strictEqual(res[0].pq, false);
});

test("DNSSEC: validated, unvalidated, SHA-1, unsigned, SERVFAIL fallback, NXDOMAIN, failure", async () => {
  const mk = (...bodies) => { let i = 0; return async () => ({ ok: true, json: async () => bodies[Math.min(i++, bodies.length - 1)] }); };
  let r = await dnssig.checkDnssec("x.com", mk({ Status: 0, AD: true, Answer: [{ type: 48, data: "257 3 13 abc==" }, { type: 48, data: "256 3 13 def==" }, { type: 46, data: "x" }] }));
  assert.deepStrictEqual(r, { status: "signed", algorithms: ["ECDSAP256SHA256"], issues: [] });
  r = await dnssig.checkDnssec("x.com", mk({ Status: 0, AD: false, Answer: [{ type: 48, data: "257 3 13 abc==" }] }));
  assert.strictEqual(r.status, "unvalidated");
  r = await dnssig.checkDnssec("x.com", mk({ Status: 0, AD: true, Answer: [{ type: 48, data: "257 3 7 abc==" }, { type: 48, data: "256 3 8 def==" }] }));
  assert.deepStrictEqual(r.issues, ["DNSSEC_WEAK"]);
  assert.deepStrictEqual(r.algorithms, ["RSASHA1-NSEC3-SHA1", "RSASHA256"]);
  r = await dnssig.checkDnssec("x.com", mk({ Status: 0 }));
  assert.strictEqual(r.status, "unsigned");
  r = await dnssig.checkDnssec("x.com", mk({ Status: 2 }, { Status: 0, AD: true, Answer: [{ type: 48, data: "257 3 13 abc==" }] }));
  assert.strictEqual(r.status, "signed", "SERVFAIL from the first resolver falls back to the second");
  r = await dnssig.checkDnssec("x.com", mk({ Status: 3 }, { Status: 3 }));
  assert.strictEqual(r.status, "unknown", "NXDOMAIN is not reported as unsigned");
  r = await dnssig.checkDnssec("x.com", async () => { throw new Error("network"); });
  assert.strictEqual(r.status, "unknown");
});

test("DKIM: RSA-1024 flagged, RSA-2048 fine, Ed25519 and revoked handled", async () => {
  const k1024 = crypto.generateKeyPairSync("rsa", { modulusLength: 1024 }).publicKey.export({ type: "spki", format: "der" }).toString("base64");
  const k2048 = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey.export({ type: "spki", format: "der" }).toString("base64");
  const zone = {
    "selector1._domainkey.x.com": [["v=DKIM1; k=rsa; p=" + k1024.slice(0, 100), k1024.slice(100)]],
    "google._domainkey.x.com": [["v=DKIM1; k=rsa; p=" + k2048]],
    "k1._domainkey.x.com": [["v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="]],
    "s1._domainkey.x.com": [["v=DKIM1; p="]],
  };
  const r = await dnssig.checkDkim("x.com", async (n) => { if (zone[n]) return zone[n]; if (n.startsWith("zoho.")) throw Object.assign(new Error("sf"), { code: "ESERVFAIL" }); throw Object.assign(new Error("nf"), { code: "ENOTFOUND" }); });
  assert.strictEqual(r.failed, 1, "a failed lookup is counted, not treated as no key");
  const by = Object.fromEntries(r.keys.map(k => [k.selector, k]));
  assert.strictEqual(r.keys.length, 3);
  assert.deepStrictEqual([by.selector1.keySize, by.selector1.issues], [1024, ["DKIM_RSA_WEAK"]]);
  assert.deepStrictEqual([by.google.keySize, by.google.issues], [2048, []]);
  assert.strictEqual(by.k1.keyType, "Ed25519");
});

test("Estate scan: new results and summary counts", async () => {
  const result = await estate.runEstateScan("x.com", {
    fetch: async () => ({ ok: true, json: async () => [{ name_value: "www.x.com\nvpn.x.com" }] }),
    lookup: async () => [{ address: "93.184.215.14" }],
    resolveMx: async () => [{ exchange: "mx.x.com", priority: 10 }],
    inspectHost: async (h) => ({ tlsVersion: "TLSv1.3", pqcKeyExchange: true, cipher: { kxFamily: "X25519MLKEM768" }, cert: { keyType: "EC" } }),
    scanSsh: async (hosts) => ({ servers: [{ hosts: ["vpn.x.com"], banner: "SSH-2.0-OpenSSH_8.2", pq: true, pqAlg: "sntrup761x25519-sha512@openssh.com", kexOffered: [], issues: ["SSH_PQ_NOT_NIST", "SSH_SHA1_HOSTKEY"] }], probed: 1, lookupErrors: 0 }),
    checkSigning: async () => ({ dnssec: { status: "signed", algorithms: ["RSASHA1"], issues: ["DNSSEC_WEAK"] }, dkim: { checked: 21, keys: [{ selector: "selector1", keyType: "RSA", keySize: 1024, issues: ["DKIM_RSA_WEAK"] }] } }),
  });
  const s = result.summary;
  assert.deepStrictEqual([s.sshServers, s.sshPq, s.sshPqNist, s.sshClassical, s.sshSha1], [1, 1, 0, 0, 1]);
  assert.deepStrictEqual([s.dnssec, s.dnssecWeak, s.dkimFound, s.dkimWeak], ["signed", 1, 1, 1]);
  assert.strictEqual(result.ssh.length, 1);
  assert.strictEqual(result.signing.dkim.keys[0].keySize, 1024);
});

test("Estate scan: a failing SSH or signing check doesn't break the scan", async () => {
  const result = await estate.runEstateScan("x.com", {
    fetch: async () => ({ ok: true, json: async () => [] }),
    lookup: async () => [{ address: "93.184.215.14" }],
    resolveMx: async () => [],
    inspectHost: async () => ({ tlsVersion: "TLSv1.3", pqcKeyExchange: false, cipher: {}, cert: {} }),
    scanSsh: async () => { throw new Error("boom"); },
    checkSigning: async () => { throw new Error("boom"); },
  });
  assert.strictEqual(result.summary.sshServers, 0);
  assert.strictEqual(result.summary.sshStatus, "failed");
  assert.strictEqual(result.summary.dnssec, "unknown");
});

test("SSH: a server that trickles bytes is cut off by the hard deadline", async () => {
  const srv = net.createServer((sock) => { sock.on("error", () => {}); const t = setInterval(() => sock.write("x"), 100); sock.on("close", () => clearInterval(t)); });
  await new Promise(r => srv.listen(0, "127.0.0.1", r));
  const t0 = Date.now();
  const r = await ssh.probe("127.0.0.1", { port: srv.address().port, timeoutMs: 800 });
  srv.close();
  assert.strictEqual(r.ok, false);
  assert.ok(Date.now() - t0 < 2000, "finished near the deadline");
});

test("SSH: SSH-1.99 records version 1 and still reads the algorithm list", async () => {
  const srv = await fakeServer({ banner: "SSH-1.99-OpenSSH_3.9", kex: ["diffie-hellman-group1-sha1"], hostKeys: ["ssh-dss"] });
  const r = await ssh.probe("127.0.0.1", { port: srv.address().port });
  srv.close();
  const c = ssh.classify(r);
  assert.deepStrictEqual(c.issues, ["SSH_V1", "SSH_PQ_NO", "SSH_SHA1_KEX", "SSH_SHA1_HOSTKEY"]);
});

test("SSH: a stalled address lookup is counted as a lookup error, not left hanging", async () => {
  const t0 = Date.now();
  const out = await ssh.scanSsh(["slow.example.com"], { resolvePublicAll: () => new Promise(() => {}), probe: async () => ({ ok: false }) });
  assert.strictEqual(out.lookupErrors, 1);
  assert.ok(Date.now() - t0 < 4500);
});

test("SSH: every public address of a host is probed, identical answers merged", async () => {
  const calls = [];
  const out = await ssh.scanSsh(["a.example.com"], {
    resolvePublicAll: async () => ["93.184.215.14", "93.184.215.15"],
    probe: async (ip) => { calls.push(ip); return { ok: true, banner: "SSH-2.0-x", kex: ["mlkem768x25519-sha256"], hostKeys: ["ssh-ed25519"] }; },
  });
  assert.strictEqual(calls.length, 2);
  assert.strictEqual(out.servers.length, 1);
  assert.strictEqual(out.servers[0].addresses, 2);
});

test("Private-address guard catches every IPv6 spelling", () => {
  const { isPrivateAddress: p } = require("../lib/scan");
  for (const ip of ["::ffff:7f00:1", "::ffff:127.0.0.1", "0:0:0:0:0:ffff:a00:1", "::1", "::", "fe80::1", "fd00::5", "64:ff9b::a00:1", "2002:a00:1::", "10.1.2.3", "not-an-ip"]) assert.strictEqual(p(ip), true, ip);
  for (const ip of ["::ffff:808:808", "2606:4700::1111", "8.8.8.8", "64:ff9b::808:808"]) assert.strictEqual(p(ip), false, ip);
});
