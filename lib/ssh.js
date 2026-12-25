// lib/ssh.js — SSH post-quantum check for the estate scan.
//
// For each public IP behind the scanned hostnames, connects to port 22 and
// reads only what an SSH server announces to anyone before login:
//   1. its version banner (e.g. "SSH-2.0-OpenSSH_9.6"), and
//   2. its KEXINIT message, which lists the key-exchange and host-key
//      algorithms it is willing to use.
// No keys are exchanged, no login is attempted, and the connection is closed
// as soon as the list is read. This is the same information tools such as
// ssh-audit read.
//
// Post-quantum key exchange in SSH:
//   - mlkem768x25519-sha256 (hybrid ML-KEM, FIPS 203; OpenSSH 9.9+, the
//     default from OpenSSH 10.0)
//   - sntrup761x25519-sha512 (hybrid Streamlined NTRU Prime; OpenSSH 8.5+,
//     the default from 9.0). Post-quantum, but not a NIST standard.

const net = require("net");
const scan = require("./scan");

const SSH_PORT = 22;
const SSH_TIMEOUT_MS = 4000;          // hard limit per probe, not reset by incoming data
const LOOKUP_TIMEOUT_MS = 3000;
const MAX_IPS = 32;                   // unique addresses probed per scan
const CLIENT_ID = "SSH-2.0-DiarkaQuantum_PQC_Check_1.0\r\n";
const MAX_PREAMBLE = 8192;     // bytes allowed before the SSH banner line
const MAX_PACKET = 35000;      // RFC 4253 minimum every implementation must accept

const PQ_MLKEM = ["mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384"];
const PQ_SNTRUP = ["sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"];
const SHA1_KEX = ["diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1"];
const SHA1_HOSTKEY = ["ssh-rsa", "ssh-dss"];

// Sanitise text that came from the remote server before it is stored or shown.
function clean(s, max = 120) {
  return String(s || "").replace(/[^\x20-\x7e]/g, "").slice(0, max);
}

// Parses an SSH_MSG_KEXINIT payload (starts with byte 20). Returns the
// key-exchange and host-key algorithm lists.
function parseKexinit(payload) {
  if (!payload || payload.length < 17 || payload[0] !== 20) {
    throw Object.assign(new Error("Not a KEXINIT message"), { code: "NOT_KEXINIT" });
  }
  let off = 17;                                        // message byte + 16-byte cookie
  const lists = [];
  for (let i = 0; i < 2; i++) {
    if (off + 4 > payload.length) throw Object.assign(new Error("Truncated KEXINIT"), { code: "BAD_KEXINIT" });
    const len = payload.readUInt32BE(off); off += 4;
    if (len > payload.length - off) throw Object.assign(new Error("Truncated KEXINIT"), { code: "BAD_KEXINIT" });
    lists.push(payload.subarray(off, off + len).toString("latin1").split(",").filter(Boolean).map(a => clean(a, 80)).slice(0, 60));
    off += len;
  }
  return { kex: lists[0], hostKeys: lists[1] };
}

// One probe. Resolves {ok:true, banner, kex, hostKeys} or {ok:false, code}.
function probe(ip, { timeoutMs = SSH_TIMEOUT_MS, port = SSH_PORT, connect = net.connect } = {}) {
  return new Promise((resolve) => {
    let socket, deadline, done = false, buf = Buffer.alloc(0), banner = null;
    const finish = (obj) => {
      if (done) return;
      done = true;
      try { clearTimeout(deadline); } catch {}
      try { socket && socket.destroy(); } catch {}
      resolve(obj);
    };
    try { socket = connect({ host: ip, port }); }
    catch (e) { finish({ ok: false, code: e.code || "ECONNFAILED" }); return; }
    // A hard deadline: a server that trickles bytes can't keep the probe alive.
    deadline = setTimeout(() => finish({ ok: false, code: banner ? "NO_KEXINIT" : "ETIMEDOUT" }), timeoutMs);
    socket.on("error", (e) => finish({ ok: false, code: e.code || "ECONNFAILED" }));
    socket.on("close", () => finish({ ok: false, code: banner ? "NO_KEXINIT" : "CLOSED" }));
    socket.on("data", (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      if (!banner) {
        // RFC 4253 lets a server send other lines before its "SSH-" line.
        for (;;) {
          const nl = buf.indexOf(0x0a);
          if (nl < 0) { if (buf.length > MAX_PREAMBLE) finish({ ok: false, code: "NOT_SSH" }); return; }
          const line = buf.subarray(0, nl).toString("latin1").replace(/\r$/, "");
          buf = buf.subarray(nl + 1);
          if (line.startsWith("SSH-")) { banner = clean(line); break; }
        }
        // "SSH-1.x": version 1 only. "SSH-1.99": versions 1 and 2, so carry on
        // reading the version 2 algorithm list but record that version 1 is on.
        if (/^SSH-1\.(?!99)/.test(banner)) { finish({ ok: true, banner, kex: [], hostKeys: [], v1: true }); return; }
        try { socket.write(CLIENT_ID); } catch {}
      }
      if (buf.length < 5) return;
      const len = buf.readUInt32BE(0);
      if (len < 12 || len > MAX_PACKET) { finish({ ok: false, code: "BAD_PACKET" }); return; }
      if (buf.length < 4 + len) return;
      const pad = buf[4];
      if (pad >= len) { finish({ ok: false, code: "BAD_PACKET" }); return; }
      try { finish({ ok: true, banner, v1: banner.startsWith("SSH-1.99"), ...parseKexinit(buf.subarray(5, 4 + len - pad)) }); }
      catch (e) { finish({ ok: false, code: e.code || "BAD_KEXINIT" }); }
    });
  });
}

// Turns a probe result into the report's terms.
function classify(r) {
  const kex = r.kex || [], hostKeys = r.hostKeys || [];
  const mlkem = kex.find(a => PQ_MLKEM.includes(a)) || null;
  const sntrup = kex.find(a => PQ_SNTRUP.includes(a)) || null;
  const issues = [];
  if (r.v1) issues.push("SSH_V1");
  if (r.v1 && !kex.length) { /* version 1 only: no algorithm list to judge */ }
  else if (!mlkem && !sntrup) issues.push("SSH_PQ_NO");
  else if (!mlkem) issues.push("SSH_PQ_NOT_NIST");
  if (kex.some(a => SHA1_KEX.includes(a))) issues.push("SSH_SHA1_KEX");
  if (hostKeys.some(a => SHA1_HOSTKEY.includes(a))) issues.push("SSH_SHA1_HOSTKEY");
  return {
    banner: r.banner,
    pq: !!(mlkem || sntrup),
    pqAlg: mlkem || sntrup,
    kexOffered: kex.slice(0, 20),
    hostKeys: hostKeys.slice(0, 12),
    issues,
  };
}

function withTimeout(promise, ms) {
  let t;
  return Promise.race([
    promise,
    new Promise((_, rej) => { t = setTimeout(() => rej(Object.assign(new Error("timeout"), { code: "ETIMEOUT" })), ms); }),
  ]).finally(() => clearTimeout(t));
}

// Checks port 22 on every public address behind `hosts`. Each address is
// probed once, however many hostnames point at it (up to MAX_IPS). Returns
// {servers, probed, lookupErrors}: `servers` holds only those that answered
// as SSH, and `lookupErrors` counts hostnames whose addresses couldn't be
// looked up (so the report can say the check was incomplete). Never throws.
async function scanSsh(hosts, deps = {}) {
  const resolveAll = deps.resolvePublicAll || scan.resolvePublicAll;
  const probeImpl = deps.probe || probe;
  const byIp = new Map();
  let lookupErrors = 0;
  await Promise.all(hosts.map(async (h) => {
    let ips;
    try { ips = await withTimeout(resolveAll(h), LOOKUP_TIMEOUT_MS); }
    catch (e) {
      if (e.code !== "EPRIVATE" && e.code !== "ENOTFOUND") lookupErrors++;   // private or gone: not an error
      return;
    }
    for (const ip of ips) {
      if (!byIp.has(ip)) byIp.set(ip, []);
      byIp.get(ip).push(h);
    }
  }));
  const targets = [...byIp.entries()].slice(0, MAX_IPS);
  const results = await Promise.all(targets.map(async ([ip, names]) => {
    const r = await probeImpl(ip);
    if (!r.ok) return null;
    return { hosts: [...new Set(names)].sort(), ...classify(r) };
  }));
  // Several addresses can belong to one hostname: merge identical answers.
  const merged = new Map();
  for (const r of results.filter(Boolean)) {
    const key = r.hosts.join(",") + "|" + r.banner + "|" + r.kexOffered.join(",");
    if (!merged.has(key)) merged.set(key, { ...r, addresses: 0 });
    merged.get(key).addresses++;
  }
  return {
    servers: [...merged.values()].sort((a, b) => a.hosts[0].localeCompare(b.hosts[0])),
    probed: targets.length,
    lookupErrors,
  };
}

module.exports = { scanSsh, probe, parseKexinit, classify, CLIENT_ID, PQ_MLKEM, PQ_SNTRUP };
