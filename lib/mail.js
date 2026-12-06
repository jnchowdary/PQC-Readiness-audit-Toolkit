// lib/mail.js — checks the encryption on an organisation's mail servers.
//
// Mail servers don't use HTTPS. They accept mail on port 25 and switch to
// encryption with the SMTP STARTTLS command. For each MX host this opens two
// SMTP sessions in parallel, exactly like the web checks:
//   1. Classical: STARTTLS offering the normal groups, to read the TLS
//      version, certificate and key exchange.
//   2. Post-quantum: STARTTLS offering ONLY X25519MLKEM768, to see whether the
//      server accepts hybrid post-quantum key exchange.
//
// Many hosting networks (including the AWS network Netlify Functions run on)
// block or throttle outbound port 25. If no mail server can be reached at
// all, the result says so ("blocked") rather than blaming the client.
//
// Only used by the staff audit console; the public estate scan just lists MX.

const net = require("net");
const tls = require("tls");
const scan = require("./scan");

const SMTP_PORT = 25;
const CONNECT_TIMEOUT_MS = 5000;   // TCP connect, then the greeting
const STEP_TIMEOUT_MS = 4000;      // each SMTP command and the TLS handshake
const MX_BUDGET_MS = 15000;        // hard cap per mail server, so a slow one
                                   // can't push the estate scan past 30 seconds
const MAX_MX = 5;
const EHLO_NAME = "pqc-check.diarkaquantum.co.uk";

// Reads complete SMTP replies ("250-..." lines up to the final "250 ...").
function smtpReader(socket) {
  let buf = "", waiting = null, lines = [];
  const tryResolve = () => {
    if (!waiting) return;
    let i;
    while ((i = buf.indexOf("\n")) >= 0) {
      const line = buf.slice(0, i).replace(/\r$/, ""); buf = buf.slice(i + 1);
      lines.push(line);
      if (/^\d{3}( |$)/.test(line)) {
        const reply = { code: Number(line.slice(0, 3)), lines };
        lines = [];
        const w = waiting; waiting = null; clearTimeout(w.t); w.resolve(reply);
        return;
      }
    }
  };
  const onData = (d) => { buf += d.toString("latin1"); if (buf.length > 64 * 1024) buf = buf.slice(-64 * 1024); tryResolve(); };
  socket.on("data", onData);
  return {
    next(ms) {
      return new Promise((resolve, reject) => {
        waiting = { resolve, reject, t: setTimeout(() => { waiting = null; reject(Object.assign(new Error("SMTP timeout"), { code: "SMTP_TIMEOUT" })); }, ms) };
        tryResolve();
      });
    },
    detach() { socket.removeListener("data", onData); if (waiting) clearTimeout(waiting.t); waiting = null; },
  };
}

function connectTcp(ip, port, ms) {
  return new Promise((resolve, reject) => {
    const s = net.connect({ host: ip, port });
    const t = setTimeout(() => { s.destroy(); reject(Object.assign(new Error("connect timeout"), { code: "ETIMEDOUT" })); }, ms);
    s.once("connect", () => { clearTimeout(t); resolve(s); });
    s.once("error", (e) => { clearTimeout(t); reject(e); });
  });
}

// One SMTP session ending in a TLS handshake. Resolves the same shape as
// scan.handshake: {ok:true, info} or {ok:false, code, message}, plus
// {stage} saying how far it got (connect, greeting, ehlo, starttls, tls).
async function smtpTls(ip, servername, tlsOpts, d) {
  let sock, reader, stage = "connect";
  try {
    sock = await d.connect(ip, d.port, CONNECT_TIMEOUT_MS);
    reader = smtpReader(sock);
    stage = "greeting";
    const greet = await reader.next(CONNECT_TIMEOUT_MS);
    if (greet.code !== 220) return { ok: false, stage, code: "SMTP_" + greet.code };
    stage = "ehlo";
    sock.write("EHLO " + EHLO_NAME + "\r\n");
    const ehlo = await reader.next(STEP_TIMEOUT_MS);
    if (ehlo.code !== 250) return { ok: false, stage, code: "SMTP_" + ehlo.code };
    if (!ehlo.lines.some(l => /^250[ -]STARTTLS\b/i.test(l))) return { ok: false, stage, code: "NO_STARTTLS" };
    stage = "starttls";
    sock.write("STARTTLS\r\n");
    const st = await reader.next(STEP_TIMEOUT_MS);
    if (st.code !== 220) return { ok: false, stage, code: "SMTP_" + st.code };
    reader.detach();
    stage = "tls";
    return await new Promise((resolve) => {
      let t, done = false;
      const finish = (o) => { if (done) return; done = true; clearTimeout(t); try { ts && ts.destroy(); } catch {} resolve({ stage, ...o }); };
      let ts;
      try {
        ts = tls.connect({ socket: sock, servername, rejectUnauthorized: false, ...tlsOpts }, () => {
          try { finish({ ok: true, info: scan.read(ts) }); } catch (e) { finish({ ok: false, code: "INSPECT_FAILED", message: e.message }); }
        });
      } catch (e) { finish({ ok: false, code: "UNSUPPORTED_LOCALLY", message: e.message }); return; }
      t = setTimeout(() => finish({ ok: false, code: "ETIMEDOUT" }), STEP_TIMEOUT_MS);
      ts.on("error", (e) => finish({ ok: false, code: e.code || "ECONNFAILED", message: e.message }));
    });
  } catch (e) {
    return { ok: false, stage, code: e.code || "ECONNFAILED", message: e.message };
  } finally {
    try { reader && reader.detach(); } catch {}
    try { sock && sock.destroy(); } catch {}
  }
}

const REACH_CODES = ["ETIMEDOUT", "ECONNREFUSED", "ECONNRESET", "EHOSTUNREACH", "ENETUNREACH", "SMTP_TIMEOUT"];

async function checkMx(host, d, now) {
  let ip;
  try { ip = await d.resolvePublic(host); }
  catch (e) { return { host, status: e.code === "EPRIVATE" ? "private" : "no_dns" }; }

  const [classical, pq] = await Promise.all([
    smtpTls(ip, host, { ecdhCurve: scan.CLASSICAL_GROUPS, minVersion: "TLSv1" }, d),
    smtpTls(ip, host, { ecdhCurve: scan.PQ_GROUP, minVersion: "TLSv1.3" }, d),
  ]);

  if (!classical.ok) {
    if (classical.code === "NO_STARTTLS") return { host, status: "no_starttls", issues: ["MAIL_NO_TLS"] };
    if (["connect", "greeting"].includes(classical.stage) && REACH_CODES.includes(classical.code)) return { host, status: "unreachable", reason: classical.code };
    return { host, status: "tls_failed", reason: classical.code };
  }
  const v = pq.stage === "tls" ? scan.pqVerdict(pq) : { pqcKeyExchange: null, pqcNote: "Post-quantum probe didn't reach the TLS stage (" + pq.code + ")" };
  const info = classical.info;
  const r = { tlsVersion: info.tlsVersion, cert: info.cert, pqcKeyExchange: v.pqcKeyExchange };
  return {
    host, status: "ok",
    tlsVersion: info.tlsVersion || null,
    kx: v.pqcKeyExchange ? scan.PQ_GROUP + " (hybrid)" : (info.cipher && (info.cipher.kxFamily || info.cipher.name)) || null,
    pq: v.pqcKeyExchange,
    certKey: info.cert && info.cert.keyType ? info.cert.keyType + (info.cert.keySize ? "-" + info.cert.keySize : "") : null,
    issuer: (info.cert && info.cert.issuer) || null,
    certExpiry: (info.cert && info.cert.validToISO) || null,
    issues: d.hostIssues(r, now),
  };
}

// mxHosts: MX exchange names in priority order. Returns
// {servers:[...], blocked:boolean} where blocked = none could be reached,
// which almost always means the scanner's network blocks port 25.
async function checkMailServers(mxHosts, deps = {}) {
  const d = {
    connect: deps.connect || connectTcp,
    port: deps.port || SMTP_PORT,
    resolvePublic: deps.resolvePublic || scan.resolvePublic,
    hostIssues: deps.hostIssues || require("./estate").hostIssues,
    now: deps.now || Date.now,
  };
  const hosts = [...new Set((mxHosts || []).map(h => String(h).toLowerCase().replace(/\.$/, "")))]
    .filter(h => h && scan.validHost(h)).slice(0, MAX_MX);
  const now = d.now();
  const capped = (h) => {
    let t;
    return Promise.race([
      checkMx(h, d, now),
      new Promise(r => { t = setTimeout(() => r({ host: h, status: "unreachable", reason: "SLOW" }), deps.budgetMs || MX_BUDGET_MS); }),
    ]).catch(() => ({ host: h, status: "unreachable", reason: "ERROR" })).finally(() => clearTimeout(t));
  };
  const servers = await Promise.all(hosts.map(capped));
  const tried = servers.filter(s => s.status !== "private" && s.status !== "no_dns");
  const blocked = tried.length > 0 && tried.every(s => s.status === "unreachable");
  return { servers, blocked };
}

module.exports = { checkMailServers, smtpTls, smtpReader, MAX_MX };
