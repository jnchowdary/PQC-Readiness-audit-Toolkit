// Run: node --test test/*.test.js
// Offline tests for lib/inside.js, saving answers through api/estate.js, and the owner email.
const test = require("node:test");
const assert = require("node:assert");
const inside = require("../lib/inside");
const mailer = require("../lib/mailer");
const { makeHandler } = require("../api/estate");

const FULL = { lifetime: "y10_25", regulated: ["personal", "health"], remote: "vpn", identity: "entra", pki: "adcs", keys: "app", software: "no", owner: "nobody" };

test("validate: accepts good answers, skips blanks, refuses anything unknown", () => {
  const ok = inside.validate({ ...FULL, software: "" });
  assert.ok(ok.ok);
  assert.strictEqual(ok.answers.software, undefined);
  assert.deepStrictEqual(ok.answers.regulated, ["personal", "health"]);
  assert.strictEqual(inside.validate({ nope: "x" }).ok, false);
  assert.strictEqual(inside.validate({ lifetime: "forever" }).ok, false);
  assert.strictEqual(inside.validate({ regulated: "health" }).ok, false, "multi needs an array");
  assert.strictEqual(inside.validate({ regulated: ["none", "health"] }).ok, false);
  assert.strictEqual(inside.validate({ lifetime: ["y2_5"] }).ok, false, "single needs a string");
  assert.strictEqual(inside.validate({}).ok, false);
  assert.strictEqual(inside.validate(null).ok, false);
  assert.strictEqual(inside.validate([1]).ok, false);
});

test("Risk window: set against the NCSC dates, no quantum prediction", () => {
  assert.strictEqual(inside.riskWindow("lt2", 2026).level, "lower");
  assert.strictEqual(inside.riskWindow("y2_5", 2026).level, "rising");
  assert.strictEqual(inside.riskWindow("y2_5", 2026).endYear, 2031);
  assert.strictEqual(inside.riskWindow("y5_10", 2026).level, "exposed");
  assert.match(inside.riskWindow("gt25", 2026).text, /beyond 2051/);
  assert.match(inside.riskWindow("y10_25", 2026).text, /until about 2051/);
  assert.strictEqual(inside.riskWindow("dont_know", 2026).level, "unknown");
  assert.strictEqual(inside.riskWindow(undefined, 2026), null);
});

test("assess: one row per answer, counted by status, mapped to areas", () => {
  const a = inside.assess(FULL, { year: 2026 });
  assert.strictEqual(a.answered, 8);
  assert.strictEqual(a.rows.length, 8);
  const st = Object.fromEntries(a.rows.map(r => [r.id, r.status]));
  assert.deepStrictEqual(st, { lifetime: "attention", regulated: "attention", remote: "supplier", identity: "supplier", pki: "attention", keys: "attention", software: "ok", owner: "attention" });
  assert.deepStrictEqual([a.attention, a.supplier, a.unknown, a.ok], [5, 2, 0, 1]);
  assert.deepStrictEqual(a.areas.sort(), ["apps", "data", "governance", "identity", "internal", "keys", "pki"]);
  assert.strictEqual(a.riskWindow.level, "exposed");
  assert.strictEqual(a.rows.find(r => r.id === "regulated").answer, "Personal data about customers or staff; Health or medical records");

  const unknowns = inside.assess({ lifetime: "dont_know", keys: "dont_know", owner: "dont_know" }, { year: 2026 });
  assert.deepStrictEqual([unknowns.unknown, unknowns.answered, unknowns.riskWindow.level], [3, 3, "unknown"]);
  assert.deepStrictEqual(unknowns.areas, [], "\"don't know\" alone doesn't count as an answered area");
});

test("Findings never name a vendor's post-quantum status", () => {
  for (const q of inside.QUESTIONS) for (const o of q.options) {
    const rows = inside.areaRows({ [q.id]: q.type === "multi" ? [o.v] : o.v });
    for (const r of rows) assert.doesNotMatch(r.finding + " " + r.next, /(Fortinet|Palo Alto|Cisco|Zscaler|Cloudflare|Microsoft|Google|Okta|AWS|Azure).*(supports|is post-quantum|is quantum-safe)/i);
  }
});

// A fake estate_scans table with one stored report.
function store() {
  const row = { id: 7, domain: "firm.co.uk", created_at: "2026-12-27T19:30:00Z", result: { summary: { https: 3 }, hosts: [] } };
  return {
    row, updates: [],
    async findByToken(t) { return t === "tok_abcdefghijklmnopqrstuv" ? row : null; },
    async update(id, patch) { this.updates.push(patch); Object.assign(row, patch); },
  };
}
function call(handler, req) {
  const res = { statusCode: 200, headers: {}, body: null,
    setHeader(k, v) { this.headers[k] = v; }, status(c) { this.statusCode = c; return this; },
    json(o) { this.body = o; return this; }, end() { return this; } };
  return handler({ headers: { host: "pqc.test" }, query: {}, socket: {}, ...req }, res).then(() => res);
}

test("API: answers are saved with the report, assessed, and the owner is told", async () => {
  process.env.NOTIFY_EMAIL = "owner@diarka.test";
  const st = store(), sent = [];
  const h = makeHandler({ estates: st, send: async (m) => { sent.push(m); }, now: () => Date.parse("2026-12-27T20:00:00Z") });

  const r = await call(h, { method: "POST", body: { token: "tok_abcdefghijklmnopqrstuv", answers: FULL } });
  assert.strictEqual(r.statusCode, 200);
  assert.strictEqual(r.body.status, "saved");
  assert.strictEqual(st.row.result.insideView.saves, 1);
  assert.strictEqual(st.row.result.insideView.assessment.attention, 5);
  assert.strictEqual(st.row.result.summary.https, 3, "the scan result is kept");
  assert.strictEqual(sent.length, 1);
  assert.match(sent[0].subject, /^Inside view answered: firm\.co\.uk \(DQE-TOK_ABCD\)/);
  assert.match(sent[0].text, /Risk window: Exposed today \(data secret until ~2051\)/);
  assert.match(sent[0].text, /owner: Nobody yet/);

  const again = await call(h, { method: "POST", body: { token: "tok_abcdefghijklmnopqrstuv", answers: { owner: "named" } } });
  assert.strictEqual(again.statusCode, 200);
  assert.strictEqual(st.row.result.insideView.saves, 2);
  assert.deepStrictEqual(st.row.result.insideView.answers, { owner: "named" }, "a new save replaces the old answers");
  assert.match(sent[1].subject, /^Inside view updated/);

  for (let i = 0; i < 3; i++) await call(h, { method: "POST", body: { token: "tok_abcdefghijklmnopqrstuv", answers: { owner: "named" } } });
  const limited = await call(h, { method: "POST", body: { token: "tok_abcdefghijklmnopqrstuv", answers: { owner: "named" } } });
  assert.strictEqual(limited.statusCode, 429);
  assert.strictEqual(limited.body.code, "SAVE_LIMIT");
});

test("API: bad token, unknown report and invalid answers are refused without saving", async () => {
  const st = store();
  const h = makeHandler({ estates: st, send: async () => {} });
  assert.strictEqual((await call(h, { method: "POST", body: { token: "short", answers: FULL } })).statusCode, 400);
  assert.strictEqual((await call(h, { method: "POST", body: { token: "tok_zzzzzzzzzzzzzzzzzzzzzz", answers: FULL } })).statusCode, 404);
  const bad = await call(h, { method: "POST", body: { token: "tok_abcdefghijklmnopqrstuv", answers: { lifetime: "<script>" } } });
  assert.strictEqual(bad.statusCode, 422);
  assert.strictEqual(st.updates.length, 0);
});

test("API: a failed owner email doesn't lose the answers", async () => {
  process.env.NOTIFY_EMAIL = "owner@diarka.test";
  const st = store();
  const h = makeHandler({ estates: st, send: async () => { throw new Error("resend down"); } });
  const r = await call(h, { method: "POST", body: { token: "tok_abcdefghijklmnopqrstuv", answers: { owner: "nobody" } } });
  assert.strictEqual(r.statusCode, 200);
  assert.ok(st.row.result.insideView);
});

test("API: GET returns the questions with the report", async () => {
  const st = store();
  st.update = async () => {};
  const h = makeHandler({ estates: st });
  const r = await call(h, { method: "GET", query: { t: "tok_abcdefghijklmnopqrstuv" } });
  assert.strictEqual(r.statusCode, 200);
  assert.strictEqual(r.body.questions.length, 8);
  assert.strictEqual(r.body.questions[0].id, "lifetime");
});
