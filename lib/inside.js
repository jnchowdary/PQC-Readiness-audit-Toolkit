// lib/inside.js — the "inside view": eight self-declared questions a visitor
// can answer on their estate report, and the assessment built from them.
//
// The answers are the visitor's own and are never verified, so every result
// built from them is labelled "your answers, not verified". Removing that
// label is what a paid audit does.
//
// Each question maps to one of the 11 areas of Diarka's discovery
// questionnaire (see AREAS in lib/providers.js), so the report's coverage grid
// can show which areas the visitor has answered for.
//
// Wording rules for the findings below: say only what the answer itself
// supports. Never state a vendor's post-quantum status; tell the visitor what
// to ask and why.

const DK = { v: "dont_know", label: "Don't know" };

const QUESTIONS = [
  {
    id: "lifetime", area: "data", type: "single",
    text: "How long must your most sensitive data stay confidential?",
    help: "Think of the longest-lived records you hold: contracts, health or financial records, intellectual property, personal data.",
    options: [
      { v: "lt2", label: "Less than 2 years" },
      { v: "y2_5", label: "2 to 5 years" },
      { v: "y5_10", label: "5 to 10 years" },
      { v: "y10_25", label: "10 to 25 years" },
      { v: "gt25", label: "More than 25 years" },
      DK,
    ],
  },
  {
    id: "regulated", area: "data", type: "multi",
    text: "Which kinds of sensitive data do you hold? Tick all that apply.",
    options: [
      { v: "personal", label: "Personal data about customers or staff" },
      { v: "health", label: "Health or medical records" },
      { v: "payment", label: "Payment card data" },
      { v: "financial", label: "Regulated financial data" },
      { v: "government", label: "Government or defence contract data" },
      { v: "legal", label: "Legally privileged material" },
      { v: "ip", label: "Intellectual property or trade secrets" },
      { v: "none", label: "None of these" },
    ],
  },
  {
    id: "remote", area: "internal", type: "single",
    text: "How do staff reach internal systems remotely?",
    options: [
      { v: "vpn", label: "A VPN or firewall appliance (for example Fortinet, Palo Alto, Cisco, SonicWall)" },
      { v: "ztna", label: "A cloud zero-trust or SASE service (for example Zscaler, Cloudflare, Netskope)" },
      { v: "rdp", label: "Remote desktop or a virtual desktop service" },
      { v: "none", label: "No remote access to internal systems" },
      DK,
    ],
  },
  {
    id: "identity", area: "identity", type: "single",
    text: "What do staff sign in with?",
    options: [
      { v: "entra", label: "Microsoft Entra ID (Microsoft 365)" },
      { v: "google", label: "Google Workspace" },
      { v: "okta", label: "Okta or another cloud identity provider" },
      { v: "ad", label: "Our own Active Directory, on our own servers" },
      { v: "hybrid", label: "A mix of our own Active Directory and a cloud provider" },
      DK,
    ],
  },
  {
    id: "pki", area: "pki", type: "single",
    text: "Do you run your own certificate authority for internal systems?",
    options: [
      { v: "adcs", label: "Yes, Microsoft Active Directory Certificate Services" },
      { v: "other", label: "Yes, another product or a managed internal PKI" },
      { v: "no", label: "No" },
      DK,
    ],
  },
  {
    id: "keys", area: "keys", type: "single",
    text: "Where are your most important encryption keys kept?",
    options: [
      { v: "cloud_kms", label: "A cloud key service (AWS KMS, Azure Key Vault, Google Cloud KMS)" },
      { v: "hsm", label: "Hardware security modules we run ourselves" },
      { v: "app", label: "Inside applications, configuration files or servers" },
      { v: "supplier", label: "Our suppliers manage them for us" },
      DK,
    ],
  },
  {
    id: "software", area: "apps", type: "single",
    text: "Do you build software, or sign code or documents?",
    options: [
      { v: "customer", label: "Yes, software or signed documents that customers use" },
      { v: "internal", label: "Yes, for internal use only" },
      { v: "no", label: "No" },
      DK,
    ],
  },
  {
    id: "owner", area: "governance", type: "single",
    text: "Who owns post-quantum migration in your organisation?",
    options: [
      { v: "named_budget", label: "A named person, with a budget" },
      { v: "named", label: "A named person, but no budget yet" },
      { v: "nobody", label: "Nobody yet" },
      DK,
    ],
  },
];

const BY_ID = Object.fromEntries(QUESTIONS.map(q => [q.id, q]));
const label = (id, v) => ((BY_ID[id].options.find(o => o.v === v) || {}).label || v);

// Checks and cleans submitted answers. Unanswered questions are allowed
// (recorded as missing), unknown questions or values are refused.
// Returns {ok:true, answers} or {ok:false, error}.
function validate(input) {
  if (!input || typeof input !== "object" || Array.isArray(input)) return { ok: false, error: "No answers received" };
  const out = {};
  for (const [id, raw] of Object.entries(input)) {
    const q = BY_ID[id];
    if (!q) return { ok: false, error: "Unknown question: " + String(id).slice(0, 40) };
    const allowed = new Set(q.options.map(o => o.v));
    if (q.type === "multi") {
      if (!Array.isArray(raw) || raw.length > q.options.length) return { ok: false, error: "Invalid answer for " + id };
      const vals = [...new Set(raw.map(String))];
      if (!vals.every(v => allowed.has(v))) return { ok: false, error: "Invalid answer for " + id };
      if (vals.includes("none") && vals.length > 1) return { ok: false, error: "\"None of these\" can't be combined with other answers" };
      if (vals.length) out[id] = vals;
    } else {
      if (raw === "" || raw == null) continue;
      if (typeof raw !== "string" || !allowed.has(raw)) return { ok: false, error: "Invalid answer for " + id };
      out[id] = raw;
    }
  }
  if (!Object.keys(out).length) return { ok: false, error: "Answer at least one question" };
  return { ok: true, answers: out };
}

// Upper end of each confidentiality range, in years.
const LIFETIME_YEARS = { lt2: 2, y2_5: 5, y5_10: 10, y10_25: 25, gt25: 25 };
const SENSITIVE = ["health", "payment", "financial", "government", "legal"];

// The risk window: how far into the future today's data must stay secret,
// set against the NCSC milestones. Deliberately makes no prediction about
// when a capable quantum computer will exist.
function riskWindow(lifetime, year) {
  if (!lifetime) return null;
  if (lifetime === "dont_know") return {
    level: "unknown", endYear: null,
    title: "Not known yet",
    text: "You don't yet know how long your data must stay confidential. That decides what to migrate first, so it's the first question a cryptographic inventory answers.",
  };
  const years = LIFETIME_YEARS[lifetime];
  const endYear = year + years;
  const until = lifetime === "gt25" ? `beyond ${endYear}` : `until about ${endYear}`;
  if (endYear <= 2030) return {
    level: "lower", endYear,
    title: "Lower",
    text: `Data you create today must stay confidential ${until}, before the NCSC's 2031 milestone. Harvest-now-decrypt-later matters less for this data, but identity and signatures still need migrating by 2035.`,
  };
  if (endYear <= 2035) return {
    level: "rising", endYear,
    title: "Rising",
    text: `Data you create today must stay confidential ${until}, inside the period the NCSC's migration timeline is built around. Upgrade key exchange on the systems that carry this data first.`,
  };
  return {
    level: "exposed", endYear,
    title: "Exposed today",
    text: `Data you create today must stay confidential ${until}, past 2035, when the NCSC expects migration to be complete. Anything recorded today over a classical connection could be decrypted within its confidentiality period if a capable quantum computer arrives in that time. Key exchange on the systems that carry it is your first priority.`,
  };
}

// One row per area answered: {area, question, answer, status, finding, next}.
// status: "attention" (needs action), "supplier" (depends on a supplier),
// "ok" (nothing urgent), "unknown" (answered "don't know").
function areaRows(a) {
  const rows = [];
  const push = (id, status, finding, next) => {
    const v = a[id];
    rows.push({ id, area: BY_ID[id].area, question: BY_ID[id].text, answer: Array.isArray(v) ? v.map(x => label(id, x)).join("; ") : label(id, v), status, finding, next });
  };

  if (a.lifetime) {
    const long = ["y10_25", "gt25"].includes(a.lifetime);
    if (a.lifetime === "dont_know") push("lifetime", "unknown", "Confidentiality periods aren't known.", "Agree retention and confidentiality periods for your main record types.");
    else if (long) push("lifetime", "attention", "Some data must stay secret for a decade or more, so harvest-now-decrypt-later applies to it today.", "List the systems that store or carry this data. They go first in the migration plan.");
    else push("lifetime", "ok", "Confidentiality periods end within the decade.", "Confirm no record type has a longer period than this.");
  }
  if (a.regulated) {
    const hits = a.regulated.filter(v => SENSITIVE.includes(v));
    if (a.regulated.includes("none")) push("regulated", "ok", "No especially sensitive data declared.", "Confirm with your data protection lead.");
    else if (hits.length) push("regulated", "attention", "You hold regulated or highly sensitive data, which raises the cost of a future breach of today's recordings.", "Map where this data travels: those connections need post-quantum key exchange first.");
    else push("regulated", "ok", "Sensitive data is limited to personal data or intellectual property.", "Include where this data travels in the inventory.");
  }
  if (a.remote) {
    if (a.remote === "dont_know") push("remote", "unknown", "How remote access works isn't known.", "Find out which product carries remote access: it's one of the most exposed connections you have.");
    else if (a.remote === "vpn") push("remote", "supplier", "Remote access runs through a VPN or firewall appliance. These connections carry staff sessions that can be recorded and stored today.", "Ask the vendor which firmware version adds hybrid ML-KEM, and when you can deploy it.");
    else if (a.remote === "ztna") push("remote", "supplier", "Remote access runs through a cloud zero-trust provider, so it controls the encryption.", "Ask the provider to confirm in writing whether its connections use post-quantum key exchange today.");
    else if (a.remote === "rdp") push("remote", "attention", "Remote desktop sessions carry everything staff see and type.", "Confirm what protects these sessions end to end, and who controls it.");
    else push("remote", "ok", "No remote access to internal systems declared.", "Check for forgotten remote access, such as supplier support tools.");
  }
  if (a.identity) {
    if (a.identity === "dont_know") push("identity", "unknown", "The identity system isn't known.", "Identify it: every sign-in depends on its cryptography.");
    else if (a.identity === "ad") push("identity", "attention", "Your own Active Directory means your team owns the migration of its sign-in and directory protocols.", "Include domain controllers, LDAPS and Kerberos in the inventory.");
    else if (a.identity === "hybrid") push("identity", "attention", "Sign-in is split between your own Active Directory and a cloud provider, so both need a plan.", "Inventory your own domain controllers and ask the cloud provider for its post-quantum roadmap.");
    else push("identity", "supplier", "Sign-in is run by a cloud provider, which controls most of its cryptography.", "Ask the provider for its post-quantum roadmap for sign-in and tokens.");
  }
  if (a.pki) {
    if (a.pki === "dont_know") push("pki", "unknown", "Whether you run an internal certificate authority isn't known.", "Find out: internal certificates usually outnumber public ones.");
    else if (a.pki === "no") push("pki", "ok", "No internal certificate authority declared.", "Confirm no system issues its own certificates, such as firewalls or device management.");
    else push("pki", "attention", "Your own certificate authority signs internal identities with classical keys, and you control its migration.", "Count the certificates it has issued and the systems that trust it. That sets the size of the job before 2035.");
  }
  if (a.keys) {
    if (a.keys === "dont_know") push("keys", "unknown", "Where the important keys live isn't known.", "Locating keys is the core of a cryptographic inventory.");
    else if (a.keys === "app") push("keys", "attention", "Keys kept in applications or configuration files are hard to find and hard to replace.", "Find them first: you can't migrate keys you can't locate.");
    else if (a.keys === "hsm") push("keys", "attention", "Your own hardware security modules hold the keys, so their firmware decides what algorithms you can use.", "Ask the HSM vendor which firmware supports ML-KEM and ML-DSA, and plan the upgrade.");
    else push("keys", "supplier", "A cloud service or supplier holds the keys, so it controls the algorithms.", "Ask for its post-quantum roadmap in writing.");
  }
  if (a.software) {
    if (a.software === "dont_know") push("software", "unknown", "Whether you sign code or documents isn't known.", "Check with development and legal teams.");
    else if (a.software === "customer") push("software", "attention", "Signatures your customers rely on may need to stay valid for years.", "List every signing key and how long its signatures must be trusted.");
    else if (a.software === "internal") push("software", "attention", "Internal signing keys are part of the inventory.", "List the signing keys and the systems that check them.");
    else push("software", "ok", "No code or document signing declared.", "Confirm with your development team.");
  }
  if (a.owner) {
    if (a.owner === "dont_know") push("owner", "unknown", "Nobody is known to own this.", "Find out before planning anything else.");
    else if (a.owner === "nobody") push("owner", "attention", "Nobody owns post-quantum migration yet.", "Name an owner. The NCSC's 2028 milestone needs a plan, and a plan needs an owner.");
    else if (a.owner === "named") push("owner", "attention", "There's an owner, but no budget.", "Budget for the 2028 inventory: it's the first deliverable.");
    else push("owner", "ok", "There's a named owner with a budget.", "Use the budget on the inventory first.");
  }
  return rows;
}

// The full assessment stored with the report.
function assess(answers, { year = new Date().getUTCFullYear() } = {}) {
  const rows = areaRows(answers);
  const count = (s) => rows.filter(r => r.status === s).length;
  return {
    answered: Object.keys(answers).length,
    total: QUESTIONS.length,
    // Areas with at least one real answer; "don't know" alone doesn't count as covered.
    areas: [...new Set(rows.filter(r => r.status !== "unknown").map(r => r.area))],
    rows,
    attention: count("attention"),
    supplier: count("supplier"),
    unknown: count("unknown"),
    ok: count("ok"),
    riskWindow: riskWindow(answers.lifetime, year),
    owner: answers.owner || null,
  };
}

// Short lines for the owner's notification email.
function ownerLines(view) {
  const a = view.answers || {}, s = view.assessment || {};
  const lines = QUESTIONS.filter(q => a[q.id]).map(q => {
    const v = a[q.id];
    return `  ${q.id}: ${Array.isArray(v) ? v.map(x => label(q.id, x)).join("; ") : label(q.id, v)}`;
  });
  return [
    `Answered: ${s.answered} of ${s.total}   Attention: ${s.attention}   Supplier: ${s.supplier}   Unknown: ${s.unknown}   OK: ${s.ok}`,
    `Risk window: ${s.riskWindow ? s.riskWindow.title + (s.riskWindow.endYear ? " (data secret until ~" + s.riskWindow.endYear + ")" : "") : "not answered"}`,
    ...lines,
  ];
}

module.exports = { QUESTIONS, validate, assess, riskWindow, areaRows, ownerLines, label };
