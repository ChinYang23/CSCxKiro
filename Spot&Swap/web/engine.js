// Spot&Swap detection engine (browser). Mirrors api/detector.py.
// Runs 100% on the device: nothing is sent anywhere.
const TD = (() => {
  const STATES = "Selangor|Johor|Kedah|Kelantan|Melaka|Malacca|Negeri Sembilan|Pahang|Perak|Perlis|Pulau Pinang|Penang|Sabah|Sarawak|Terengganu|Kuala Lumpur|Putrajaya|Labuan";
  const HEALTH = "asthma|diabetes|hypertension|depression|anxiety|bipolar|schizophrenia|ADHD|autism|HIV|AIDS|hepatitis|cancer|tuberculosis|epilepsy|pregnant|pregnancy|miscarriage|kemurungan|kebimbangan|kencing manis|darah tinggi|mengandung|hamil|barah|kanser|medical report|laporan perubatan|prescription|preskripsi|psychiatrist|pakar psikiatri|therapy session|mental health|kesihatan mental";

  const luhn = d => { let t = 0, alt = false; for (let i = d.length - 1; i >= 0; i--) { let n = +d[i]; if (alt) { n *= 2; if (n > 9) n -= 9; } t += n; alt = !alt; } return t % 10 === 0; };
  const digits = v => v.replace(/\D/g, "");
  const validCard = v => { const d = digits(v); return d.length >= 13 && d.length <= 19 && luhn(d); };
  const validIC = v => { const d = digits(v); if (d.length !== 12) return false; const m = +d.slice(2, 4), day = +d.slice(4, 6); return m >= 1 && m <= 12 && day >= 1 && day <= 31; };
  const validBank = v => { const n = digits(v).length; return n >= 8 && n <= 17; };

  const RULES = [
    { type: "API_KEY", label: "API key or secret token", sev: "critical", re: /\b(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,}|AIza[0-9A-Za-z_-]{30,}|xox[bap]-[A-Za-z0-9-]{10,})/g },
    { type: "PASSWORD", label: "Password or PIN", sev: "critical", g: 1, re: /\b(?:password|passwd|pwd|kata ?laluan|passcode|PIN)\b\s*(?::|=|\bis\b|\bialah\b|\badalah\b)\s*([^\s,;]{3,})/gi },
    { type: "OTP", label: "OTP / TAC code", sev: "critical", g: 1, re: /\b(?:OTP|TAC|verification code|kod pengesahan|security code)\b\D{0,20}?(\d{4,8})\b/gi },
    { type: "CARD", label: "Bank card number", sev: "critical", re: /\b(?:\d[ -]?){12,18}\d\b/g, ok: validCard },
    { type: "IC", label: "MyKad (IC) number", sev: "critical", re: /\b\d{6}-?\d{2}-?\d{4}\b/g, ok: validIC },
    { type: "PASSPORT", label: "Passport number", sev: "critical", re: /\b[AHK]\d{8}\b/g },
    { type: "BANK_ACC", label: "Bank account number", sev: "critical", g: 1, re: /\b(?:account|acc|a\/c|akaun)\b(?:\s*(?:no\.?|number|num|#))?\s*(?:is|:|=|ialah)?\s*(\d[\d -]{6,20}\d)/gi, ok: validBank },
    { type: "PHONE", label: "Phone number", sev: "high", re: /(?<![\d+])(?:\+?6?01\d[- ]?\d{3,4}[- ]?\d{4}|0[3-9][- ]?\d{3,4}[- ]?\d{4})(?!\d)/g },
    { type: "EMAIL", label: "Email address", sev: "high", re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g },
    { type: "ADDRESS", label: "Home address", sev: "high", re: new RegExp("\\b(?:No\\.?\\s*\\d+[A-Za-z]?\\s*,\\s*)?(?:Jalan|Jln|Lorong|Lrg|Taman|Tmn|Persiaran|Lebuh|Kampung|Kg)\\b[^\\n]{0,90}?\\b\\d{5}\\b[ ,]*[A-Za-z]+(?: [A-Za-z]+)?(?:,\\s*(?:" + STATES + "))?", "gi") },
    { type: "HEALTH", label: "Health information", sev: "high", re: new RegExp("\\b(?:" + HEALTH + ")\\b", "gi") },
    { type: "NAME", label: "Full name", sev: "medium", g: 1, re: /(?:[Mm]y name is|I am|I'm|[Nn]ama saya|[Ss]aya ialah|[Nn]ame\s*:|[Nn]ama\s*:)\s+([A-Z][a-zA-Z'@.-]+(?:\s+(?:(?:binti|bin|bte|bt|a\/l|a\/p)\b|[A-Z][a-zA-Z'@.-]+)){1,5})/g },
    { type: "STUDENT_ID", label: "Student / matric number", sev: "medium", g: 1, re: /\b(?:matric(?:\s*no)?|no\.?\s*matrik|student\s*(?:id|no))\b\.?\s*(?:is|:|=)?\s*([A-Z0-9]{5,12})/gi },
    { type: "CONFIDENTIAL", label: "Confidential work material", sev: "medium", redactable: false, re: /\b(?:confidential|strictly private|internal only|internal use only|do not distribute|sulit|rahsia|under NDA)\b/gi },
  ];

  const EXPLAIN = {
    API_KEY: ["Anyone who sees this key can use your account and run up charges or read your data.", "Revoke the key in the provider's dashboard and create a new one."],
    PASSWORD: ["A password in a chat log is a password someone else can read if the log is stored, shared or your AI account is hacked.", "Change this password now and turn on two-factor authentication."],
    OTP: ["An OTP or TAC approves a bank transaction. Whoever holds it can move your money.", "If the code is still valid, call your bank immediately to block the transaction."],
    CARD: ["A card number can be used for online purchases and is a favourite target in data leaks.", "Call your bank to block the card and request a new one."],
    IC: ["Your MyKad number plus a selfie is enough to open bank or e-wallet accounts in your name, which is how mule accounts are made.", "Watch for accounts or loans you didn't open, and tell your bank if anything looks wrong."],
    PASSPORT: ["A passport number can be used for identity fraud and fake bookings.", "Watch for suspicious bookings or accounts and contact the Immigration Department if you suspect misuse."],
    BANK_ACC: ["Your account number plus your name and IC helps scammers impersonate you or the bank.", "Be extra careful with calls or messages that quote your account number back to you."],
    PHONE: ["Your number lets scammers call, message or target you with SIM-swap and WhatsApp takeover tricks.", "Expect targeted scam calls. Never share OTPs or WhatsApp codes with callers."],
    EMAIL: ["Your email can be used for targeted phishing and password-reset attacks.", "Watch for phishing emails that look personal, and make sure your email has two-factor authentication."],
    ADDRESS: ["Your home address shows where you live and can be used for fake parcel scams or worse.", "Be careful with delivery messages and strangers who know your address."],
    HEALTH: ["Health details are some of the most sensitive data you have and can be used for discrimination or blackmail.", "Delete the chat and turn off chat history or model training in the AI app's settings."],
    NAME: ["Your full name links everything else in the chat back to you.", "Combined with other details, expect more convincing scam messages."],
    STUDENT_ID: ["Your matric number can be used to get into student portals or impersonate you to the university.", "Change your student portal password and watch for odd emails from 'the university'."],
    CONFIDENTIAL: ["Pasting confidential work material into a public AI tool can break company rules or an NDA.", "Tell your supervisor or IT team so they can assess the leak."],
  };
  const GENERAL = [
    "Delete that conversation in the AI app.",
    "Turn off chat history or 'use my data to improve the model' in the AI app's settings.",
    "Check you didn't create a public share link for that chat.",
  ];
  const POINTS = { critical: 30, high: 15, medium: 8 };

  const mask = v => v.length <= 4 ? "*".repeat(v.length) : v.slice(0, 2) + v.slice(2, -2).replace(/[^\s\-@.]/g, "*") + v.slice(-2);

  function scan(text) {
    const raw = [];
    RULES.forEach((r, pri) => {
      const re = new RegExp(r.re.source, r.re.flags.includes("d") ? r.re.flags : r.re.flags + "d");
      let m;
      while ((m = re.exec(text))) {
        if (m[0] === "") { re.lastIndex++; continue; }
        const g = r.g || 0, val = m[g];
        if (!val) continue;
        const [s, e] = m.indices[g];
        if (r.ok && !r.ok(val)) continue;
        raw.push({ s, e, pri, r, val });
      }
    });
    raw.sort((a, b) => a.pri - b.pri || (b.e - b.s) - (a.e - a.s));
    const taken = [], kept = [];
    for (const x of raw) {
      if (taken.some(([s, e]) => x.s < e && x.e > s)) continue;
      taken.push([x.s, x.e]); kept.push(x);
    }
    kept.sort((a, b) => a.s - b.s);
    const count = {}, seen = new Map();
    const findings = kept.map((x, i) => {
      const red = x.r.redactable !== false;
      let ph = null;
      if (red) {
        const key = x.r.type + "\u0000" + x.val;
        if (!seen.has(key)) { count[x.r.type] = (count[x.r.type] || 0) + 1; seen.set(key, `[${x.r.type}_${count[x.r.type]}]`); }
        ph = seen.get(key);
      }
      return { id: i + 1, type: x.r.type, label: x.r.label, severity: x.r.sev, start: x.s, end: x.e, value: x.val, masked: mask(x.val), placeholder: ph, redactable: red, why: EXPLAIN[x.r.type][0], ifPasted: EXPLAIN[x.r.type][1] };
    });
    const pts = findings.reduce((a, f) => a + POINTS[f.severity], 0);
    const verdict = pts === 0 ? "safe" : pts < 20 ? "low" : pts < 45 ? "medium" : "high";
    return { findings, score: Math.min(100, pts), verdict };
  }

  function redact(text, result, keep = new Set()) {
    result = result || scan(text);
    let out = "", last = 0; const mapping = {};
    for (const f of result.findings) {
      if (!f.redactable || keep.has(f.id)) continue;
      out += text.slice(last, f.start) + f.placeholder;
      mapping[f.placeholder] = f.value; last = f.end;
    }
    return { safe: out + text.slice(last), mapping };
  }

  const restore = (text, mapping) => text.replace(/\[([A-Z_]+_\d+)\]/g, m => (m in mapping ? mapping[m] : m));

  function plan(result) {
    const order = { critical: 0, high: 1, medium: 2 }, done = new Set(), steps = GENERAL.map(t => ({ t, type: null }));
    [...result.findings].sort((a, b) => order[a.severity] - order[b.severity]).forEach(f => {
      if (!done.has(f.type)) { done.add(f.type); steps.push({ t: f.ifPasted, type: f.label }); }
    });
    return steps;
  }

  return { scan, redact, restore, plan, mask };
})();
if (typeof module !== "undefined") module.exports = TD;
