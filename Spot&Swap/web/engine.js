// Spot&Swap detection engine (browser). Mirrors api/detector.py.
// Runs 100% on the device: nothing is sent anywhere.
const TD = (() => {
  const STATES = "Selangor|Johor|Kedah|Kelantan|Melaka|Malacca|Negeri Sembilan|Pahang|Perak|Perlis|Pulau Pinang|Penang|Sabah|Sarawak|Terengganu|Kuala Lumpur|Putrajaya|Labuan";
  const HEALTH = "asthma|diabetes|hypertension|depression|anxiety|bipolar|schizophrenia|ADHD|autism|HIV|AIDS|hepatitis|cancer|tuberculosis|epilepsy|pregnant|pregnancy|miscarriage|kemurungan|kebimbangan|kencing manis|darah tinggi|mengandung|hamil|barah|kanser|medical report|laporan perubatan|prescription|preskripsi|psychiatrist|pakar psikiatri|therapy session|mental health|kesihatan mental";

  const luhn = d => { let t = 0, alt = false; for (let i = d.length - 1; i >= 0; i--) { let n = +d[i]; if (alt) { n *= 2; if (n > 9) n -= 9; } t += n; alt = !alt; } return t % 10 === 0; };
  const digits = v => v.replace(/\D/g, "");
  const validCard = v => { const d = digits(v); return d.length >= 13 && d.length <= 19 && luhn(d); };
  const validIC = v => { const d = digits(v); if (d.length !== 12) return false; const m = +d.slice(2, 4), day = +d.slice(4, 6); if (m < 1 || m > 12 || day < 1) return false; return day <= new Date(2000, m, 0).getDate(); }; // real calendar date; 2000 is a leap year so 29 Feb is allowed
  const validBank = v => { const n = digits(v).length; return n >= 8 && n <= 17; };

  const RULES = [
    { type: "API_KEY", label: "API key or secret token", sev: "critical", re: /\b(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,}|AIza[0-9A-Za-z_-]{30,}|xox[bap]-[A-Za-z0-9-]{10,})/g },
    { type: "PASSWORD", label: "Password or PIN", sev: "critical", g: 1, re: /\b(?:password|passwd|pwd|kata ?laluan|passcode)\b(?:\s+(?:saya|anda|aku))?\s*(?::|=|\bis\b|\bialah\b|\badalah\b)\s*([^\s,;]{3,})/gi },
    // PIN values are digits only, so "my pin is broken" is not flagged.
    { type: "PASSWORD", label: "Password or PIN", sev: "critical", g: 1, re: /\bPIN\b(?:\s+(?:saya|anda|aku|number|no\.?|code))?\s*(?::|=|\bis\b|\bialah\b|\badalah\b)?\s*(\d{4,8})\b/gi },
    { type: "OTP", label: "OTP / TAC code", sev: "critical", g: 1, re: /\b(?:OTP|TAC|verification code|kod pengesahan|security code)\b\D{0,20}?(\d{4,8})\b/gi },
    { type: "CARD", label: "Bank card number", sev: "critical", re: /\b(?:\d[ -]?){12,18}\d\b/g, ok: validCard },
    { type: "IC", label: "MyKad (IC) number", sev: "critical", re: /\b\d{6}-?\d{2}-?\d{4}\b/g, ok: validIC },
    { type: "PASSPORT", label: "Passport number", sev: "critical", re: /\b[AHK]\d{8}\b/g },
    { type: "BANK_ACC", label: "Bank account number", sev: "critical", g: 1, re: /\b(?:account|acc|a\/c|akaun)\b(?:\s*(?:no\.?|number|num|#))?\s*(?:is|:|=|ialah)?\s*(\d[\d -]{6,20}\d)/gi, ok: validBank },
    { type: "PHONE", label: "Phone number", sev: "high", re: /(?<![\d+])(?:(?:\+?60[ -]?|0)(?:1\d|[3-9])[- ]?\d{3,4}[- ]?\d{4}|\(0[3-9]\) ?\d{3,4}[- ]?\d{4})(?!\d)/g }, // 012-345 6789, +6012..., +60 12..., 03-..., +60 3-..., (03) 2345 6789
    { type: "EMAIL", label: "Email address", sev: "high", re: /\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}\b/g }, // length limits keep long documents fast
    { type: "ADDRESS", label: "Home address", sev: "high", re: new RegExp("\\b(?:No\\.?\\s*\\d+[A-Za-z]?\\s*,\\s*)?(?:Jalan|Jln|Lorong|Lrg|Taman|Tmn|Persiaran|Lebuh|Kampung|Kg)\\b(?:[^\\n]|\\n(?![ \\t]*\\r?\\n)){0,90}?\\b\\d{5}\\b[ ,]*[A-Za-z]+(?: [A-Za-z]+)?(?:,\\s*(?:" + STATES + "))?", "gi") },
    { type: "HEALTH", label: "Health information", sev: "high", re: new RegExp("\\b(?:" + HEALTH + ")\\b", "gi") },
    { type: "NAME", label: "Full name", sev: "medium", g: 1, re: /\b(?:[Mm]y name is|I am|I'm|[Nn]ama saya|[Ss]aya ialah|(?:[Nn]ame|NAME|(?:[Nn]ama|NAMA)(?:[ \t]+(?:[Pp]enuh|PENUH))?)[ \t]*:)\s+((?:(?:[A-Z]|Mohd|Muhd|Md|Abd|Hj|Hjh|Dr)\.|[A-Z][a-zA-Z'@-]+)(?:[ \t]+(?:(?:binti|bin|bte|bt|a\/l|a\/p|A\/L|A\/P)\b|(?:(?:[A-Z]|Mohd|Muhd|Md|Abd|Hj|Hjh|Dr)\.|[A-Z][a-zA-Z'@-]+))){1,5})/g }, // name parts joined by spaces/tabs only, so a form's next line is never swallowed; "." only after an initial or abbreviation
    { type: "STUDENT_ID", label: "Student / matric number", sev: "medium", g: 1, re: /\b(?:matric(?:\s*(?:no|number|num))?|no\.?\s*matrik|student\s*(?:id|no|number))\b\.?\s*(?:is|:|=)?\s*((?=[A-Z]*\d)[A-Z0-9]{5,12})\b/gi }, // must contain a digit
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
    HIDDEN: ["You marked this as private, so it is swapped for a placeholder like the rest.", "Delete that chat, and think about who could misuse what you marked."],
  };
  // Text the user selected and asked to hide. Not a pattern rule: it is matched
  // literally (any case) after the rules run, and only fills gaps between their findings.
  const HIDDEN_RULE = { type: "HIDDEN", label: "Hidden by you", sev: "medium" }, MAX_HIDE_TERMS = 50, MAX_HIDE_TERM_CHARS = 200;
  const ALNUM = /[\p{L}\p{N}]/u, isSpace = ch => /\s/.test(ch);
  // The parts of span not covered by any blocked span.
  function subtract([s0, e0], blocked) {
    let parts = [[s0, e0]];
    for (const [bs, be] of blocked) {
      const nxt = [];
      for (const [s, e] of parts) {
        if (be <= s || bs >= e) { nxt.push([s, e]); continue; }
        if (s < bs) nxt.push([s, bs]);
        if (be < e) nxt.push([be, e]);
      }
      parts = nxt;
    }
    return parts;
  }
  // Every occurrence (any case) of each term, minus what is already covered. Where a term
  // overlaps a finding, only the uncovered parts are added, so nothing of the selection leaks.
  function hiddenSpans(text, norm, pos, terms, blocked) {
    blocked = [...blocked]; const spans = [];
    const unique = [...new Set(terms)].slice(0, MAX_HIDE_TERMS).sort((a, b) => b.length - a.length); // longer phrases first
    for (const term of unique) {
      const needle = normalise(term.slice(0, MAX_HIDE_TERM_CHARS)).norm.trim();
      if (!ALNUM.test(needle)) continue;
      const re = new RegExp(needle.replace(/[\\^$.*+?()[\]{}|\/]/g, "\\$&"), "giu");
      for (const m of norm.matchAll(re)) {
        const s = pos[m.index], e = pos[m.index + m[0].length - 1] + 1;
        for (let [fs, fe] of subtract([s, e], blocked)) {
          while (fs < fe && isSpace(text[fs])) fs++;
          while (fe > fs && isSpace(text[fe - 1])) fe--;
          if (ALNUM.test(text.slice(fs, fe))) { spans.push([fs, fe]); blocked.push([fs, fe]); }
        }
      }
    }
    return spans;
  }
  const GENERAL = [
    "Delete that conversation in the AI app.",
    "Turn off chat history or 'use my data to improve the model' in the AI app's settings.",
    "Check you didn't create a public share link for that chat.",
  ];
  const POINTS = { critical: 30, high: 15, medium: 8 };

  const mask = v => v.length <= 4 ? "*".repeat(v.length) : v.slice(0, 2) + v.slice(2, -2).replace(/[^\s\-@.]/g, "*") + v.slice(-2);

  // Text copied from Word, PDFs and web pages often uses look-alike characters
  // that would hide a value from the rules, e.g. "012\u00a0345\u20116789".
  // Rules run on a normalised copy; findings are mapped back to the original text.
  const SPACE_LIKE = /[\u00a0\u1680\u2000-\u200a\u202f\u205f\u3000]/, LINE_LIKE = /[\u2028\u2029]/;
  const DASH_LIKE = /[\u2010-\u2015\u2212\ufe63\uff0d]/, INVISIBLE = /[\u00ad\u200b-\u200d\u2060\ufeff]/;
  function normalise(text) {
    let out = ""; const pos = [];
    for (let i = 0; i < text.length; i++) {
      let ch = text[i];
      if (INVISIBLE.test(ch)) continue;
      if (SPACE_LIKE.test(ch)) ch = " ";
      else if (LINE_LIKE.test(ch)) ch = "\n";
      else if (DASH_LIKE.test(ch)) ch = "-";
      else if (ch >= "\uff10" && ch <= "\uff19") ch = String.fromCharCode(ch.charCodeAt(0) - 0xff10 + 48); // full-width digits
      out += ch; pos.push(i);
    }
    pos.push(text.length);
    return { norm: out, pos };
  }

  // hide: extra text the user wants hidden.
  function scan(text, hide = []) {
    const { norm, pos } = normalise(text);
    // Placeholders from an earlier redact() are not sensitive. Without this,
    // "password: [PASSWORD_1]" would be flagged again when safe text is re-scanned.
    const placeholders = [...norm.matchAll(/\[([A-Z_]+_\d+)\]/g)].map(m => [m.index, m.index + m[0].length]);
    const raw = [];
    RULES.forEach((r, pri) => {
      const re = new RegExp(r.re.source, r.re.flags.includes("d") ? r.re.flags : r.re.flags + "d");
      let m;
      while ((m = re.exec(norm))) {
        if (m[0] === "") { re.lastIndex++; continue; }
        const g = r.g || 0;
        if (!m[g]) continue;
        const [ns, ne] = m.indices[g];
        if (r.ok && !r.ok(m[g])) continue;
        if (placeholders.some(([ps, pe]) => ns < pe && ne > ps)) continue;
        // Back to positions in the original text; the value is the original
        // characters, so redaction also removes any invisible ones inside it.
        const s = pos[ns], e = pos[ne - 1] + 1;
        raw.push({ s, e, pri, r, val: text.slice(s, e) });
      }
    });
    raw.sort((a, b) => a.pri - b.pri || (b.e - b.s) - (a.e - a.s));
    const taken = [], kept = [];
    for (const x of raw) {
      if (taken.some(([s, e]) => x.s < e && x.e > s)) continue;
      taken.push([x.s, x.e]); kept.push(x);
    }
    if (hide.length) {
      // Only findings that get a placeholder block hidden text. A warning-only item
      // (e.g. "CONFIDENTIAL") inside the selection is hidden too, and its warning dropped.
      const held = [...kept.filter(x => x.r.redactable !== false).map(x => [x.s, x.e]), ...placeholders.map(([s, e]) => [pos[s], pos[e - 1] + 1])];
      const spans = hiddenSpans(text, norm, pos, hide, held);
      for (let i = kept.length - 1; i >= 0; i--) {
        const x = kept[i];
        if (x.r.redactable === false && spans.some(([s, e]) => x.s < e && x.e > s)) kept.splice(i, 1);
      }
      for (const [s, e] of spans) kept.push({ s, e, r: HIDDEN_RULE, val: text.slice(s, e) });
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
