"""
Spot&Swap detection engine.

Finds personal and confidential data in text before it is pasted into an AI
chatbot, explains the risk, swaps values for placeholders like [IC_1], and
restores the originals in the AI's reply.

Pure Python, no dependencies. The web app (web/engine.js) mirrors these rules.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, asdict, field
from datetime import date

# ---------------------------------------------------------------------------
# Rule table
# ---------------------------------------------------------------------------
# Each rule: type, label, severity, regex, group (0 = whole match), validator,
# redactable (False = warning only, e.g. the word "CONFIDENTIAL").
# Order matters: earlier rules win when two matches overlap.

STATES = (
    "Selangor|Johor|Kedah|Kelantan|Melaka|Malacca|Negeri Sembilan|Pahang|Perak|"
    "Perlis|Pulau Pinang|Penang|Sabah|Sarawak|Terengganu|Kuala Lumpur|"
    "Putrajaya|Labuan"
)

HEALTH_TERMS = (
    "asthma|diabetes|hypertension|depression|anxiety|bipolar|schizophrenia|"
    "ADHD|autism|HIV|AIDS|hepatitis|cancer|tuberculosis|epilepsy|pregnant|"
    "pregnancy|miscarriage|kemurungan|kebimbangan|kencing manis|darah tinggi|"
    "mengandung|hamil|barah|kanser|medical report|laporan perubatan|"
    "prescription|preskripsi|psychiatrist|pakar psikiatri|therapy session|"
    "mental health|kesihatan mental"
)


# One word of a name. A full stop is only allowed after an initial or a common
# abbreviation, so "...binti Ahmad. IC 0304..." stops at "Ahmad".
NAME_PART = r"(?:(?:[A-Z]|Mohd|Muhd|Md|Abd|Hj|Hjh|Dr)\.|[A-Z][a-zA-Z'@-]+)"


def _luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def _valid_card(value: str) -> bool:
    d = re.sub(r"\D", "", value)
    return 13 <= len(d) <= 19 and _luhn_ok(d)


def _valid_ic(value: str) -> bool:
    d = re.sub(r"\D", "", value)
    if len(d) != 12:
        return False
    # Birth date must exist on the calendar. Year 2000 is a leap year, so 29 Feb is allowed.
    try:
        date(2000, int(d[2:4]), int(d[4:6]))
    except ValueError:
        return False
    return True


def _valid_bank(value: str) -> bool:
    return 8 <= len(re.sub(r"\D", "", value)) <= 17


RULES = [
    dict(type="API_KEY", label="API key or secret token", severity="critical",
         pattern=r"\b(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|"
                 r"ghp_[A-Za-z0-9]{30,}|AIza[0-9A-Za-z_-]{30,}|xox[bap]-[A-Za-z0-9-]{10,})"),
    dict(type="PASSWORD", label="Password or PIN", severity="critical", group=1,
         pattern=r"\b(?:password|passwd|pwd|kata ?laluan|passcode)\b(?:\s+(?:saya|anda|aku))?"
                 r"\s*(?::|=|\bis\b|\bialah\b|\badalah\b)\s*([^\s,;]{3,})",
         flags=re.I),
    # PIN values are digits only, so "my pin is broken" is not flagged.
    dict(type="PASSWORD", label="Password or PIN", severity="critical", group=1,
         pattern=r"\bPIN\b(?:\s+(?:saya|anda|aku|number|no\.?|code))?"
                 r"\s*(?::|=|\bis\b|\bialah\b|\badalah\b)?\s*(\d{4,8})\b",
         flags=re.I),
    dict(type="OTP", label="OTP / TAC code", severity="critical", group=1,
         pattern=r"\b(?:OTP|TAC|verification code|kod pengesahan|security code)\b"
                 r"\D{0,20}?(\d{4,8})\b",
         flags=re.I),
    dict(type="CARD", label="Bank card number", severity="critical",
         pattern=r"\b(?:\d[ -]?){12,18}\d\b", validator=_valid_card),
    dict(type="IC", label="MyKad (IC) number", severity="critical",
         pattern=r"\b\d{6}-?\d{2}-?\d{4}\b", validator=_valid_ic),
    dict(type="PASSPORT", label="Passport number", severity="critical",
         pattern=r"\b[AHK]\d{8}\b"),
    dict(type="BANK_ACC", label="Bank account number", severity="critical", group=1,
         pattern=r"\b(?:account|acc|a/c|akaun)\b(?:\s*(?:no\.?|number|num|#))?"
                 r"\s*(?:is|:|=|ialah)?\s*(\d[\d -]{6,20}\d)",
         flags=re.I, validator=_valid_bank),
    dict(type="PHONE", label="Phone number", severity="high",
         # 012-345 6789, +6012..., +60 12..., 03-2345 6789, +60 3-..., (03) 2345 6789
         pattern=r"(?<![\d+])(?:(?:\+?60[ -]?|0)(?:1\d|[3-9])[- ]?\d{3,4}[- ]?\d{4}"
                 r"|\(0[3-9]\) ?\d{3,4}[- ]?\d{4})(?!\d)"),
    dict(type="EMAIL", label="Email address", severity="high",
         # Length limits (RFC 5321) keep long documents fast: unbounded, a 50k run
         # of "a.a.a..." took ~3 s because every position re-scanned to the end.
         pattern=r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}\b"),
    dict(type="ADDRESS", label="Home address", severity="high",
         pattern=r"\b(?:No\.?\s*\d+[A-Za-z]?\s*,\s*)?(?:Jalan|Jln|Lorong|Lrg|Taman|Tmn|"
                 # may wrap over several lines (forms, letters) but not across a blank line
                 r"Persiaran|Lebuh|Kampung|Kg)\b(?:[^\n]|\n(?![ \t]*\r?\n)){0,90}?\b\d{5}\b[ ,]*[A-Za-z]+"
                 r"(?: [A-Za-z]+)?(?:,\s*(?:" + STATES + r"))?",
         flags=re.I),
    dict(type="HEALTH", label="Health information", severity="high",
         pattern=r"\b(?:" + HEALTH_TERMS + r")\b", flags=re.I),
    dict(type="NAME", label="Full name", severity="medium", group=1,
         # Name parts are joined by spaces/tabs only, so a form's next line is never swallowed.
         pattern=r"\b(?:[Mm]y name is|I am|I'm|[Nn]ama saya|[Ss]aya ialah|"
                 r"(?:[Nn]ame|NAME|(?:[Nn]ama|NAMA)(?:[ \t]+(?:[Pp]enuh|PENUH))?)[ \t]*:)"
                 r"\s+(" + NAME_PART + r"(?:[ \t]+(?:(?:binti|bin|bte|bt|a/l|a/p|A/L|A/P)\b"
                 r"|" + NAME_PART + r")){1,5})"),
    dict(type="STUDENT_ID", label="Student / matric number", severity="medium", group=1,
         pattern=r"\b(?:matric(?:\s*(?:no|number|num))?|no\.?\s*matrik|student\s*(?:id|no|number))\b\.?"
                 r"\s*(?:is|:|=)?\s*((?=[A-Z]*\d)[A-Z0-9]{5,12})\b",   # must contain a digit
         flags=re.I),
    dict(type="CONFIDENTIAL", label="Confidential work material", severity="medium",
         redactable=False,
         pattern=r"\b(?:confidential|strictly private|internal only|internal use only|"
                 r"do not distribute|sulit|rahsia|under NDA)\b",
         flags=re.I),
]

for r in RULES:
    # ASCII: \d, \b and \s mean the same here as in the browser engine.
    r["regex"] = re.compile(r["pattern"], r.get("flags", 0) | re.ASCII)

# Text copied from Word, PDFs and web pages often uses look-alike characters
# that would hide a value from the rules, e.g. "012\u00a0345\u20116789".
# Rules run on a normalised copy; findings are mapped back to the original text.
_SPACE_LIKE = "\u00a0\u1680" + "".join(map(chr, range(0x2000, 0x200B))) + "\u202f\u205f\u3000"
_LINE_LIKE = "\u2028\u2029"
_DASH_LIKE = "\u2010\u2011\u2012\u2013\u2014\u2015\u2212\ufe63\uff0d"
_INVISIBLE = "\u00ad\u200b\u200c\u200d\u2060\ufeff"


def _normalise(text: str) -> tuple[str, list[int]]:
    """Return (normalised text, pos) where pos[i] is the original index of
    normalised character i, plus one extra entry for the end of the text."""
    out: list[str] = []
    pos: list[int] = []
    for i, ch in enumerate(text):
        if ch in _INVISIBLE:
            continue
        if ch in _SPACE_LIKE:
            ch = " "
        elif ch in _LINE_LIKE:
            ch = "\n"
        elif ch in _DASH_LIKE:
            ch = "-"
        elif "\uff10" <= ch <= "\uff19":          # full-width digits
            ch = chr(ord(ch) - 0xFF10 + ord("0"))
        out.append(ch)
        pos.append(i)
    pos.append(len(text))
    return "".join(out), pos

SEVERITY_POINTS = {"critical": 30, "high": 15, "medium": 8}

# What could go wrong (Understand) and what to do if already pasted (Respond).
EXPLAIN = {
    "API_KEY": ("Anyone who sees this key can use your account and run up charges or read your data.",
                "Revoke the key in the provider's dashboard and create a new one."),
    "PASSWORD": ("A password in a chat log is a password someone else can read if the log is stored, shared or your AI account is hacked.",
                 "Change this password now and turn on two-factor authentication."),
    "OTP": ("An OTP or TAC approves a bank transaction. Whoever holds it can move your money.",
            "If the code is still valid, call your bank immediately to block the transaction."),
    "CARD": ("A card number can be used for online purchases and is a favourite target in data leaks.",
             "Call your bank to block the card and request a new one."),
    "IC": ("Your MyKad number plus a selfie is enough to open bank or e-wallet accounts in your name, which is how mule accounts are made.",
           "Watch for accounts or loans you didn't open, and tell your bank if anything looks wrong."),
    "PASSPORT": ("A passport number can be used for identity fraud and fake bookings.",
                 "Watch for suspicious bookings or accounts and contact the Immigration Department if you suspect misuse."),
    "BANK_ACC": ("Your account number plus your name and IC helps scammers impersonate you or the bank.",
                 "Be extra careful with calls or messages that quote your account number back to you."),
    "PHONE": ("Your number lets scammers call, message or target you with SIM-swap and WhatsApp takeover tricks.",
              "Expect targeted scam calls. Never share OTPs or WhatsApp codes with callers."),
    "EMAIL": ("Your email can be used for targeted phishing and password-reset attacks.",
              "Watch for phishing emails that look personal, and make sure your email has two-factor authentication."),
    "ADDRESS": ("Your home address shows where you live and can be used for fake parcel scams or worse.",
                "Be careful with delivery messages and strangers who know your address."),
    "HEALTH": ("Health details are some of the most sensitive data you have and can be used for discrimination or blackmail.",
               "Delete the chat and turn off chat history or model training in the AI app's settings."),
    "NAME": ("Your full name links everything else in the chat back to you.",
             "Combined with other details, expect more convincing scam messages."),
    "STUDENT_ID": ("Your matric number can be used to get into student portals or impersonate you to the university.",
                   "Change your student portal password and watch for odd emails from 'the university'."),
    "CONFIDENTIAL": ("Pasting confidential work material into a public AI tool can break company rules or an NDA.",
                     "Tell your supervisor or IT team so they can assess the leak."),
    "HIDDEN": ("You marked this as private, so it is swapped for a placeholder like the rest.",
               "Delete that chat, and think about who could misuse what you marked."),
}

# Text the user selected and asked to hide. Not a pattern rule: it is matched
# literally (any case) after the rules run, and only fills gaps between their findings.
HIDDEN_RULE = dict(type="HIDDEN", label="Hidden by you", severity="medium")
MAX_HIDE_TERMS = 50
MAX_HIDE_TERM_CHARS = 200

GENERAL_RESPONSE = [
    "Delete that conversation in the AI app.",
    "Turn off chat history or 'use my data to improve the model' in the AI app's settings.",
    "Check you didn't create a public share link for that chat.",
]


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------
@dataclass
class Finding:
    id: int
    type: str
    label: str
    severity: str
    start: int
    end: int
    value: str
    masked: str
    placeholder: str | None
    redactable: bool
    why: str
    if_pasted: str


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    score: int = 0
    verdict: str = "safe"

    def to_dict(self, include_values: bool = True) -> dict:
        items = []
        for f in self.findings:
            d = asdict(f)
            if not include_values:
                d.pop("value")
            items.append(d)
        return {"score": self.score, "verdict": self.verdict, "count": len(items), "findings": items}


# ---------------------------------------------------------------------------
# Core functions
# ---------------------------------------------------------------------------
def mask(value: str) -> str:
    """Show only the first 2 and last 2 visible characters."""
    if len(value) <= 4:
        return "*" * len(value)
    return value[:2] + re.sub(r"[^\s\-@.]", "*", value[2:-2]) + value[-2:]


def _subtract(span: tuple[int, int], blocked: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """The parts of span not covered by any blocked span."""
    parts = [span]
    for bs, be in blocked:
        nxt = []
        for s, e in parts:
            if be <= s or bs >= e:
                nxt.append((s, e))
                continue
            if s < bs:
                nxt.append((s, bs))
            if be < e:
                nxt.append((be, e))
        parts = nxt
    return parts


def _hidden_spans(text: str, norm: str, pos: list[int], terms: list[str],
                  blocked: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Every occurrence (any case) of each term, minus what is already covered.

    Where a term overlaps a finding, only the uncovered parts are added, so the
    union of hidden text always includes the whole selection and nothing leaks."""
    blocked = list(blocked)
    spans = []
    unique = list(dict.fromkeys(terms))[:MAX_HIDE_TERMS]
    for term in sorted(unique, key=lambda t: -len(t)):          # longer phrases first
        needle = _normalise(term[:MAX_HIDE_TERM_CHARS])[0].strip()
        if not any(ch.isalnum() for ch in needle):
            continue
        for m in re.finditer(re.escape(needle), norm, re.I):
            s, e = pos[m.start()], pos[m.end() - 1] + 1
            for fs, fe in _subtract((s, e), blocked):
                while fs < fe and text[fs].isspace():
                    fs += 1
                while fe > fs and text[fe - 1].isspace():
                    fe -= 1
                if any(ch.isalnum() for ch in text[fs:fe]):
                    spans.append((fs, fe))
                    blocked.append((fs, fe))
    return spans


def scan(text: str, hide: list[str] | None = None) -> ScanResult:
    """Find sensitive data. `hide` is extra text the user wants hidden."""
    # Placeholders from an earlier redact() are not sensitive. Without this,
    # "password: [PASSWORD_1]" would be flagged again when safe text is re-scanned.
    norm, pos = _normalise(text)
    placeholders = [(m.start(), m.end()) for m in PLACEHOLDER_RE.finditer(norm)]
    raw = []
    for priority, rule in enumerate(RULES):
        g = rule.get("group", 0)
        for m in rule["regex"].finditer(norm):
            start, end = m.start(g), m.end(g)
            if start < 0 or end <= start:
                continue
            check = rule.get("validator")
            if check and not check(m.group(g)):
                continue
            if any(start < e and end > s for s, e in placeholders):
                continue
            # Back to positions in the original text; the value is the original
            # characters, so redaction also removes any invisible ones inside it.
            o_start, o_end = pos[start], pos[end - 1] + 1
            raw.append((o_start, o_end, priority, rule, text[o_start:o_end]))

    # Resolve overlaps: earlier rule wins, then the longer match.
    raw.sort(key=lambda r: (r[2], -(r[1] - r[0])))
    taken: list[tuple[int, int]] = []
    kept = []
    for start, end, priority, rule, value in raw:
        if any(start < e and end > s for s, e in taken):
            continue
        taken.append((start, end))
        kept.append((start, end, rule, value))
    if hide:
        # Only findings that get a placeholder block hidden text. A warning-only item
        # (e.g. "CONFIDENTIAL") inside the selection is hidden too, and its warning dropped.
        held = [(s, e) for s, e, rule, _ in kept if rule.get("redactable", True)]
        held += [(pos[s], pos[e - 1] + 1) for s, e in placeholders]
        spans = _hidden_spans(text, norm, pos, hide, held)
        kept = [k for k in kept if k[2].get("redactable", True)
                or not any(k[0] < e and k[1] > s for s, e in spans)]
        kept += [(s, e, HIDDEN_RULE, text[s:e]) for s, e in spans]
    kept.sort(key=lambda r: r[0])

    counters: dict[str, int] = {}
    seen: dict[tuple[str, str], str] = {}
    result = ScanResult()
    for i, (start, end, rule, value) in enumerate(kept, 1):
        redactable = rule.get("redactable", True)
        placeholder = None
        if redactable:
            key = (rule["type"], value)
            if key not in seen:
                counters[rule["type"]] = counters.get(rule["type"], 0) + 1
                seen[key] = f"[{rule['type']}_{counters[rule['type']]}]"
            placeholder = seen[key]
        why, if_pasted = EXPLAIN[rule["type"]]
        result.findings.append(Finding(
            id=i, type=rule["type"], label=rule["label"], severity=rule["severity"],
            start=start, end=end, value=value, masked=mask(value),
            placeholder=placeholder, redactable=redactable, why=why, if_pasted=if_pasted,
        ))

    score = sum(SEVERITY_POINTS[f.severity] for f in result.findings)
    result.score = min(100, score)
    result.verdict = (
        "safe" if score == 0 else
        "low" if score < 20 else
        "medium" if score < 45 else
        "high"
    )
    return result


def redact(text: str, result: ScanResult | None = None, keep_ids: set[int] | None = None,
           hide: list[str] | None = None) -> tuple[str, dict[str, str]]:
    """Replace findings with placeholders. Returns (safe_text, mapping placeholder -> original)."""
    result = result or scan(text, hide)
    keep_ids = keep_ids or set()
    out, last, mapping = [], 0, {}
    for f in result.findings:
        if not f.redactable or f.id in keep_ids:
            continue
        out.append(text[last:f.start])
        out.append(f.placeholder)
        mapping[f.placeholder] = f.value
        last = f.end
    out.append(text[last:])
    return "".join(out), mapping


PLACEHOLDER_RE = re.compile(r"\[([A-Z_]+_\d+)\]")


def restore(text: str, mapping: dict[str, str]) -> str:
    """Put original values back into the AI's reply."""
    return PLACEHOLDER_RE.sub(lambda m: mapping.get(m.group(0), m.group(0)), text)


def response_plan(result: ScanResult) -> list[dict]:
    """Steps for someone who already pasted the original text into an AI tool,
    most urgent first. Each step: {"about": label or None, "step": text}."""
    if not result.findings:
        return []
    steps = [{"about": None, "step": s} for s in GENERAL_RESPONSE]
    done = set()
    order = {"critical": 0, "high": 1, "medium": 2}
    for f in sorted(result.findings, key=lambda f: order[f.severity]):
        if f.type not in done:
            done.add(f.type)
            steps.append({"about": f.label, "step": f.if_pasted})
    return steps
