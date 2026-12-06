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
    month, day = int(d[2:4]), int(d[4:6])
    return 1 <= month <= 12 and 1 <= day <= 31


def _valid_bank(value: str) -> bool:
    return 8 <= len(re.sub(r"\D", "", value)) <= 17


RULES = [
    dict(type="API_KEY", label="API key or secret token", severity="critical",
         pattern=r"\b(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|"
                 r"ghp_[A-Za-z0-9]{30,}|AIza[0-9A-Za-z_-]{30,}|xox[bap]-[A-Za-z0-9-]{10,})"),
    dict(type="PASSWORD", label="Password or PIN", severity="critical", group=1,
         pattern=r"\b(?:password|passwd|pwd|kata ?laluan|passcode|PIN)\b"
                 r"\s*(?::|=|\bis\b|\bialah\b|\badalah\b)\s*([^\s,;]{3,})",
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
         pattern=r"(?<![\d+])(?:\+?6?01\d[- ]?\d{3,4}[- ]?\d{4}|0[3-9][- ]?\d{3,4}[- ]?\d{4})(?!\d)"),
    dict(type="EMAIL", label="Email address", severity="high",
         pattern=r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    dict(type="ADDRESS", label="Home address", severity="high",
         pattern=r"\b(?:No\.?\s*\d+[A-Za-z]?\s*,\s*)?(?:Jalan|Jln|Lorong|Lrg|Taman|Tmn|"
                 r"Persiaran|Lebuh|Kampung|Kg)\b[^\n]{0,90}?\b\d{5}\b[ ,]*[A-Za-z]+"
                 r"(?: [A-Za-z]+)?(?:,\s*(?:" + STATES + r"))?",
         flags=re.I),
    dict(type="HEALTH", label="Health information", severity="high",
         pattern=r"\b(?:" + HEALTH_TERMS + r")\b", flags=re.I),
    dict(type="NAME", label="Full name", severity="medium", group=1,
         pattern=r"(?:[Mm]y name is|I am|I'm|[Nn]ama saya|[Ss]aya ialah|[Nn]ame\s*:|[Nn]ama\s*:)"
                 r"\s+([A-Z][a-zA-Z'@.-]+(?:\s+(?:(?:binti|bin|bte|bt|a/l|a/p)\b|[A-Z][a-zA-Z'@.-]+)){1,5})"),
    dict(type="STUDENT_ID", label="Student / matric number", severity="medium", group=1,
         pattern=r"\b(?:matric(?:\s*no)?|no\.?\s*matrik|student\s*(?:id|no))\b\.?"
                 r"\s*(?:is|:|=)?\s*([A-Z0-9]{5,12})",
         flags=re.I),
    dict(type="CONFIDENTIAL", label="Confidential work material", severity="medium",
         redactable=False,
         pattern=r"\b(?:confidential|strictly private|internal only|internal use only|"
                 r"do not distribute|sulit|rahsia|under NDA)\b",
         flags=re.I),
]

for r in RULES:
    r["regex"] = re.compile(r["pattern"], r.get("flags", 0))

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
}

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


def scan(text: str) -> ScanResult:
    raw = []
    for priority, rule in enumerate(RULES):
        g = rule.get("group", 0)
        for m in rule["regex"].finditer(text):
            start, end = m.start(g), m.end(g)
            value = m.group(g)
            if not value or start < 0:
                continue
            check = rule.get("validator")
            if check and not check(value):
                continue
            raw.append((start, end, priority, rule, value))

    # Resolve overlaps: earlier rule wins, then the longer match.
    raw.sort(key=lambda r: (r[2], -(r[1] - r[0])))
    taken: list[tuple[int, int]] = []
    kept = []
    for start, end, priority, rule, value in raw:
        if any(start < e and end > s for s, e in taken):
            continue
        taken.append((start, end))
        kept.append((start, end, rule, value))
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


def redact(text: str, result: ScanResult | None = None, keep_ids: set[int] | None = None) -> tuple[str, dict[str, str]]:
    """Replace findings with placeholders. Returns (safe_text, mapping placeholder -> original)."""
    result = result or scan(text)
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
