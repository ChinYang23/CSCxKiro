"""Run: pytest -q

All personal data below is made up. Card numbers are standard test numbers.
"""
import json
import random
import shutil
import subprocess
import time
from datetime import date, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import detector
from main import app

ENGINE_JS = Path(__file__).resolve().parent.parent / "web" / "engine.js"

SAMPLE = (
    "Hi, can you help me write an email to my bank? My name is Nur Aisyah binti Ahmad, "
    "IC 030415-10-1234, phone 012-345 6789, email aisyah.ahmad@gmail.com. "
    "My account no is 1642 3398 7710 and my card 4111 1111 1111 1111 was charged twice. "
    "I live at No. 12, Jalan Mawar 3, Taman Sri Mawar, 43000 Kajang, Selangor. "
    "My online banking password: Aisyah@2003 and the TAC I got was 482913. "
    "Also mention I was diagnosed with asthma so I couldn't go to the branch. "
    "This is from our CONFIDENTIAL internal report. API key sk-proj-a8F3kL29xQ7mN4pR6tV1wY5z just in case."
)

# Every finding SAMPLE must produce: (type, exact value). Nothing more, nothing less.
SAMPLE_EXPECTED = {
    ("NAME", "Nur Aisyah binti Ahmad"),
    ("IC", "030415-10-1234"),
    ("PHONE", "012-345 6789"),
    ("EMAIL", "aisyah.ahmad@gmail.com"),
    ("BANK_ACC", "1642 3398 7710"),
    ("CARD", "4111 1111 1111 1111"),
    ("ADDRESS", "No. 12, Jalan Mawar 3, Taman Sri Mawar, 43000 Kajang, Selangor"),
    ("PASSWORD", "Aisyah@2003"),
    ("OTP", "482913"),
    ("HEALTH", "asthma"),
    ("CONFIDENTIAL", "CONFIDENTIAL"),
    ("API_KEY", "sk-proj-a8F3kL29xQ7mN4pR6tV1wY5z"),
}

# One short text per case, checked on its own so a rule can't pass by matching
# some other part of a long sample. (text, type, exact value expected)
POSITIVE = [
    ("IC 030415-10-1234", "IC", "030415-10-1234"),
    ("IC saya 030415101234", "IC", "030415101234"),
    ("born 000229-14-5678", "IC", "000229-14-5678"),                      # leap day is a real date
    ("card 4111 1111 1111 1111", "CARD", "4111 1111 1111 1111"),
    ("card 4111-1111-1111-1111", "CARD", "4111-1111-1111-1111"),
    ("card 4111111111111111", "CARD", "4111111111111111"),
    ("amex 3782 822463 10005", "CARD", "3782 822463 10005"),
    ("account no is 1642 3398 7710", "BANK_ACC", "1642 3398 7710"),
    ("akaun 1234567890", "BANK_ACC", "1234567890"),
    ("a/c: 5123-4567-8901", "BANK_ACC", "5123-4567-8901"),
    ("password: Aisyah@2003", "PASSWORD", "Aisyah@2003"),
    ("my password is hunter22", "PASSWORD", "hunter22"),
    ("pwd=Qwerty!9", "PASSWORD", "Qwerty!9"),
    ("kata laluan: Sayang123", "PASSWORD", "Sayang123"),
    ("kata laluan saya ialah Rahsia123", "PASSWORD", "Rahsia123"),
    ("my PIN is 4321", "PASSWORD", "4321"),
    ("PIN: 908172", "PASSWORD", "908172"),
    ("the TAC I got was 482913", "OTP", "482913"),
    ("OTP: 123456", "OTP", "123456"),
    ("kod pengesahan anda 7788", "OTP", "7788"),
    ("passport A12345678", "PASSPORT", "A12345678"),
    ("phone 012-345 6789", "PHONE", "012-345 6789"),
    ("call +6012-345 6789", "PHONE", "+6012-345 6789"),
    ("call 60123456789", "PHONE", "60123456789"),
    ("call 011-2345 6789", "PHONE", "011-2345 6789"),
    ("office 03-2345 6789", "PHONE", "03-2345 6789"),
    ("email aisyah.ahmad@gmail.com", "EMAIL", "aisyah.ahmad@gmail.com"),
    ("reach me at ali.bin.abu@student.uitm.edu.my", "EMAIL", "ali.bin.abu@student.uitm.edu.my"),
    ("No. 5, Jalan SS 2/24, 47300 Petaling Jaya, Selangor", "ADDRESS",
     "No. 5, Jalan SS 2/24, 47300 Petaling Jaya, Selangor"),
    ("diagnosed with asthma", "HEALTH", "asthma"),
    ("saya ada kencing manis", "HEALTH", "kencing manis"),
    ("My name is Nur Aisyah binti Ahmad", "NAME", "Nur Aisyah binti Ahmad"),
    ("Nama saya Muthu a/l Raman", "NAME", "Muthu a/l Raman"),
    ("matric no: 2023123456", "STUDENT_ID", "2023123456"),
    ("student id A21EC0123", "STUDENT_ID", "A21EC0123"),
    ("matric number: A21EC0123", "STUDENT_ID", "A21EC0123"),
    ("key sk-proj-a8F3kL29xQ7mN4pR6tV1wY5z", "API_KEY", "sk-proj-a8F3kL29xQ7mN4pR6tV1wY5z"),
    ("key sk-ant-api03-" + "x" * 30, "API_KEY", "sk-ant-api03-" + "x" * 30),
    ("aws AKIAABCDEFGHIJKLMNOP", "API_KEY", "AKIAABCDEFGHIJKLMNOP"),
    ("token ghp_" + "a" * 36, "API_KEY", "ghp_" + "a" * 36),
    ("This is CONFIDENTIAL", "CONFIDENTIAL", "CONFIDENTIAL"),
    ("dokumen ini sulit", "CONFIDENTIAL", "sulit"),
]

# Near misses that must NOT be flagged as the given type.
NEGATIVE = [
    ("Order number 031399-10-1234", "IC"),       # month 13
    ("Ref 030231-10-1234", "IC"),                # 31 February doesn't exist
    ("Ref 030400-10-1234", "IC"),                # day 00
    ("Tracking 4111 1111 1111 1112", "CARD"),    # fails Luhn
    ("between 2023-2024 and 1990", "CARD"),
    ("It costs RM 1,234,567.89", "CARD"),
    ("ISBN 978-3-16-148410-0", "PHONE"),
    ("ref 120123456789012", "PHONE"),            # phone-like digits inside a longer number
    ("account 1234", "BANK_ACC"),                # too short for an account number
    ("I forgot my password and need help resetting it", "PASSWORD"),
    ("send me a password reset link", "PASSWORD"),
    ("my pin is broken", "PASSWORD"),            # PIN values are digits
    ("the OTP expired", "OTP"),
    ("passport A1234567", "PASSPORT"),           # 7 digits
    ("contact user at example dot com", "EMAIL"),
    ("key sk-short", "API_KEY"),
    ("Jalan-jalan cari makan", "ADDRESS"),       # no postcode
    ("the weather is nice today", "HEALTH"),
    ("a 95% confidence interval", "CONFIDENTIAL"),
    ("I'm happy to help", "NAME"),
    ("what is a matric number", "STUDENT_ID"),   # the word "number" is not an ID
    ("student id please", "STUDENT_ID"),
    ("password: [PASSWORD_1]", "PASSWORD"),      # a placeholder is not a secret
]

# Known gaps, kept visible instead of hidden. strict=True: if one starts passing,
# the test fails so the case can be moved into POSITIVE / NEGATIVE.
KNOWN_LIMITATIONS = [
    pytest.param("I am Happy To Help", "NAME", False,
                 marks=pytest.mark.xfail(strict=True, reason="any capitalised words after 'I am' read as a name")),
    pytest.param("Order 240101123456", "IC", False,
                 marks=pytest.mark.xfail(strict=True, reason="any 12 digits with a valid date look like an IC")),
    pytest.param("my name is ahmad", "NAME", True,
                 marks=pytest.mark.xfail(strict=True, reason="names typed in lower case are missed")),
]


# ---------------------------------------------------------------------------
# Documents pasted into the prompt
# ---------------------------------------------------------------------------
# Characters that Word, PDFs and web pages use instead of plain spaces/hyphens.
NBSP, NB_HYPHEN, EN_DASH = chr(0x00A0), chr(0x2011), chr(0x2013)
ZERO_WIDTH, SOFT_HYPHEN, EMOJI = chr(0x200B), chr(0x00AD), chr(0x1F600)
FULLWIDTH = {d: chr(0xFF10 + int(d)) for d in "0123456789"}

# A filled-in form as it arrives when copied from Word: Windows line endings,
# upper-case labels, an address over several lines, a table and look-alike characters.
EMERGENCY_PHONE = "019" + NB_HYPHEN + "876" + NBSP + "5432"
GUARDIAN_IC = "750607" + EN_DASH + "08" + EN_DASH + "1234"
DOC_ADDRESS = "No. 8, Jalan Kenari 2,\r\nTaman Bukit Indah,\r\n81200 Johor Bahru, Johor"
DOCUMENT = "\r\n".join([
    "PRIVATE & CONFIDENTIAL",
    "",
    "BORANG PERMOHONAN BIASISWA / SCHOLARSHIP APPLICATION",
    "",
    "NAME: SITI NURHALIZA BINTI TARUDIN",
    "No. Kad Pengenalan: 010203-14-5566",
    "Tel: +60 13-222 3333",
    "E-mel: siti.n@student.example.edu.my",
    "Alamat:",
    *DOC_ADDRESS.split("\r\n"),
    "",
    "| Guardian | IC | Card on file |",
    "|---|---|---|",
    "| Ali bin Abu | 850101-14-5678 | 5555 5555 5555 4444 |",
    "",
    "Emergency contact: " + EMERGENCY_PHONE,
    "Guardian IC (copied from PDF): " + GUARDIAN_IC,
    "Medical history: epilepsy (controlled)",
    "Matric No: A21EC0456",
])
DOCUMENT_EXPECTED = {
    ("CONFIDENTIAL", "CONFIDENTIAL"),
    ("NAME", "SITI NURHALIZA BINTI TARUDIN"),
    ("IC", "010203-14-5566"),
    ("PHONE", "+60 13-222 3333"),
    ("EMAIL", "siti.n@student.example.edu.my"),
    ("ADDRESS", DOC_ADDRESS),
    ("IC", "850101-14-5678"),
    ("CARD", "5555 5555 5555 4444"),
    ("PHONE", EMERGENCY_PHONE),
    ("IC", GUARDIAN_IC),
    ("HEALTH", "epilepsy"),
    ("STUDENT_ID", "A21EC0456"),
}

# Values written with look-alike characters. The value reported (and redacted)
# is the original text, including any invisible characters inside it.
LOOKALIKE = [
    ("Tel: " + EMERGENCY_PHONE, "PHONE", EMERGENCY_PHONE),
    ("Card: 4111" + NBSP + "1111" + NBSP + "1111" + NBSP + "1111", "CARD",
     "4111" + NBSP + "1111" + NBSP + "1111" + NBSP + "1111"),
    ("IC: " + GUARDIAN_IC, "IC", GUARDIAN_IC),
    ("IC: 030415-10-12" + ZERO_WIDTH + "34", "IC", "030415-10-12" + ZERO_WIDTH + "34"),
    ("IC: " + "".join(FULLWIDTH[d] for d in "030415") + "-10-1234", "IC",
     "".join(FULLWIDTH[d] for d in "030415") + "-10-1234"),
    ("mail aisyah.ah" + SOFT_HYPHEN + "mad@gmail.com", "EMAIL", "aisyah.ah" + SOFT_HYPHEN + "mad@gmail.com"),
    (EMOJI + " IC 030415-10-1234 " + EMOJI, "IC", "030415-10-1234"),
]

# Other document layouts. (text, type, exact value)
DOCUMENT_LAYOUTS = [
    ("name,ic,phone\r\nAli bin Abu,850101-14-5678,013-222 3333", "IC", "850101-14-5678"),
    ("name,ic,phone\r\nAli bin Abu,850101-14-5678,013-222 3333", "PHONE", "013-222 3333"),
    ("Ali bin Abu\t850101-14-5678\t013-222 3333", "PHONE", "013-222 3333"),
    ("Password: Secret#99\r\nTAC: 123456\r\n", "PASSWORD", "Secret#99"),
    ("Password: Secret#99\r\nTAC: 123456\r\n", "OTP", "123456"),
    ("Full Name: Nur Aisyah binti Ahmad\nNo. Kad: 1", "NAME", "Nur Aisyah binti Ahmad"),   # stops at line end
    ("Nama Penuh: Muthu A/L Raman", "NAME", "Muthu A/L Raman"),
    ("My name is Nur Aisyah binti Ahmad. IC 030415-10-1234", "NAME", "Nur Aisyah binti Ahmad"),  # stops at "."
    ("Name: Mohd. Faiz bin Hj. Osman", "NAME", "Mohd. Faiz bin Hj. Osman"),
    ("Name: Tan K. L. Wei", "NAME", "Tan K. L. Wei"),
    ("Tel: (03) 2345 6789", "PHONE", "(03) 2345 6789"),
    ("Tel: +60 3-2345 6789", "PHONE", "+60 3-2345 6789"),
    ("Account Number: 1642 3398 7710", "BANK_ACC", "1642 3398 7710"),
    ("Passport No.: A12345678", "PASSPORT", "A12345678"),
]

KNOWN_LIMITATIONS += [
    pytest.param("Card: 4111 1111\n1111 1111", "CARD", True,
                 marks=pytest.mark.xfail(strict=True, reason="numbers split over two lines are missed")),
    pytest.param("Email: aisyah.ahmad@gmail.\ncom", "EMAIL", True,
                 marks=pytest.mark.xfail(strict=True, reason="emails split over two lines are missed")),
    pytest.param("| Account Number |\n|---|\n| 1642 3398 7710 |", "BANK_ACC", True,
                 marks=pytest.mark.xfail(strict=True, reason="labels only in a table header aren't linked to the cell")),
]


def types_of(text):
    return [f.type for f in detector.scan(text).findings]


def pairs_of(text):
    return {(f.type, f.value) for f in detector.scan(text).findings}


# ---------------------------------------------------------------------------
# Detection
# ---------------------------------------------------------------------------
def test_sample_finds_exactly_the_expected_items():
    found = pairs_of(SAMPLE)
    assert found - SAMPLE_EXPECTED == set(), "unexpected findings"
    assert SAMPLE_EXPECTED - found == set(), "missed findings"


def test_every_type_has_positive_and_negative_cases():
    all_types = {r["type"] for r in detector.RULES}
    assert {t for _, t, _ in POSITIVE} == all_types
    assert {t for _, t in NEGATIVE} == all_types


@pytest.mark.parametrize("text, kind, value", POSITIVE, ids=[f"{t}:{x}" for x, t, _ in POSITIVE])
def test_detects_each_type_on_its_own(text, kind, value):
    assert (kind, value) in pairs_of(text), pairs_of(text)


@pytest.mark.parametrize("text, kind", NEGATIVE, ids=[f"{t}:{x}" for x, t in NEGATIVE])
def test_near_misses_are_not_flagged(text, kind):
    assert kind not in types_of(text), pairs_of(text)


@pytest.mark.parametrize("text, kind, should_flag", KNOWN_LIMITATIONS)
def test_known_limitations(text, kind, should_flag):
    assert (kind in types_of(text)) == should_flag


def test_no_false_alarm_on_plain_text():
    for text in [
        "Can you explain photosynthesis for my biology class?",
        "Summarise chapter 3 of the textbook in 200 words.",
        "What year did Malaysia gain independence? I think 1957.",
        "Write a Python function that sums a list of 1000 numbers.",
    ]:
        assert detector.scan(text).verdict == "safe", pairs_of(text)


def test_finding_positions_point_at_the_value():
    for text in [SAMPLE] + [t for t, _, _ in POSITIVE]:
        for f in detector.scan(text).findings:
            assert text[f.start:f.end] == f.value


def test_findings_never_overlap():
    for text in [SAMPLE] + [t for t, _, _ in POSITIVE]:
        spans = sorted((f.start, f.end) for f in detector.scan(text).findings)
        assert all(a_end <= b_start for (_, a_end), (b_start, _) in zip(spans, spans[1:]))


# ---------------------------------------------------------------------------
# Generated inputs (fixed seed, so failures are reproducible)
# ---------------------------------------------------------------------------
def _luhn_digit(partial: str) -> str:
    for d in "0123456789":
        if detector._luhn_ok(partial + d):
            return d
    raise AssertionError("unreachable")


def _fake_ics(rng, n):
    for _ in range(n):
        born = date(1950, 1, 1) + timedelta(days=rng.randrange(365 * 70))
        digits = born.strftime("%y%m%d") + f"{rng.randrange(1, 60):02d}" + f"{rng.randrange(10000):04d}"
        yield digits if rng.random() < 0.5 else f"{digits[:6]}-{digits[6:8]}-{digits[8:]}"


def _fake_cards(rng, n):
    for _ in range(n):
        body = rng.choice("45") + "".join(rng.choice("0123456789") for _ in range(14))
        card = body + _luhn_digit(body)
        sep = rng.choice(["", " ", "-"])
        yield sep.join(card[i:i + 4] for i in range(0, 16, 4))


def _fake_phones(rng, n):
    for _ in range(n):
        prefix = rng.choice(["010", "012", "013", "014", "016", "017", "018", "019"])
        sep1, sep2 = rng.choice(["-", ""]), rng.choice([" ", "-", ""])
        yield f"{prefix}{sep1}{rng.randrange(1000):03d}{sep2}{rng.randrange(10000):04d}"


@pytest.mark.parametrize("kind, gen, template", [
    ("IC", _fake_ics, "My IC is {} please keep it safe."),
    ("CARD", _fake_cards, "Charge my card {} for the order."),
    ("PHONE", _fake_phones, "Call me at {} tonight."),
])
def test_generated_values_are_detected_exactly(kind, gen, template):
    rng = random.Random(f"spot-and-swap-{kind}")
    for value in gen(rng, 300):
        text = template.format(value)
        assert (kind, value) in pairs_of(text), (text, pairs_of(text))


def test_generated_cards_with_bad_checksum_are_ignored():
    rng = random.Random("bad-cards")
    for card in _fake_cards(rng, 300):
        last = card[-1]
        broken = card[:-1] + str((int(last) + 1) % 10)
        assert "CARD" not in types_of(f"Charge {broken} now")


# ---------------------------------------------------------------------------
# Redaction: nothing sensitive may survive
# ---------------------------------------------------------------------------
def test_values_are_exact():
    found = {f.type: f.value for f in detector.scan(SAMPLE).findings}
    assert found["IC"] == "030415-10-1234"
    assert found["PHONE"] == "012-345 6789"
    assert found["CARD"] == "4111 1111 1111 1111"
    assert found["BANK_ACC"] == "1642 3398 7710"
    assert found["PASSWORD"] == "Aisyah@2003"
    assert found["OTP"] == "482913"
    assert found["NAME"] == "Nur Aisyah binti Ahmad"
    assert found["ADDRESS"].endswith("Kajang, Selangor")


def test_redacted_text_contains_no_sensitive_value():
    safe, mapping = detector.redact(SAMPLE)
    for kind, value in SAMPLE_EXPECTED:
        if kind == "CONFIDENTIAL":
            continue                          # warning-only, stays in the text
        assert value not in safe, f"{kind} leaked into redacted text"
        assert value in mapping.values()
    assert "CONFIDENTIAL" in safe
    # Redacting the redacted text again must find nothing left to hide.
    leftover = [f for f in detector.scan(safe).findings if f.redactable]
    assert leftover == [], [(f.type, f.value) for f in leftover]


def test_redact_and_restore_roundtrip():
    safe, mapping = detector.redact(SAMPLE)
    assert "030415-10-1234" not in safe and "[IC_1]" in safe
    assert detector.restore(safe, mapping) == SAMPLE
    reply = "Dear Sir, I am [NAME_1] (IC [IC_1]). Please call [PHONE_1]."
    restored = detector.restore(reply, mapping)
    assert restored == "Dear Sir, I am Nur Aisyah binti Ahmad (IC 030415-10-1234). Please call 012-345 6789."


def test_restore_leaves_unknown_placeholders_alone():
    assert detector.restore("Hi [NAME_9]", {"[NAME_1]": "Ali"}) == "Hi [NAME_9]"


def test_same_value_same_placeholder():
    safe, _ = detector.redact("Call 012-345 6789 or again 012-345 6789")
    assert safe.count("[PHONE_1]") == 2
    safe, _ = detector.redact("Call 012-345 6789 or 013-222 3333")
    assert "[PHONE_1]" in safe and "[PHONE_2]" in safe


def test_keep_ids():
    result = detector.scan(SAMPLE)
    name_id = next(f.id for f in result.findings if f.type == "NAME")
    safe, mapping = detector.redact(SAMPLE, result, {name_id})
    assert "Nur Aisyah binti Ahmad" in safe and "[NAME_1]" not in mapping


def test_mask_hides_the_middle():
    for f in detector.scan(SAMPLE).findings:
        if len(f.value) > 4:
            assert f.masked != f.value and len(f.masked) == len(f.value)
            assert f.masked[:2] == f.value[:2] and f.masked[-2:] == f.value[-2:]
        else:
            assert set(f.masked) == {"*"}


# ---------------------------------------------------------------------------
# API
# ---------------------------------------------------------------------------
def test_api_endpoints():
    c = TestClient(app)
    r = c.post("/api/scan", json={"text": SAMPLE}).json()
    assert r["verdict"] == "high" and r["count"] == len(SAMPLE_EXPECTED)
    assert all("value" not in f for f in r["findings"])
    red = c.post("/api/redact", json={"text": SAMPLE}).json()
    back = c.post("/api/restore", json={"text": red["safe_text"], "mapping": red["mapping"]}).json()
    assert back["text"] == SAMPLE
    ex = c.post("/api/explain", json={"types": ["IC", "PHONE"]}).json()
    assert set(ex["explanations"]) == {"IC", "PHONE"}


def test_scan_response_never_echoes_a_value():
    body = TestClient(app).post("/api/scan", json={"text": SAMPLE}).text
    for kind, value in SAMPLE_EXPECTED:
        if kind != "CONFIDENTIAL" and len(value) > 4:
            assert value not in body, f"/api/scan echoed the {kind} value"


def test_redact_endpoint_safe_text_has_no_values():
    safe = TestClient(app).post("/api/redact", json={"text": SAMPLE}).json()["safe_text"]
    for kind, value in SAMPLE_EXPECTED:
        if kind != "CONFIDENTIAL":
            assert value not in safe, f"{kind} leaked from /api/redact"


def test_plan_structure():
    plan = detector.response_plan(detector.scan(SAMPLE))
    assert plan[0]["about"] is None and any(p["about"] == "Bank card number" for p in plan)
    assert detector.response_plan(detector.scan("hello there")) == []


def test_web_app_served():
    c = TestClient(app)
    r = c.get("/")
    assert r.status_code == 200 and "Spot&amp;Swap" in r.text
    assert c.get("/api/health").json()["ok"] is True


# ---------------------------------------------------------------------------
# Documents
# ---------------------------------------------------------------------------
def _visible(text):
    """The text as a reader (or an AI) sees it: look-alike characters made plain."""
    return detector._normalise(text)[0]


def test_document_finds_exactly_the_expected_items():
    found = pairs_of(DOCUMENT)
    assert found - DOCUMENT_EXPECTED == set(), "unexpected findings"
    assert DOCUMENT_EXPECTED - found == set(), "missed findings"


@pytest.mark.parametrize("text, kind, value", LOOKALIKE + DOCUMENT_LAYOUTS,
                         ids=[f"{t}:{x!a}" for x, t, _ in LOOKALIKE + DOCUMENT_LAYOUTS])
def test_document_text_is_detected(text, kind, value):
    assert (kind, value) in pairs_of(text), pairs_of(text)


def test_document_redaction_leaves_nothing_readable():
    safe, mapping = detector.redact(DOCUMENT)
    for kind, value in DOCUMENT_EXPECTED:
        if kind == "CONFIDENTIAL":
            continue
        # Also compare the plain form, so a value with an invisible character
        # inside can't survive as readable digits.
        assert _visible(value) not in _visible(safe), f"{kind} leaked from the document"
    assert [f for f in detector.scan(safe).findings if f.redactable] == []
    assert detector.restore(safe, mapping) == DOCUMENT        # line endings and layout come back exactly


def _long_document(size=50_000):
    """A document at the API's size limit with private data at the start, middle and end."""
    filler = "The committee reviewed the quarterly results and agreed on next steps. "
    head = "My name is Nur Aisyah binti Ahmad. IC 030415-10-1234.\n"
    middle = "\nCall 012-345 6789 or email aisyah.ahmad@gmail.com.\n"
    tail = "\nCard 4111 1111 1111 1111"
    room = size - len(head) - len(middle) - len(tail)
    body = (filler * (room // len(filler) + 1))[:room]
    doc = head + body[:room // 2] + middle + body[room // 2:] + tail
    assert len(doc) == size
    return doc


def test_long_document_finds_values_anywhere():
    found = pairs_of(_long_document())
    for pair in [("NAME", "Nur Aisyah binti Ahmad"), ("IC", "030415-10-1234"), ("PHONE", "012-345 6789"),
                 ("EMAIL", "aisyah.ahmad@gmail.com"), ("CARD", "4111 1111 1111 1111")]:
        assert pair in found


@pytest.mark.parametrize("text", [
    ("a." * 25_000),                 # once took ~3 s: email rule re-scanned from every position
    ("1-" * 25_000),
    ("Jalan x\n" * 6_250),
    ("Name: " + "Ab " * 16_665),
    ("password: " * 5_000),
    ("No. 1, Jalan A 1 " * 2_940),
], ids=["dots", "dashes", "jalan-lines", "name-label", "password-label", "address-start"])
def test_large_documents_scan_quickly(text):
    started = time.perf_counter()
    detector.scan(text)
    assert time.perf_counter() - started < 1.0, "scan is too slow for a large document"


def test_api_handles_documents():
    c = TestClient(app)
    doc = _long_document()
    red = c.post("/api/redact", json={"text": doc}).json()
    assert "030415-10-1234" not in red["safe_text"] and "4111 1111 1111 1111" not in red["safe_text"]
    assert c.post("/api/restore", json={"text": red["safe_text"], "mapping": red["mapping"]}).json()["text"] == doc
    red = c.post("/api/redact", json={"text": DOCUMENT}).json()
    assert c.post("/api/restore", json={"text": red["safe_text"], "mapping": red["mapping"]}).json()["text"] == DOCUMENT


def test_api_rejects_documents_over_the_limit():
    r = TestClient(app).post("/api/scan", json={"text": "a" * 50_001})
    assert r.status_code == 422


# ---------------------------------------------------------------------------
# The browser engine (web/engine.js) must find exactly what Python finds
# ---------------------------------------------------------------------------
@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js not installed")
def test_browser_engine_matches_python():
    rng = random.Random("parity")
    texts = (
        [SAMPLE]
        + [t for t, _, _ in POSITIVE]
        + [t for t, _ in NEGATIVE]
        + [p.values[0] for p in KNOWN_LIMITATIONS]
        + [DOCUMENT, _long_document()]
        + [t for t, _, _ in LOOKALIKE + DOCUMENT_LAYOUTS]
        + [f"IC {v}, card {c}, call {p}" for v, c, p in
           zip(_fake_ics(rng, 50), _fake_cards(rng, 50), _fake_phones(rng, 50))]
    )
    # JS positions count UTF-16 units; convert to code points (as Python counts) so
    # text with emoji compares correctly.
    script = (
        "const TD = require(process.argv[1]);"
        "const cp = (t, i) => [...t.slice(0, i)].length;"
        "const texts = JSON.parse(require('fs').readFileSync(0, 'utf8'));"
        "console.log(JSON.stringify(texts.map(t => TD.scan(t).findings"
        ".map(f => [f.type, cp(t, f.start), cp(t, f.end), f.value]))));"
    )
    out = subprocess.run(["node", "-e", script, str(ENGINE_JS)], input=json.dumps(texts),
                         capture_output=True, text=True, encoding="utf-8", check=True).stdout
    for text, js in zip(texts, json.loads(out)):
        py = [[f.type, f.start, f.end, f.value] for f in detector.scan(text).findings]
        assert js == py, f"engines disagree on: {text!r}"


# ---------------------------------------------------------------------------
# Text the user selects and hides ("Hide selected text")
# ---------------------------------------------------------------------------
def _visible_after_hiding(text, a, b):
    """Letters and digits inside text[a:b] that are still readable after hiding it."""
    result = detector.scan(text, [text[a:b]])
    covered = set()
    for f in result.findings:
        if f.redactable:
            covered.update(range(f.start, f.end))
    return [text[i] for i in range(a, b) if text[i].isalnum() and i not in covered]


def test_hidden_text_is_redacted_everywhere_in_any_case():
    text = "I live near Kampung Baru. KAMPUNG BARU is busy; kampung baru!"
    safe, mapping = detector.redact(text, hide=["Kampung Baru"])
    assert "kampung" not in safe.lower()
    assert safe.count("[HIDDEN_") == 3
    assert detector.restore(safe, mapping) == text


def test_hidden_text_reuses_placeholder_for_the_same_value():
    safe, _ = detector.redact("Ask Pak Mat. Then ask Pak Mat again.", hide=["Pak Mat"])
    assert safe == "Ask [HIDDEN_1]. Then ask [HIDDEN_1] again."


def test_every_random_selection_is_fully_hidden():
    # Whatever the user selects, nothing readable inside it may stay in the safe copy,
    # even when the selection cuts through things the rules already found.
    rng = random.Random("hide-selection")
    for text in [SAMPLE, DOCUMENT]:
        for _ in range(300):
            a = rng.randrange(len(text))
            b = min(len(text), a + rng.randrange(1, 60))
            assert _visible_after_hiding(text, a, b) == [], repr(text[a:b])


def test_hidden_text_inside_a_finding_adds_nothing():
    # "Aisyah" is only ever inside the name, email and password, which are hidden already.
    assert pairs_of_hidden(SAMPLE, ["Aisyah"]) == pairs_of(SAMPLE)


def test_hidden_text_overlapping_findings_keeps_their_placeholders():
    text = "My name is Nur Aisyah binti Ahmad and IC 030415-10-1234 ok"
    found = pairs_of_hidden(text, ["Ahmad and IC 030415"])
    assert ("NAME", "Nur Aisyah binti Ahmad") in found
    assert ("IC", "030415-10-1234") in found
    assert ("HIDDEN", "and IC") in found


def test_hiding_a_warning_hides_it_too():
    text = "This is CONFIDENTIAL internal report data."
    safe, _ = detector.redact(text, hide=["CONFIDENTIAL internal report"])
    assert "CONFIDENTIAL" not in safe and "internal report" not in safe


@pytest.mark.parametrize("term", ["", "   ", ", .", "\n"])
def test_hiding_nothing_readable_is_ignored(term):
    assert detector.scan("Hello, world. Nice day.", [term]).findings == []


def test_hidden_text_is_matched_literally():
    text = "Formula a+b (c) [x] costs $5.00 and a.b too"
    safe, _ = detector.redact(text, hide=["a+b (c) [x]", "$5.00"])
    assert safe == "Formula [HIDDEN_1] costs [HIDDEN_2] and a.b too"


def test_hidden_text_matches_through_lookalike_characters():
    text = "Meet at Kg." + NBSP + "Baru tomorrow"
    found = pairs_of_hidden(text, ["Kg. Baru"])
    assert ("HIDDEN", "Kg." + NBSP + "Baru") in found


def test_hidden_text_is_not_found_in_placeholders():
    assert detector.scan("Call [PHONE_1] now", ["PHONE"]).findings == []


def test_api_hide_and_keep_ids_line_up():
    c = TestClient(app)
    text = "Ask Pak Mat, IC 030415-10-1234, about Pak Mat's farm."
    s = c.post("/api/scan", json={"text": text, "hide": ["Pak Mat"]}).json()
    assert [f["type"] for f in s["findings"]] == ["HIDDEN", "IC", "HIDDEN"]
    ic_id = next(f["id"] for f in s["findings"] if f["type"] == "IC")
    r = c.post("/api/redact", json={"text": text, "hide": ["Pak Mat"], "keep_ids": [ic_id]}).json()
    assert r["safe_text"] == "Ask [HIDDEN_1], IC 030415-10-1234, about [HIDDEN_1]'s farm."


def test_api_limits_hide_list():
    c = TestClient(app)
    assert c.post("/api/scan", json={"text": "x", "hide": ["a"] * 51}).status_code == 422
    assert c.post("/api/scan", json={"text": "x", "hide": ["a" * 201]}).status_code == 422


def pairs_of_hidden(text, hide):
    return {(f.type, f.value) for f in detector.scan(text, hide).findings}


@pytest.mark.skipif(shutil.which("node") is None, reason="Node.js not installed")
def test_browser_engine_hides_the_same_text():
    rng = random.Random("hide-parity")
    cases = [
        ["I live near Kampung Baru. KAMPUNG BARU is busy; kampung baru!", ["Kampung Baru"]],
        ["My name is Nur Aisyah binti Ahmad and IC 030415-10-1234 ok", ["Ahmad and IC 030415", "Aisyah"]],
        ["This is CONFIDENTIAL internal report data.", ["CONFIDENTIAL internal report"]],
        ["Formula a+b (c) [x] costs $5.00", ["a+b (c) [x]", "$5.00"]],
        ["Meet at Kg." + NBSP + "Baru " + EMOJI + " tomorrow", ["Kg. Baru"]],
        ["Call [PHONE_1] now", ["PHONE"]],
    ]
    for text in [SAMPLE, DOCUMENT]:
        for _ in range(100):
            a = rng.randrange(len(text))
            cases.append([text, [text[a:a + rng.randrange(1, 60)]]])
    script = (
        "const TD = require(process.argv[1]);"
        "const cp = (t, i) => [...t.slice(0, i)].length;"
        "const cases = JSON.parse(require('fs').readFileSync(0, 'utf8'));"
        "console.log(JSON.stringify(cases.map(([t, h]) => TD.scan(t, h).findings"
        ".map(f => [f.type, cp(t, f.start), cp(t, f.end), f.value, f.placeholder]))));"
    )
    out = subprocess.run(["node", "-e", script, str(ENGINE_JS)], input=json.dumps(cases),
                         capture_output=True, text=True, encoding="utf-8", check=True).stdout
    for (text, hide), js in zip(cases, json.loads(out)):
        py = [[f.type, f.start, f.end, f.value, f.placeholder] for f in detector.scan(text, hide).findings]
        assert js == py, f"engines disagree hiding {hide!r}"
