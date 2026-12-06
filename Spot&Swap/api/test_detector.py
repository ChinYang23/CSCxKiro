"""Run: pytest -q"""
from fastapi.testclient import TestClient

import detector
from main import app

SAMPLE = (
    "Hi, can you help me write an email to my bank? My name is Nur Aisyah binti Ahmad, "
    "IC 030415-10-1234, phone 012-345 6789, email aisyah.ahmad@gmail.com. "
    "My account no is 1642 3398 7710 and my card 4111 1111 1111 1111 was charged twice. "
    "I live at No. 12, Jalan Mawar 3, Taman Sri Mawar, 43000 Kajang, Selangor. "
    "My online banking password: Aisyah@2003 and the TAC I got was 482913. "
    "Also mention I was diagnosed with asthma so I couldn't go to the branch. "
    "This is from our CONFIDENTIAL internal report. API key sk-proj-a8F3kL29xQ7mN4pR6tV1wY5z just in case."
)


def types_of(text):
    return [f.type for f in detector.scan(text).findings]


def test_sample_finds_everything():
    t = types_of(SAMPLE)
    for expected in ["NAME", "IC", "PHONE", "EMAIL", "BANK_ACC", "CARD", "ADDRESS",
                     "PASSWORD", "OTP", "HEALTH", "CONFIDENTIAL", "API_KEY"]:
        assert expected in t, f"missing {expected}: {t}"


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


def test_invalid_ic_and_card_ignored():
    assert "IC" not in types_of("Order number 031399-10-1234")      # month 13
    assert "CARD" not in types_of("Tracking 4111 1111 1111 1112")    # fails Luhn


def test_no_false_alarm_on_plain_text():
    assert detector.scan("Can you explain photosynthesis for my biology class?").verdict == "safe"
    assert "PASSWORD" not in types_of("I forgot my password and need help resetting it")


def test_redact_and_restore_roundtrip():
    safe, mapping = detector.redact(SAMPLE)
    assert "030415-10-1234" not in safe and "[IC_1]" in safe
    assert "Aisyah@2003" not in safe
    assert "CONFIDENTIAL" in safe            # warning-only, not redacted
    reply = "Dear Sir, I am [NAME_1] (IC [IC_1]). Please call [PHONE_1]."
    restored = detector.restore(reply, mapping)
    assert restored == "Dear Sir, I am Nur Aisyah binti Ahmad (IC 030415-10-1234). Please call 012-345 6789."


def test_same_value_same_placeholder():
    safe, _ = detector.redact("Call 012-345 6789 or again 012-345 6789")
    assert safe.count("[PHONE_1]") == 2


def test_keep_ids():
    result = detector.scan(SAMPLE)
    name_id = next(f.id for f in result.findings if f.type == "NAME")
    safe, mapping = detector.redact(SAMPLE, result, {name_id})
    assert "Nur Aisyah binti Ahmad" in safe and "[NAME_1]" not in mapping


def test_api_endpoints():
    c = TestClient(app)
    r = c.post("/api/scan", json={"text": SAMPLE}).json()
    assert r["verdict"] == "high" and r["count"] >= 12
    assert all("value" not in f for f in r["findings"])           # values never echoed by /scan
    red = c.post("/api/redact", json={"text": SAMPLE}).json()
    back = c.post("/api/restore", json={"text": red["safe_text"], "mapping": red["mapping"]}).json()
    assert back["text"] == SAMPLE
    ex = c.post("/api/explain", json={"types": ["IC", "PHONE"]}).json()
    assert set(ex["explanations"]) == {"IC", "PHONE"}


def test_plan_structure():
    plan = detector.response_plan(detector.scan(SAMPLE))
    assert plan[0]["about"] is None and any(p["about"] == "Bank card number" for p in plan)
    assert detector.response_plan(detector.scan("hello there")) == []


def test_web_app_served():
    c = TestClient(app)
    r = c.get("/")
    assert r.status_code == 200 and "Spot&amp;Swap" in r.text
    assert c.get("/api/health").json()["ok"] is True
