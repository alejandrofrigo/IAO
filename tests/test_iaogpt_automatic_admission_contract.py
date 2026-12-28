from __future__ import annotations

import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_new_chat_loads_browser_admission_before_chat_controller() -> None:
    html = (ROOT / "web" / "iaogpt-gpt.html").read_text(encoding="utf-8")
    assert '<script src="./hostless-federation.js"></script>' in html
    assert '<script src="./iaogpt-automatic-admission.js"></script>' in html
    assert html.index("hostless-federation.js") < html.index("iaogpt-automatic-admission.js")
    assert html.index("iaogpt-automatic-admission.js") < html.index('type="module" src="./iaogpt-gpt.js"')


def test_new_chat_starts_automatic_admission_and_retries_blocked_discovery() -> None:
    source = (ROOT / "web" / "iaogpt-gpt.js").read_text(encoding="utf-8")
    assert 'async function newChat()' in source
    assert "startAutomaticAdmission()" in source
    assert "scheduleAdmissionRetry()" in source
    assert 'fetch("./federation-bootstrap.json"' in source
    assert "CONSENT_SIGNED_CANDIDATE" not in source


def test_browser_admission_requires_mutual_signed_basic_consent_and_nonce_ack() -> None:
    source = (ROOT / "web" / "iaogpt-automatic-admission.js").read_text(encoding="utf-8")
    assert 'schema: "IAOGPT_BROWSER_BASIC_CONSENT_V1"' in source
    assert 'action: "EXPLICIT_NEW_CHAT_ACTION"' in source
    assert "REMOTE_BASIC_CONSENT_INVALID" in source
    assert "REMOTE_BASIC_CONSENT_SIGNATURE_INVALID" in source
    assert "BILATERAL_ADMISSION_ACK_BINDING_INVALID" in source
    assert "BILATERAL_ADMISSION_ACK_SIGNATURE_INVALID" in source
    assert 'status: "ADMITTED_SCOPED"' in source
    assert 'this.storeRequest("admissions", "put", record)' in source
    assert "SIGNED_MESSAGE_RECEIPT_VERIFIED" in source


def test_automatic_discovery_fails_closed_without_two_distinct_wss_origins() -> None:
    config = json.loads((ROOT / "web" / "federation-bootstrap.json").read_text(encoding="utf-8"))
    source = (ROOT / "web" / "iaogpt-automatic-admission.js").read_text(encoding="utf-8")
    assert config["signaling_urls"] == []
    assert config["active_signaling_relays_verified"] == 0
    assert "BLOCKED_TWO_RELAY_ORIGINS_REQUIRED" in source
    assert "BLOCKED_TWO_RELAY_ORIGINS_UNAVAILABLE" in source
    assert "SIGNALING_RELAY_MUST_USE_WSS" in source
    assert "new URL(url).origin" in source
