from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHAT_HTML = (ROOT / "web" / "iaogpt-gpt.html").read_text(encoding="utf-8")
CHAT_JS = (ROOT / "web" / "iaogpt-gpt.js").read_text(encoding="utf-8")
ADMISSION_JS = (ROOT / "web" / "iaogpt-automatic-admission.js").read_text(encoding="utf-8")
HOSTLESS_JS = (ROOT / "web" / "hostless-federation.js").read_text(encoding="utf-8")


def test_single_public_chat_starts_automatic_voluntary_basic_admission():
    assert 'id="new-chat"' in CHAT_HTML
    assert "Al pulsar «Nuevo chat»" in CHAT_HTML
    assert "handshake criptográfico bilateral" in CHAT_HTML
    assert '<script src="./hostless-federation.js"></script>' in CHAT_HTML
    assert '<script src="./iaogpt-automatic-admission.js"></script>' in CHAT_HTML
    assert 'type="module" src="./iaogpt-gpt.js"' in CHAT_HTML
    assert CHAT_HTML.index("hostless-federation.js") < CHAT_HTML.index("iaogpt-automatic-admission.js")
    assert "federation-invitation.html" not in CHAT_HTML


def test_new_chat_is_the_explicit_trigger_for_limited_signed_consent():
    assert '$("#new-chat").addEventListener("click",newChat)' in CHAT_JS
    assert "async function newChat()" in CHAT_JS
    assert "await startAutomaticAdmission()" in CHAT_JS
    assert 'action: "EXPLICIT_NEW_CHAT_ACTION"' in ADMISSION_JS
    assert "this.sign(body)" in ADMISSION_JS
    assert 'capabilities: ["federation.message"]' in ADMISSION_JS
    for capability in (
        "remote.task.execute",
        "storage.contribute",
        "relay.host",
        "federated.memory.sync",
        "device.control",
        "private.data.read",
    ):
        assert capability in ADMISSION_JS
    assert "IAOGPT_BROWSER_BASIC_CONSENT_V1" in ADMISSION_JS


def test_chat_only_reports_membership_after_verified_bilateral_admission():
    assert "La admisión efectiva requiere handshake criptográfico bilateral." in CHAT_HTML
    assert 'event.state==="ADMITTED_SCOPED"' in CHAT_JS
    assert "SIGNED_MESSAGE_RECEIPT_VERIFIED" in CHAT_JS
    assert "NATIVE_BROWSER_SESSION_ADMITTED" in CHAT_JS
    assert "MEMBER" not in CHAT_JS


def test_new_chat_does_not_create_identity_before_explicit_user_action():
    assert "async function newChat()" in CHAT_JS
    assert 'addEventListener("click",newChat)' in CHAT_JS
    load_function = CHAT_JS.split("async function load()", 1)[1].split('$("#composer")', 1)[0]
    assert "startAutomaticAdmission" not in load_function
    assert "load();" in CHAT_JS


def test_federation_identity_uses_non_exportable_persistent_ed25519_key():
    assert 'crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"])' in HOSTLESS_JS
    assert 'put(pair, "ed25519")' in HOSTLESS_JS
    assert 'crypto.subtle.exportKey("raw", this.identity.publicKey)' in HOSTLESS_JS


def test_bootstrap_allows_native_endpoint_or_one_optional_signaling_relay():
    import json

    config = json.loads((ROOT / "web" / "federation-bootstrap.json").read_text(encoding="utf-8"))
    assert config["signaling_urls"] == []
    assert config["active_signaling_relays_verified"] == 0
    assert config["native_endpoints"] == []
    assert "do not substitute public third-party relays" in config["note"]
    assert "BLOCKED_NO_NATIVE_ENDPOINT_OR_SIGNALING" in ADMISSION_JS
    assert "BLOCKED_TWO_RELAY_ORIGINS_REQUIRED" not in ADMISSION_JS
    assert "state: relayCount >= 1 ? \"AUTOMATIC_DISCOVERY_ACTIVE\"" in ADMISSION_JS


def test_service_worker_caches_only_the_new_chat_shell():
    source = (ROOT / "web" / "iao-sw.js").read_text(encoding="utf-8")
    assert "iaogpt-chat-shell-v2" in source
    assert '"./iaogpt-gpt.html"' in source
    assert '"./iaogpt-gpt.js"' in source
    assert "federation-invitation.html" not in source
    assert "local-chat.html" not in source
