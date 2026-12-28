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
    assert "nativeEndpoints:Array.isArray(config.native_endpoints)" in source
    assert "NATIVE_BROWSER_SESSION_ADMITTED" in source


def test_browser_native_bridge_uses_signed_challenge_consent_and_durable_receipt() -> None:
    source = (ROOT / "web" / "iaogpt-automatic-admission.js").read_text(encoding="utf-8")
    assert 'schema: "IAOGPT_BROWSER_BASIC_CONSENT_V1"' in source
    assert 'action: "EXPLICIT_NEW_CHAT_ACTION"' in source
    assert '"/fed/v1/browser/challenge"' in source
    assert '"/fed/v1/browser/admission"' in source
    assert '"/fed/v1/browser/message"' in source
    assert "NATIVE_CHALLENGE_SIGNATURE_OR_BINDING_INVALID" in source
    assert "NATIVE_ADMISSION_RECEIPT_INVALID" in source
    assert "NATIVE_MESSAGE_RECEIPT_INVALID" in source
    assert 'status: "ADMITTED_SCOPED"' in source
    assert 'transport: "https-native-federation-bridge"' in source
    assert 'nativeRegistryPersisted: true' in source
    assert 'browserPersistentNode: false' in source


def test_browser_to_browser_discovery_needs_only_one_optional_wss_relay() -> None:
    config = json.loads((ROOT / "web" / "federation-bootstrap.json").read_text(encoding="utf-8"))
    source = (ROOT / "web" / "iaogpt-automatic-admission.js").read_text(encoding="utf-8")
    assert config["signaling_urls"] == []
    assert config["native_endpoints"] == []
    assert config["active_signaling_relays_verified"] == 0
    assert 'state: "BLOCKED_NO_NATIVE_ENDPOINT_OR_SIGNALING"' in source
    assert 'state: relayCount >= 1 ? "AUTOMATIC_DISCOVERY_ACTIVE"' in source
    assert "SIGNALING_RELAY_MUST_USE_WSS" in source


def test_native_admission_api_is_opt_in_and_checks_origin_and_ed25519_proofs() -> None:
    source = (ROOT / "apps" / "api" / "main.py").read_text(encoding="utf-8")
    assert 'IAO_FEDERATION_BROWSER_AUTO_ADMISSION' in source
    assert 'request.headers.get("origin"' in source
    assert 'node.auto_enroll_open_publication(' in source
    assert 'NATIVE_CHALLENGE_SIGNATURE_INVALID' in source
    assert 'BROWSER_BASIC_CONSENT_SIGNATURE_INVALID' in source
    assert 'BROWSER_MESSAGE_REPLAYED' in source
    assert 'PRAGMA synchronous=FULL' in source

def test_network_research_is_applied_without_adding_a_parallel_mandatory_stack() -> None:
    decision = (ROOT / "docs" / "architecture" /
                "IAOGPT_DECENTRALIZED_NETWORK_INTEGRATION_DECISION.md").read_text(encoding="utf-8")
    transport_doc = (ROOT / "docs" / "architecture" /
                     "browser-federation-state.md").read_text(encoding="utf-8")
    cargo = (ROOT / "mobile" / "rust" / "edge-core" / "Cargo.toml").read_text(encoding="utf-8")

    assert "GNUnet Distance Vector" in decision
    assert "NKN" in decision
    assert "p2panda" in decision
    assert "omega/federation_replication_transport.py" in decision
    assert "omega/independent_peer_recovery_transport.py" in decision
    assert "AutoNAT, Circuit Relay v2 and DCUtR" in decision
    assert "one reachable WSS signaling relay" in decision.lower()
    assert "at least two independent WSS signaling relays" not in transport_doc
    assert "Automatic room discovery requires at least one reachable WSS origin" in transport_doc
    assert '"relay"' in cargo and '"autonat"' in cargo and '"dcutr"' in cargo


def test_chat_registers_offline_shell_without_deleting_transformers_model_cache() -> None:
    html = (ROOT / "web" / "iaogpt-gpt.html").read_text(encoding="utf-8")
    source = (ROOT / "web" / "iaogpt-gpt.js").read_text(encoding="utf-8")
    worker = (ROOT / "web" / "iao-sw.js").read_text(encoding="utf-8")
    manifest = json.loads((ROOT / "web" / "manifest.webmanifest").read_text(encoding="utf-8"))

    assert '<link rel="manifest" href="./manifest.webmanifest">' in html
    assert 'navigator.serviceWorker.register("./iao-sw.js"' in source
    assert "async function importModuleWithTimeout(url,timeoutMs=15000)" in source
    assert "Promise.race([" in source
    assert "env.useBrowserCache=true" in source
    assert 'CACHE_PREFIX = "iaogpt-chat-shell-"' in worker
    assert 'key.startsWith(CACHE_PREFIX)' in worker
    assert 'key !== CACHE' in worker
    assert 'keys.filter(key => key !== CACHE)' not in worker
    assert manifest["start_url"] == "./iaogpt-gpt.html"
    assert manifest["display"] == "standalone"


def test_chat_has_retry_and_public_availability_monitor() -> None:
    html = (ROOT / "web" / "iaogpt-gpt.html").read_text(encoding="utf-8")
    source = (ROOT / "web" / "iaogpt-gpt.js").read_text(encoding="utf-8")
    workflow = (ROOT / ".github" / "workflows" / "chat-web-availability.yml").read_text(encoding="utf-8")

    assert 'id="retry-model"' in html
    assert 'retryModel?.addEventListener("click",load)' in source
    assert 'window.addEventListener("online"' in source
    assert 'window.addEventListener("offline"' in source
    assert 'cron: "*/15 * * * *"' in workflow
    assert "iaogpt-gpt.html" in workflow
    assert "federation-bootstrap.json" in workflow


def test_all_browser_peer_identity_paths_use_canonical_libp2p_peer_ids() -> None:
    hostless = (ROOT / "web" / "hostless-federation.js").read_text(encoding="utf-8")
    admission = (ROOT / "web" / "iaogpt-automatic-admission.js").read_text(encoding="utf-8")

    assert "libp2pEd25519PeerId(b64ToBytes(card.publicKey))" in hostless
    assert "const derivedId = libp2pEd25519PeerId(b64ToBytes(msg.publicKey));" in hostless
    assert "await digest(msg.publicKey)" not in hostless
    assert "const BASE58 =" in admission
    assert "const peerIdFromPublicKey = async value" not in admission
    assert "await peerIdFromPublicKey(message.publicKey)" in admission


def test_explicit_new_chat_persists_basic_consent_when_bootstrap_is_unavailable() -> None:
    source = (ROOT / "web" / "iaogpt-gpt.js").read_text(encoding="utf-8")

    assert 'async function startAutomaticAdmission()' in source
    assert 'let bootstrapFailure=null' in source
    assert 'await automaticAdmissionNode.startWithBasicConsent()' in source
    assert 'Consentimiento BASIC firmado y guardado en este equipo.' in source
    assert 'EXPLICIT_NEW_CHAT_ACTION' in (
        ROOT / "web" / "iaogpt-automatic-admission.js"
    ).read_text(encoding="utf-8")


def test_chat_exposes_pinned_cdn_mirror_and_monitors_both_delivery_paths() -> None:
    html = (ROOT / "web" / "iaogpt-gpt.html").read_text(encoding="utf-8")
    source = (ROOT / "web" / "iaogpt-gpt.js").read_text(encoding="utf-8")
    workflow = (ROOT / ".github" / "workflows" / "chat-web-availability.yml").read_text(encoding="utf-8")
    docs = (ROOT / "docs" / "architecture" / "chat-web-availability.md").read_text(encoding="utf-8")

    mirror = "https://cdn.jsdelivr.net/gh/alejandrofrigo/IAO@f45f58d3a3d50dfb543e06475ab43b2cebb93fba/web/iaogpt-gpt.html"
    assert 'id="mirror"' in html and mirror in html
    assert "CDN mirror html" in workflow
    assert "CDN mirror runtime" in workflow
    assert "CDN mirror federation" in workflow
    assert "Secondary web delivery path" in docs
    assert "mirror=" + '"' + mirror + '"' in source
