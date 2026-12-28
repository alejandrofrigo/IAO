from pathlib import Path
import json

ROOT = Path(__file__).resolve().parents[1]


def test_browser_uses_redundant_ephemeral_nostr_signaling():
    source = (ROOT / "web" / "nostr-signal-mesh.js").read_text(encoding="utf-8")
    assert "kind: 20000" in source
    assert '"#t": [TOPIC]' in source
    assert "schnorr.sign" in source
    assert "schnorr.verify" in source
    assert "globalThis.IAOGPTNobleCurves" in source
    assert "https://esm.sh/" not in source
    assert "https://cdn.jsdelivr.net/" not in source
    assert "library.schnorr.utils.randomPrivateKey()" in source
    assert "library.secp256k1.utils.randomPrivateKey()" in source
    assert "getSharedSecret(this.ecdhSecretKey" in source
    assert "NOSTR_RELAY_DISCONNECTED" in source
    assert "publishPresence" in source
    assert "sendSignal" in source


def test_browser_signaling_encrypts_sdp_and_binds_presence_to_ed25519():
    source = (ROOT / "web" / "nostr-signal-mesh.js").read_text(encoding="utf-8")
    assert 'name: "AES-GCM"' in source
    assert 'name: "Ed25519"' in source
    assert 'subtle.sign("Ed25519", this.identityPrivateKey' in source
    assert 'subtle.verify("Ed25519", identityKey' in source
    assert "payload.binding.nostrPublicKey !== event.pubkey" in source
    assert "payload.to !== this.peerId" in source
    assert "payload.bindingSignature" in source
    assert "connectPeerRelays" in source
    assert source.count("relayUrls: this.urls.slice") == 2
    assert "MAX_RELAY_CONNECTIONS = 12" in source
    assert "this.peers.set(payload.from, remote)" in source


def test_browser_transport_prefers_automatic_mesh_and_keeps_manual_fallback():
    source = (ROOT / "web" / "hostless-federation.js").read_text(encoding="utf-8")
    assert "IAOGPTNostrSignalMesh" in source
    assert "this.signalingMesh.sendSignal(to, payload)" in source
    assert 'event?.state === "PEER_AUTHENTICATED"' in source
    assert "automaticDiscovery:" in source
    assert "presenceAcceptedRelays" in source
    assert "manualFirstContactAvailable: true" in source
    assert "stun:stun.l.google.com:19302" in source
    assert "SIGNED_HANDSHAKE_INVALID" in source
    assert "PEER_HANDSHAKE_REQUIRED" in source


def test_browser_bootstrap_is_multi_relay_and_does_not_grant_membership():
    config = json.loads((ROOT / "web" / "federation-bootstrap.json").read_text(encoding="utf-8"))
    assert config["protocol"] == "NIP-01_KIND_20000_EPHEMERAL_ENCRYPTED_WEBRTC_SIGNALING"
    assert len(config["signal_relays"]) >= 3
    assert "wss://relay.nostr.net" in config["signal_relays"]
    assert "wss://relay.damus.io" not in config["signal_relays"]
    assert "wss://relay.nostr.band" not in config["signal_relays"]
    assert config["policies"]["relay_is_authority"] is False
    assert config["policies"]["relay_can_admit_peers"] is False
    assert config["policies"]["sdp_and_ice_encrypted_end_to_end"] is True
    assert config["policies"]["peer_admission_requires_existing_ed25519_bilateral_consent"] is True


def test_chat_loads_signaling_before_transport_and_service_worker_caches_it():
    html = (ROOT / "web" / "iaogpt-gpt.html").read_text(encoding="utf-8")
    service_worker = (ROOT / "web" / "iao-sw.js").read_text(encoding="utf-8")
    assert html.index('src="./nostr-curves.bundle.js"') < html.index('src="./nostr-signal-mesh.js"') < html.index('src="./hostless-federation.js"')
    assert '"./nostr-curves.bundle.js"' in service_worker
    assert '"./nostr-signal-mesh.js"' in service_worker
    assert '"./federation-bootstrap.json"' in service_worker
    assert 'CACHE_PREFIX + "v10"' in service_worker
    chat = (ROOT / "web" / "iaogpt-gpt.js").read_text(encoding="utf-8")
    assert 'fetch("./federation-bootstrap.json"' in chat
    assert "signalingRelays:Array.isArray(bootstrap.signal_relays)" in chat


def test_public_relay_probe_is_ephemeral_and_contains_no_user_data():
    source = (ROOT / "tests" / "nostr-public-relay-probe.mjs").read_text(encoding="utf-8")
    assert '"REQ"' in source
    assert '"EOSE"' in source
    assert '"EVENT"' in source
    assert "published_events: 1" in source
    assert 'from "@noble/curves/secp256k1"' in source
    assert "probe_event_ephemeral: true" in source
    assert "probe_event_contains_user_data: false" in source
    assert "config.signal_relays.map(probe)" in source
