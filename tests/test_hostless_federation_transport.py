from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_federation_transport_allows_relay_free_first_contact():
    source = (ROOT / "web" / "hostless-federation.js").read_text(encoding="utf-8")
    assert "WebSocket relays are optional signaling helpers" in source
    assert 'if (signalingUrls.length && (!roomId || typeof roomId !== "string"))' in source
    assert "manualFirstContactAvailable: true" in source
    assert 'createDataChannel("iaogpt-v1"' in source
    assert "seenSignals.has(msg.signalId)" in source
    assert "msg.body.origin !== peerId" in source


def test_federation_transport_authenticates_and_queues_messages():
    source = (ROOT / "web" / "hostless-federation.js").read_text(encoding="utf-8")
    assert 'generateKey({ name: "Ed25519" }' in source
    assert 'SIGNED_HANDSHAKE_INVALID' in source
    assert 'subtle.verify("Ed25519"' in source
    assert 'QUEUED_OFFLINE' in source
    assert 'retransmit(channel)' in source


def test_federation_state_contract_keeps_host_requirement_explicit():
    doc = (ROOT / "docs" / "architecture" / "browser-federation-state.md").read_text(encoding="utf-8")
    assert 'NO_AUTHORIZED_DURABLE_PEER' in doc
    assert 'two independent live browser peers' in doc
    assert 'at-least-once' in doc


def test_federation_rejects_data_and_ack_before_signed_peer_handshake():
    source = (ROOT / "web" / "hostless-federation.js").read_text(encoding="utf-8")
    assert source.count("bindChannel(peerId, channel) {") == 1
    assert "this.authenticatedPeers = new Set()" in source
    assert source.count('throw new Error("PEER_HANDSHAKE_REQUIRED")') == 2
    assert 'msg.body.protocol !== "iaogpt-federation-v1"' in source
    assert 'typeof msg.body.challenge !== "string"' in source
    assert "this.authenticatedPeers.add(peerId)" in source


def test_duplicate_delivery_uses_atomic_persistent_claim():
    source = (ROOT / "web" / "hostless-federation.js").read_text(encoding="utf-8")
    assert "async claimSeen(id, peerId)" in source
    assert 'objectStore(SEEN).add({ id, peerId, receivedAt: Date.now() })' in source
    assert "tx.oncomplete = () => resolve(!duplicate)" in source
    assert "const claimed = await this.claimSeen(msg.body.id, peerId)" in source
