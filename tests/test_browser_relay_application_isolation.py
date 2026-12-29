from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _method(source: str, signature: str, next_signature: str) -> str:
    start = source.index(signature)
    end = source.index(next_signature, start)
    return source[start:end]


def test_nostr_transport_accepts_only_encrypted_hello_control_messages():
    nostr = (ROOT / "web" / "nostr-signaling.js").read_text(encoding="utf-8")
    send = _method(nostr, "async sendMessage(peerId, payload)", "async send(peerId, envelope)")
    receive = _method(nostr, "async processMessage(event, message, remote)", "async processSignal(event, message, remote)")
    assert 'payload?.type !== "hello"' in send
    assert 'envelope.payload?.type !== "hello"' in receive
    assert "NOSTR_APPLICATION_PAYLOAD_FORBIDDEN" in send


def test_application_and_binary_payloads_never_fall_back_to_nostr_relays():
    hostless = (ROOT / "web" / "hostless-federation.js").read_text(encoding="utf-8")
    receive = _method(hostless, "async receiveNostrMessage(peerId, payload)", "async sendPeerPacket(peerId, channel, packet)")
    send_packet = _method(hostless, "async sendPeerPacket(peerId, channel, packet)", "bindChannel(peerId, channel)")
    send_binary = _method(hostless, "async sendBinary(peerId, requestId, index, chunk)", "async send(payload)")
    send = _method(hostless, "async send(payload)", "async retransmit(channel)")
    assert 'payload.type !== "hello"' in receive
    assert "nostrSignaling.sendMessage" not in send_packet
    assert "nostrSignaling.sendMessage" not in send_binary
    assert "nostrSignaling.sendMessage" not in send
    assert "sendLibp2pPacket(peerId, JSON.parse(packet))" in send
    assert "deliveredTransports.add(\"webrtc-datachannel\")" in send
    assert "deliveredTransports.add(\"libp2p-circuit-relay-v2\")" in send
    assert '"offline"' in send
    assert "libp2p-circuit-relay-v2" in send_binary
    assert "dialProtocol(remoteLibp2pPeerId, \"/iaogpt/federation-binary/1.0.0\")" in send_binary


def test_nostr_publish_waits_are_bounded_per_relay():
    source = (ROOT / "web" / "nostr-signaling.js").read_text(encoding="utf-8")
    assert "async publishEvent(event)" in source
    assert "setTimeout(() => resolve(null), 5000)" in source
    assert "Promise.allSettled(this.pool.publish" not in source
    assert "timedOutRelays" in source
