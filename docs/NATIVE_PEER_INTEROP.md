# Native peer interoperability transports

IAOGPT keeps transport negotiation local. A peer does not need to install IAOGPT,
change its programming language, or adopt an IAOGPT-specific runtime. The local
node selects only a locally installed driver for an endpoint explicitly advertised
by that peer.

## Implemented outbound drivers

| Transport | Native driver | Security boundary |
|---|---|---|
| HTTP/1.1 | `HTTPPeerTransportAdapter` | HTTPS with normal certificate validation; cleartext HTTP is loopback-only |
| WebSocket | `WebSocketPeerTransportAdapter` | WSS with normal certificate validation; cleartext WS is loopback-only |
| MQTT | `MQTTPeerTransportAdapter` | MQTTS with normal certificate validation; cleartext MQTT is loopback-only |
| QUIC | `QUICPeerTransportAdapter` | QUIC TLS certificate validation and ALPN `iao-peer-interop/1` |
| WebRTC | `WebRTCPeerTransportAdapter` | HTTPS signaling except loopback test endpoints; signed identity on the DataChannel |

Each driver uses a bounded signed identity challenge followed by signed capability
manifest negotiation. The peer identifier must match the signed transport identity
or the Ed25519 key-derived node identifier. A successful exchange is not a
federation admission, does not grant application capabilities, and does not
authorize storage, replication, compute, or remote execution.

## Native endpoint descriptors

The registry accepts endpoint descriptors with these transport names:

- `http`: `address` is an HTTPS URL; optional `path` selects the peer's
  interoperability endpoint.
- `websocket`: `address` is a WSS URL.
- `mqtt`: `address` is an MQTTS broker URL and `topic` is the peer's
  request topic. The peer responds to the supplied `reply_to` topic and echoes
  the correlation identifier.
- `quic`: `address` is `quic://host:port`; optional `ca_file` supplies
  an additional trust anchor. ALPN is fixed by the driver.
- `webrtc`: `signaling_url` is the peer's HTTPS SDP offer endpoint. It returns
  an SDP answer; the signed protocol exchange then runs over the DataChannel.

Endpoint descriptors are hints, never identity. They must be obtained from a
verified signed peer record or another authenticated source. Do not copy
credentials, passwords, bearer tokens, private keys, or local filesystem paths
into public discovery records.

## Test evidence

`tests/test_native_peer_transports.py` opens real loopback TCP HTTP and WebSocket
servers. `tests/test_advanced_peer_transports.py` opens a real local MQTT broker
(Mosquitto), QUIC TLS server, and WebRTC signaling/DataChannel server. These tests
prove protocol operation against controlled independent endpoints; they do not
prove global reachability or the presence of external public peers.

## Remaining integration boundary

The current federation node registers all five outbound drivers. Automatic
cross-transport discovery still requires signed native endpoint advertisements
and inbound listener services for peers that choose to expose those transports.
Until those are implemented and exercised against independently operated
external peers, the federation must report cross-transport coverage as
`DRIVER_REGISTERED_NOT_EXTERNALLY_VERIFIED`, not as universal interoperability.
