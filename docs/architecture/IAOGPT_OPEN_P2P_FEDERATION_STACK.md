# IAOGPT open P2P federation technology stack

## Goal and non-negotiable boundary

Build an open, permissionless-to-discover network of independently operated peers. Discovery, transport reachability, cryptographic identity, bilateral admission, capability grants, durable replication, and recovery are separate states with separate evidence.

No directory, bootstrap peer, relay, GitHub workflow, or service provider is a membership authority. Bootstrap peers and relays are replaceable connectivity aids only. A peer becomes a scoped federation member only after its operator has opted in and the bilateral signed admission protocol succeeds. No remote code is installed or executed by discovery or compatibility negotiation.

A worldwide mesh cannot be guaranteed by software alone: nodes can be offline, firewalled, incompatible, or unwilling to participate. The system must report those conditions honestly and keep retrying within local resource limits.

## Technology selection

| Layer | Selected technology | Status in this repository |
|---|---|---|
| Peer discovery | libp2p Kademlia DHT; optional IPFS DHT namespace for public candidate discovery | Implemented; public discovery remains observation, not membership |
| Stable transports | libp2p TCP, QUIC v1, WebSocket | Enabled by the persistent Python peer and discovery host |
| Browser connectivity | libp2p WebRTC Direct / WebRTC, WebTransport | Advertised-address families are recognized; not enabled in the stable Python runtime profile |
| NAT reachability | AutoNAT, hole punching, Circuit Relay v2 | Design target; must be implemented and tested end-to-end before claimed available |
| Secure channel | libp2p Noise; QUIC's TLS 1.3 transport security | Noise configured on the application host; QUIC uses its libp2p transport security |
| Application identity | Ed25519 signed peer identity and bilateral admission; browser/native use the canonical libp2p PeerID encoding | Implemented with shared deterministic test vector |
| Capability negotiation | Signed protocol manifest, compatibility preflight, least-privilege capability grants | Implemented; arbitrary peer code is never downloaded or executed |
| Event dissemination | libp2p GossipSub with peer scoring, signed records, bounded topics | Candidate for the next protocol integration; existing application gossip is not evidence that GossipSub is active |
| Content addressing | CID, multihash, IPLD and CAR | Target for portable content manifests and verifiable shard identifiers; not a claim that Bitswap is currently active |
| Block exchange | Bitswap or an interoperable libp2p block exchange protocol | Not yet integrated into the live federation daemon |
| Durable replication | Existing encrypted libp2p replication streams, SQLite WAL journals, signed receipts | Implemented behind bilateral admission and local replication consent |
| Conflict-free state sync | CRDT protocol such as Automerge sync, with per-peer durable sync state | Candidate for replicated shared state; not yet integrated |
| Independent recovery | Signed source-loss proof, independent replica retrieval, persisted recovery receipt | Protocol and tests exist; independent public operator proof still required |
| Optional anonymity | Tor onion transport as an additional route | Separate/optional runtime capability; not a prerequisite for the P2P core |

## Multi-transport runtime profile

The persistent peer now listens on three transport endpoints using the same stable libp2p identity:

- TCP: `/ip4/0.0.0.0/tcp/4001`
- QUIC v1: `/ip4/0.0.0.0/udp/4001/quic-v1`
- WebSocket: `/ip4/0.0.0.0/tcp/4002/ws`

The discovery host enables TCP, QUIC and WebSocket dialing. The portable launcher checks that the TCP, UDP/QUIC and WebSocket ports are locally available before declaring the peer ready. The standalone Compose profile exposes TCP 4001, UDP 4001 and TCP 4002.

Operators using a firewall or router must permit the relevant TCP and UDP mappings. A successful local bind is not proof of public reachability. Public reachability must be established through independent dial-back observations (for example AutoNAT), and the report must distinguish direct, relayed and unreachable states.

The Python package version is pinned in `pyproject.toml`. Its transport options are version-specific; the implementation must not silently assume that WebRTC, WebTransport, AutoNAT, hole punching or relay are available merely because their multiaddr strings appear in DHT records.

## Bounded, non-hub overlay policy

The live peer runtime enforces a local degree ceiling of 32, reduced to the peer's local resource capacity where that is lower. Startup reconnection, local-link discovery, explicit invitations and DHT candidate dialing all consult the same connection inventory before opening a new connection. If the runtime cannot inspect that inventory, it opens no additional discovery dials. This prevents one node from accumulating unbounded direct neighbors; it does **not** prove global vertex-disjoint routes. Such route-independence remains a separate evidence gate and must not be reported as verified from local degree alone.

## Peer-verified external reachability

The native peer no longer treats a configured public URL as the only way to announce its browser-facing transport. After an authenticated Identify exchange, it takes the observed public IP and combines it with its actual WebRTC Direct UDP listener port and certificate fingerprint. The candidate is not advertised merely because it was constructed: the peer asks connected federation peers to AutoNAT-dial that exact multiaddress, and only accepts it after two distinct authenticated peers report successful dial-back. The confirmed address is then added to the local swarm's external-address inventory and announced in signed GossipSub, bound to the local PeerID.

This procedure removes dependence on a third-party STUN/TURN/signaling directory for public native peers. It does not promise reachability through every NAT: port-restricted or symmetric NAT mappings may fail the exact dial-back. Such peers must use direct DCUtR hole punching where supported or an explicitly consented, independently operated Circuit Relay v2 peer. Relay operators forward traffic but never grant membership or trust.

The two dial-back identities provide corroborating reachability observations, not proof of two independent human operators. Independent failure-domain accreditation remains separate.

## Native WebRTC Direct transport implementation

The Rust edge core now includes the libp2p WebRTC Direct transport alongside TCP and QUIC. Standalone `server-node` peers bind a UDP WebRTC Direct listener; the DTLS certificate is persisted under the peer's federation state directory with owner-only file permissions on Unix, so its advertised certificate hash remains stable across restarts. The listener's multiaddress is included in the runtime's listen-address inventory. A regression test verifies certificate persistence.

This transport addition is not yet proof of public reachability: wildcard bind addresses must be replaced with externally verified addresses before publication, and AutoNAT/peer reachability evidence must bind the advertised address to the authenticated PeerID. The transport must not be counted as a successful browser connection until cross-runtime browser↔native message, consent, reconnect and source-loss tests pass.

## Browser-to-native P2P transport

The browser's current first-contact path is a self-certifying invitation containing the canonical libp2p Ed25519 PeerID and public key, followed by direct WebRTC offer/answer exchange over a channel chosen by the two operators. It does not publish a hosted URL or contact a central signaling directory.

The next interoperable transport is libp2p WebRTC Direct: a browser dials a publicly reachable peer's UDP multiaddress containing `/webrtc-direct/certhash/<hash>/p2p/<peer-id>`. The peer's signed multiaddress is learned from other admitted peers or an operator-shared invitation, not from a central registry. This path does not require a trusted TLS certificate or a separate signaling service. Browser peers cannot listen on WebRTC Direct; they dial public native peers. For browser-to-browser or NAT-restricted peers, optional Circuit Relay v2 must be provided by multiple independently operated federation peers, with relay service carrying no membership or trust authority.

Implementation acceptance sequence:
1. Add the native WebRTC Direct transport to the standalone Rust peer as an optional transport, preserving TCP/QUIC and the existing consent gates.
2. Publish the resulting WebRTC Direct multiaddress as a signed peer record and verify it against the transport-authenticated PeerID.
3. Bundle a browser WASM libp2p client locally (no CDN) using the official `libp2p-webrtc-websys` transport and the same federation request/response protocol.
4. Test browser-to-native message exchange, peer identity binding, signed BASIC consent, reconnect, and source-loss behavior across Chromium, Firefox and WebKit where supported.
5. Add peer-operated Circuit Relay v2 only as a replaceable fallback path; remove the manual SDP exchange only after the native/WASM interoperability tests pass.

This is a target integration plan, not a claim that WebRTC Direct is already active in the IAOGPT runtime.

## Autonomous cycle, in order

1. Discover candidates from multiple replaceable DHT/bootstrap routes and persist observations locally.
2. Classify each advertised multiaddr by transport; try enabled transports in a bounded, rotating schedule.
3. Record transport outcomes separately from authenticated peer identity.
4. Negotiate the signed IAOGPT protocol/capability manifest before attempting membership.
5. Complete bilateral Ed25519 admission only when both sides consent; assign a short, renewable, least-privilege membership lease.
6. Exchange signed application messages and verify receipts.
7. Replicate only content explicitly offered by the remote operator; verify CID/hash, encryption, signer, quota and durable receipt.
8. Periodically challenge replicas and perform source-loss recovery from a different independently controlled operator.
9. Publish signed, bounded evidence summaries through the P2P network; reject replay, stale sequence numbers, equivocation and oversized messages.
10. Adapt discovery and retry budgets from measured success/failure classes without exceeding local CPU, bandwidth, storage or operator policy.

## Security and anti-abuse requirements

- Treat DHT records and peer-exchange data as untrusted hints, never as identity or consent.
- Bind every application identity to the authenticated libp2p PeerID and prove possession of the Ed25519 key.
- Use nonce/challenge-bound signed handshakes, monotonic sequence numbers, expirations and replay protection.
- Use GossipSub peer scoring, message validation, topic quotas and backoff if/when GossipSub is integrated; do not flood every known peer.
- Rate-limit inbound handshakes, candidate dials, message size, shard size, storage quota and retries.
- Keep storage, compute, private data, task execution and software installation as separate explicit capabilities.
- Do not use a central HTTPS directory as a required authority. Optional gateways may help constrained clients but cannot be the only route or certify membership.
- Keep bootstrap peers and relay peers replaceable; measure concentration and avoid a single operator controlling the only bootstrap path.
- Preserve revocation, lease expiry and local shutdown controls.

## Evidence contract

Never conflate the following counters:

- `discovered_candidates`
- `transport_connected_peers`
- `authenticated_libp2p_peer_ids`
- `verified_iaogpt_identities`
- `bilateral_admissions_completed`
- `signed_messages_exchanged`
- `independent_replication_receipts`
- `source_loss_recoveries_verified`

A CI runner can test code and observe public DHT routes during its lifetime. It is not a permanent peer and cannot attest to durable remote storage. A global mesh claim remains false until multiple independent operators have persistent identities, signed admission receipts, actual encrypted data transfer, durable replica receipts, and successful recovery after origin loss.

## References

- IPFS architecture and content routing: https://docs.ipfs.tech/concepts/how-ipfs-works/
- IPFS DHT: https://docs.ipfs.tech/concepts/dht/
- libp2p transport connectivity: https://libp2p.io/connectivity/
- libp2p QUIC: https://libp2p.io/docs/quic/
- libp2p WebRTC: https://libp2p.io/docs/webrtc
- libp2p AutoNAT: https://libp2p.io/docs/autonat
- libp2p Circuit Relay: https://libp2p.io/docs/circuit-relay
- GossipSub v1.1 security and peer scoring: https://github.com/libp2p/specs/blob/master/pubsub/gossipsub/gossipsub-v1.1.md
- py-libp2p 0.8.3 transport feature matrix: https://github.com/libp2p/py-libp2p
- Noise Protocol Framework: https://noiseprotocol.org/noise.html
- Automerge sync protocol: https://automerge.org/automerge/protocol/
