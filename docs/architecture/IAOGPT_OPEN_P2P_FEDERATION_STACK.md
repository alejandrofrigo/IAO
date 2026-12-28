# IAOGPT open P2P federation technology stack

## Goal and non-negotiable boundary

Build an open, permissionless-to-discover network of independently operated peers. Discovery, transport reachability, cryptographic identity, bilateral admission, capability grants, durable replication, and recovery are separate states with separate evidence.

No directory, bootstrap peer, relay, GitHub workflow, or service provider is a membership authority. Bootstrap peers and relays are replaceable connectivity aids only. A peer becomes a scoped federation member only after its operator has opted in and the bilateral signed admission protocol succeeds. No remote code is installed or executed by discovery or compatibility negotiation.

A worldwide mesh cannot be guaranteed by software alone: nodes can be offline, firewalled, incompatible, or unwilling to participate. The system must report those conditions honestly and keep retrying within local resource limits.

## Technology selection

| Layer | Selected technology | Status in this repository |
|---|---|---|
| Peer discovery | Separate public `/ipfs/kad/1.0.0` DHT for open-world candidate discovery plus private-to-IAOGPT `/iaogpt/kad/1.0.0` application DHT | Python runtime already separates both; Rust mobile edge core now adds a bounded public-DHT random walk and inserts peers into the IAOGPT DHT only after Identify advertises the IAOGPT protocol. Public DHT peers remain untrusted candidates, never members |
| Stable transports | libp2p TCP, QUIC v1, WebSocket | Enabled by the persistent Python peer and discovery host |
| Browser connectivity | libp2p WebRTC Direct / WebRTC, WebTransport | Advertised-address families are recognized; not enabled in the stable Python runtime profile |
| NAT reachability | AutoNAT, hole punching, Circuit Relay v2 | Design target; must be implemented and tested end-to-end before claimed available |
| Secure channel | libp2p Noise; QUIC's TLS 1.3 transport security | Noise configured on the application host; QUIC uses its libp2p transport security |
| Application identity | Ed25519 signed peer identity and bilateral admission | Implemented |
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

The Rust mobile edge core uses a separate in-memory public IPFS DHT client for first-contact discovery and keeps the durable IAOGPT DHT on its own protocol prefix. It performs a bounded random-key lookup every 90 seconds, attempts at most eight public candidates per sweep, and clears its per-sweep dial budget on the five-minute bootstrap retry. A peer enters the IAOGPT routing table only when its authenticated Identify protocol list advertises `/iaogpt/kad/1.0.0`. This avoids the former protocol mismatch where generic IPFS bootstrap peers could be dialed but could not answer the IAOGPT-specific DHT, and prevents those generic peers from polluting the application routing table.

The public bootstrap list is only a replaceable first-contact convenience. Cached and operator-supplied peers are merged with it; the node learns IAOGPT peers from the public DHT and persists only authenticated public peers that advertise the IAOGPT DHT. No bootstrap peer grants membership or authority. If every public seed and every cached peer is unavailable, automatic first contact still cannot proceed; a user-mediated invitation or another reachable peer is required.

Operators using a firewall or router must permit the relevant TCP and UDP mappings. A successful local bind is not proof of public reachability. Public reachability must be established through independent dial-back observations (for example AutoNAT), and the report must distinguish direct, relayed and unreachable states.

The Python package version is pinned in `pyproject.toml`. Its transport options are version-specific; the implementation must not silently assume that WebRTC, WebTransport, AutoNAT, hole punching or relay are available merely because their multiaddr strings appear in DHT records.

## Autonomous cycle, in order

1. Discover candidates through the public discovery DHT and previously verified peer records; keep the IAOGPT application DHT isolated behind its own protocol prefix.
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
