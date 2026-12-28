# IAOGPT decentralized network integration decision

**Status:** accepted architecture decision for the next integration increments  
**Scope:** native federation, browser admission, transport, durable replication and recovery  
**Non-goal:** claiming external federation accreditation or universal Internet reachability

## Decision

Keep the existing native libp2p federation as IAOGPT's primary network substrate. Apply the useful mechanisms found in GNUnet, NKN and p2panda as design references and acceptance criteria, but do not add those projects as mandatory runtime dependencies at this stage.

This is deliberate reuse, not rejection of the research:

- **GNUnet Distance Vector** is a reference for multi-hop routing, peer-supplied reachability information and replaceable relay paths. IAOGPT already has libp2p Kademlia discovery, GossipSub, AutoNAT, Circuit Relay v2 and DCUtR in its native stack. The existing libp2p circuit-relay path is the native implementation to qualify first.
- **NKN** demonstrates message transport for clients that lack public IP addresses. Its relay network and incentive model would add a second external transport ecosystem and economic dependency. It remains an optional interoperability experiment, not a required IAOGPT dependency.
- **p2panda** demonstrates signed append-only operations, local-first persistence and reconnection synchronization. IAOGPT already has an encrypted durable replication journal, a libp2p replication stream, content-addressed shard storage, signed receipts and a separate independent-recovery protocol. The immediate task is to close their runtime and external-operator evidence gaps, not introduce a parallel event database.
- **Tahoe-LAFS** remains a reference for encrypted erasure-coded storage and repair. IAOGPT's current shard registry can be evaluated against those properties without changing the identity or transport protocol.

## Existing implementation to reuse

| Capability | Existing IAOGPT implementation |
|---|---|
| Native peer identity and discovery | `omega/libp2p_discovery.py`, Kademlia DHT |
| Event dissemination | `omega/federation_gossipsub.py` |
| NAT classification and traversal | `omega/libp2p_nat_traversal.py`, AutoNAT, Circuit Relay v2, DCUtR |
| Bilateral admission | `omega/sovereign_libp2p_transport.py`, Ed25519 offers and acceptances |
| Encrypted durable event delivery | `omega/federation_replication_transport.py`, `omega/federation_replication.py` |
| Durable content-addressed shards | `omega/edge_replication.py`, `omega/replica_server.py` |
| Independent source-loss recovery | `omega/independent_peer_recovery_transport.py` |
| Browser session admission | `web/iaogpt-automatic-admission.js` and the opt-in native API routes |
| Native mobile transport core | `mobile/rust/edge-core` |

The browser bridge is a session-admission path. It does not turn a suspended browser tab into a persistent native peer. A persistent phone peer requires a native runtime, persistent application storage and operating-system-approved background execution.

## Required operating model

1. A node starts with one or more replaceable bootstrap contacts or a user-transferred invitation. Bootstrap contacts provide discovery only; they have no membership, signing or coordination authority.
2. The node discovers candidates through DHT, gossip and previously verified peer records. Discovery remains provisional.
3. The node tries direct QUIC/TCP/IPv6 paths and the configured NAT traversal mechanisms. If direct connectivity fails, it may use an explicitly enabled, resource-bounded Circuit Relay v2 path. Relay participation is opt-in and revocable.
4. Each endpoint independently verifies the authenticated transport identity, fresh challenge, Ed25519 consent offer and acceptance, capability scope and lease. Transport connectivity never grants membership.
5. Encrypted events are committed to the local durable journal before transmission. A remote signed acknowledgement is required before the sender marks delivery complete.
6. Shards are stored only by peers that have explicitly accepted the storage capability and quota. A replica counts only after a signed receipt and independent readback/audit.
7. Recovery must fetch from a different admitted peer after the source is made unreachable. The recovered bytes, manifest, signer, shard digest and recovery challenge must all verify.
8. Every node runs bounded retry, route refresh, replication repair and recovery checks locally. No permanent coordinator or leader is required. Temporary task coordination must be fenced by signed epochs/leases and cannot become federation-wide authority.

## Browser identity interoperability rule

Browser signaling identities must use the canonical libp2p Peer ID derived from the Ed25519 public key protobuf and identity multihash, not an application-specific digest of the base64 text of that key. The signaling relay verifies proof of possession and checks that the advertised Peer ID is the canonical derivation. This keeps browser identity values interoperable with native libp2p identity handling and prevents two incompatible notions of "peer ID" from being conflated.

The browser signaling room identifier is not an admission credential. A signed join authenticates control of a key for signaling only; bilateral BASIC admission still requires the separate fresh challenge, consent offer/acceptance, scoped capability grant and durable evidence.

## Browser-to-native transport qualification

The current libp2p implementation matrix identifies Rust WebRTC Direct as supported for browser-to-public-node connectivity. WebRTC Direct is the preferred transport to qualify for browser-to-native connectivity because it does not require the browser to exchange SDP through the WSS signaling relay. It still requires a publicly reachable native listener that advertises its WebRTC Direct multiaddress and certificate hash. The Rust WebRTC transport crate has had alpha status in the upstream release history, so the exact crate/version/API must be pinned and qualified in CI before adoption. Browser-to-browser WebRTC remains a different path and continues to require signaling/relay coordination.

Do not infer that enabling a Rust dependency alone creates an Internet-reachable node: the listener, advertised address, firewall/NAT path, certificate binding, transport handshake and independent-network E2E must all be verified.

## Browser signaling rule

The browser WebRTC signaling relay is not the native libp2p transport. One reachable WSS signaling relay is sufficient for room discovery and offer/answer/ICE exchange; additional independently operated relays improve availability. A relay only forwards bounded signaling envelopes and cannot admit peers or read end-to-end application payloads.

The new chat first attempts configured, operator-authorized native HTTPS endpoints. If none are available, it can use configured WSS signaling. If neither exists, it reports a blocked state and may offer a user-mediated invitation exchange. No public relay URL is invented or silently substituted.

## What is still not solved by code alone

- At least one operator-controlled, persistent native runtime must be reachable from the public Internet to serve as a real external participant.
- A second independently operated persistent node must consent to storage and replication capabilities.
- The phone needs a native Android runtime/service before it can be accredited as a persistent peer; browser IndexedDB is not enough.
- Cross-network NAT traversal and relay failover must be demonstrated from independent networks, not only loopback fixtures.
- Source-loss recovery must be demonstrated after the origin process and its local state are unavailable.
- Operator independence must be established by independent control and consent evidence, not merely different URLs, keys or process IDs.

GitHub Actions runners remain test and evidence generators, not persistent federation members. GitHub Pages remains a static distribution surface, not a native peer. No paid hosting, third-party relay, device control or remote execution is implied by this decision.

## Acceptance gates

The architecture is not externally accredited until retained evidence demonstrates all of the following:

- two independently operated native peers discovered over the public Internet;
- bilateral Ed25519 consent and scoped admission on both endpoints;
- a signed application message exchanged in both directions;
- one explicitly consenting relay participant forwards traffic when direct connectivity is unavailable, followed by route recovery when that relay is removed;
- encrypted data replicated to at least two independent durable peers with signed receipts and readback;
- source process and local source data removed or made unavailable, followed by successful recovery from another peer;
- phone runtime remains active under supported Android background-execution rules and recovers after restart;
- each node continues local discovery, retry and repair without a permanent coordinator.

A local unit test, loopback E2E test, container build, GitHub Pages deployment or ephemeral runner cannot satisfy these external gates.

## Implementation order

1. Preserve and qualify the existing libp2p transport and its AutoNAT/Relay/DCUtR configuration.
2. Fix documentation and contracts so browser signaling requires one reachable relay, not two, while recommending multiple relays for resilience.
3. Run the native two-peer plus voluntary-relay test across independent networks.
4. Connect the existing encrypted replication journal to at least two independently operated peers and verify durable readback.
5. Exercise the existing independent-recovery protocol after source loss.
6. Build and qualify the Android native runtime before assigning persistent-peer status to the phone.
7. Only then consider optional GNUnet, NKN or p2panda adapters if measured gaps remain that the existing substrate cannot meet.

This decision prevents duplicate networking stacks from increasing the number of failure modes before the current integrated stack has been externally qualified.
