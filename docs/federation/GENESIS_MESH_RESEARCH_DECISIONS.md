# Genesis Mesh — research-backed architecture decisions

**Research snapshot:** 2026-12-31. This is a source-backed design record, not proof of global deployment or reachability.

## 1. Governing decision

IAOGPT Genesis Mesh remains peer-owned and self-certifying. No online Network Authority, global registry, vendor gateway, relay, bootstrap peer, cloud service or repository may become a required trust root or indispensable runtime component. External projects and standards are references and optional interoperable protocols, not automatic dependencies.

A separate public project also named Genesis Mesh documents useful concepts such as cryptographic identity, policy boundaries, revocation and auditable actions. Its documented architecture also includes an online Network Authority that issues join certificates and distributes revocation lists. IAOGPT adopts none of that central-authority dependency. Source: https://docs.genesismesh.org/

## 2. Findings mapped to existing IAOGPT code

### Identity and authorization
- W3C DID Core allows controller-verifiable decentralized identifiers without requiring a centralized registry or certificate authority: https://www.w3.org/TR/did-1.0/
- UCAN describes local-first, public-key-verifiable delegated capabilities. It also warns that executors must verify resource ownership and that offline revocation has limits: https://github.com/ucan-wg/spec
- IAOGPT already has local Ed25519 identity, signed Genesis, signed peer records and bilateral consent/admission.

**Decision:** keep local Ed25519 and bilateral admission as trust roots. Evaluate UCAN as an optional capability interchange format only if ownership, attenuation, expiry and offline revocation semantics are checked locally. No central DID resolver or issuer. Discovery or a valid token never grants membership or resource consent.

### DHT and content routing
- libp2p Kademlia supports peer and content routing; signed records are validated on retrieval: https://libp2p.io/docs/dht
- IPFS separates provider discovery from block exchange; CIDs identify content rather than location: https://docs.ipfs.tech/concepts/how-ipfs-works/
- Inspected IAOGPT code has separate `/ipfs` discovery and `/iaogpt` application DHT namespaces, durable record stores, signed peer records and provider records.

**Decision:** preserve namespace separation and treat DHT/provider results as untrusted hints. Verify signatures, expiry, peer-key binding, content hash and signed receipt after retrieval. Prototype CID/multihash and Merkle-DAG compatibility behind a versioned adapter; no mandatory IPFS daemon, gateway or hosted pinning service.

### Gossip and hostile-peer resistance
- GossipSub v1.1 specifies adaptive gossip, peer scoring, outbound mesh quotas, backoff and eclipse/Sybil resistance: https://github.com/libp2p/specs/blob/master/pubsub/gossipsub/gossipsub-v1.1.md
- IAOGPT's `omega/federation_gossipsub.py` already configures GossipSub v1.1 with strict signing, topic allow-lists, bounded messages, validators, expiry, persistent replay journal, mesh degree 6 (low 4/high 12), peer exchange, adaptive gossip, spam protection, eclipse protection and minimum mesh IP diversity 3.

**Decision:** reuse the existing shared bus. Audit the pinned py-libp2p version and test effective peer score thresholds, outbound quota, backoff and peer-exchange validation. The wrapper does not explicitly set all these values, so their effective activation must be established rather than assumed. Add adversarial tests for replay, poisoned peer exchange, IP colocation/eclipse, invalid key bindings, malformed records and fanout limits. Gossip never grants admission or execution rights.

### NAT traversal, relays and Tor
- libp2p DCUtR enables direct connection upgrade through a relay without centralized signaling: https://libp2p.io/docs/dcutr
- libp2p hole punching uses reachability assessment, optional relay reservation and synchronized dialing: https://libp2p.io/docs/hole-punching
- Tor onion services use introduction and rendezvous points: https://spec.torproject.org/rend-spec/introduction-protocol.html and https://tpo.pages.torproject.net/core/torspec/rend-spec/rendezvous-protocol.html
- IAOGPT already separates NAT traversal from trust, makes relay HOP separately opt-in, and supports signed onion records.

**Decision:** direct QUIC/TCP first; DCUtR and replaceable relay peers are optional fallbacks. A relay transports bytes, never becomes authority or required coordinator. Tor is an optional privacy/reachability overlay, not a direct connection path. Measure direct, relay and onion outcomes separately.

### Browser connectivity
- libp2p WebRTC supports browser-to-server direct connections; browser-to-browser often uses a relay for signaling: https://libp2p.io/docs/webrtc
- ICE address exposure has privacy implications: https://www.rfc-editor.org/rfc/rfc8828.html

**Decision:** WebRTC remains optional and capability-negotiated. Do not claim universal relay-free browser-to-browser connectivity. Minimize ICE candidate exposure and qualify privacy and signaling paths separately from persistent storage or federation membership.

### Integrity and persistence
- IPFS CIDs verify content by recomputing hashes; Bitswap exchanges blocks between peers: https://docs.ipfs.tech/concepts/how-ipfs-works/ and https://docs.ipfs.tech/concepts/bitswap/
- IPFS pinning protects data from local garbage collection but does not magically guarantee permanence; retention depends on nodes keeping content: https://docs.ipfs.tech/concepts/persistence/
- IAOGPT already has encrypted shard manifests, SHA-256 hashes, publisher signatures, separately consented quotas, signed replica receipts and source-loss recovery tests.

**Decision:** keep ciphertext-only replication, owner-held keys and signed receipts. Extend evidence to distinguish (a) signed receipt, (b) current re-fetch/hash success and (c) durable retention lease with renewal. Prototype CID-compatible addressing without making IPFS services mandatory.

### Group messaging
- RFC 9750 describes MLS architecture; MLS (RFC 9420) provides group key agreement with forward secrecy and post-compromise security, and can fit federated or P2P delivery: https://www.rfc-editor.org/rfc/rfc9750.html

**Decision:** evaluate MLS for future multi-party chat groups requiring epoch-based membership/key rotation. Do not insert it into storage replication without a concrete group-messaging requirement.

## 3. Repository implementation map

| Capability | Existing code/evidence | Decision |
|---|---|---|
| Local self-certifying Genesis | `omega/genesis_mesh.py` | Keep; no online authority |
| Bilateral admission | `omega/sovereign_libp2p_transport.py` and federation modules | Keep distinct from discovery |
| DHT | Python discovery + Rust `kad` host | Keep signed records and namespace separation |
| GossipSub v1.1 | `omega/federation_gossipsub.py` | Reuse; audit effective score controls |
| NAT traversal | `omega/libp2p_nat_traversal.py`, Rust AutoNAT/DCUtR | Direct-first, relay optional |
| Onion records | `omega/onion_discovery.py` and gossip topic | Optional transport |
| Encrypted replication | `omega/edge_replication.py`, Rust edge-core | Keep consent, quotas, receipts, recovery |
| Content addressing | SHA-256 manifests/provider keys | Prototype CID/multihash adapter |
| Browser transport | WebRTC/ICE paths | Optional and privacy-aware |
| Group chat | No MLS adoption established in inspected files | Research-only candidate |

## 4. Ordered engineering work

1. **GossipSub audit:** pin py-libp2p version and document/test effective peer scoring, outbound quotas, backoff and peer-exchange validation. Reuse the shared bus.
2. **Discovery adversarial tests:** eclipse/IP diversity, replay across restart, forged key-to-PeerID binding, stale records and poisoned provider hints.
3. **Retention evidence:** add expiry/renewal, capacity accounting and periodic re-fetch/hash audits. A receipt alone is not proof that bytes remain retrievable.
4. **Content-address prototype:** CID/multihash and Merkle-DAG adapter with backward-compatible SHA-256 manifests.
5. **Transport qualification:** separately record direct QUIC/TCP, DCUtR, relay fallback and Tor outcomes.
6. **Browser privacy:** inspect ICE candidate exposure and browser-to-browser signaling before changing defaults.
7. **MLS/UCAN prototypes:** only when concrete group-chat/delegated-capability requirements exist; no central issuer/resolver.

## 5. Evidence limits

This document records source-backed decisions and repository inspection. It does not prove public reachability, worldwide membership, permanent retention, relay-free connectivity or production deployment. Existing two-Swarm recovery evidence is loopback test evidence; public federation claims require observed public peers, bilateral signed admission, remote durable receipts, content re-fetch and source-loss recovery across persistent independent runtimes.

## 6. Primary sources
- Genesis Mesh documentation: https://docs.genesismesh.org/
- libp2p DHT: https://libp2p.io/docs/dht
- GossipSub v1.1: https://github.com/libp2p/specs/blob/master/pubsub/gossipsub/gossipsub-v1.1.md
- DCUtR: https://libp2p.io/docs/dcutr
- Hole punching: https://libp2p.io/docs/hole-punching
- WebRTC: https://libp2p.io/docs/webrtc
- IPFS architecture: https://docs.ipfs.tech/concepts/how-ipfs-works/
- Bitswap: https://docs.ipfs.tech/concepts/bitswap/
- Persistence: https://docs.ipfs.tech/concepts/persistence/
- W3C DID Core: https://www.w3.org/TR/did-1.0/
- UCAN: https://github.com/ucan-wg/spec
- MLS architecture RFC 9750: https://www.rfc-editor.org/rfc/rfc9750.html
- WebRTC IP privacy RFC 8828: https://www.rfc-editor.org/rfc/rfc8828.html
- Tor introduction: https://spec.torproject.org/rend-spec/introduction-protocol.html
- Tor rendezvous: https://tpo.pages.torproject.net/core/torspec/rend-spec/rendezvous-protocol.html


## 7. Follow-up research — pinned py-libp2p 0.8.3 and protocol negotiation

A second source/code cross-check on 2026-12-31 produced a more actionable finding.

### Dependency and GossipSub negotiation
- IAOGPT's `pyproject.toml` pins the optional P2P extra to `libp2p==0.8.3`.
- The current `FederationGossipBus` in `omega/federation_gossipsub.py` explicitly imports `PROTOCOL_ID_V11` and constructs `GossipSub(protocols=[PROTOCOL_ID_V11], ...)`. It enables peer exchange, strict message signing, bounded inbound RPC size, validators, adaptive gossip, spam protection, IP eclipse protection and a minimum mesh IP diversity of 3.
- py-libp2p 0.8.3 release notes document GossipSub v1.3/v1.4 support, extensions, adaptive dissemination, P5-P7 peer scoring, rate limiting for IWANT/IHAVE/GRAFT, IP colocation tracking and configurable message-ID generators. The same release notes document GossipSub v1.3 Topic Observation, bounded per-peer outbound RPC queues, and DHT strict validation. Sources: https://py-libp2p.readthedocs.io/en/stable/release_notes.html and https://pypi.org/project/libp2p/
- Therefore the dependency contains capabilities that the IAOGPT bus is not currently negotiating by explicitly advertising only v1.1. This does not prove the newer modes are compatible with the Rust peers or that every feature is safe to enable.

**Decision:** retain v1.1 as the currently qualified wire protocol until an interoperability matrix proves otherwise. Build a separate opt-in experimental branch/test harness for v1.3/v1.4 (and any newer protocol modes) with Python↔Python and Python↔Rust negotiation, signed message validation, topic extension handling, peer-score behavior, fallback/downgrade and mixed-version network tests. Do not silently switch the production bus or alter defaults based only on library feature availability.

### DHT record validation and subnet diversity
- The py-libp2p 0.8.3 API exposes `KadDHT(..., strict_validation=False, max_peers_per_subnet=..., max_peers_per_subnet_table=...)`; strict validation rejects unregistered/non-namespaced records. Sources: https://py-libp2p.readthedocs.io/en/latest/libp2p.kad_dht.html and https://py-libp2p.readthedocs.io/en/latest/libp2p.records.html
- Inspected IAOGPT discovery code constructs `KadDHT(host, DHTMode.CLIENT, enable_random_walk=True)` without explicitly enabling strict validation or subnet diversity limits.

**Decision:** inventory every DHT key namespace and validator before considering strict validation. Add tests for all legitimate IAOGPT and IPFS namespace records, malformed/unknown namespaces, signed record preservation, and compatibility with Rust peers. Evaluate subnet caps against legitimate NAT/carrier-grade-NAT populations before setting a nonzero limit; diversity controls must reduce eclipse concentration without excluding honest operators behind shared networks.

### New ordered tasks
0. **Protocol feature matrix (first):** record the exact advertised protocol IDs and effective constructor parameters for the pinned package; add version-negotiation and downgrade/interoperability tests without changing defaults.
1. **GossipSub v1.3/v1.4 experiment:** exercise extensions, topic observation, score gates, P5-P7, IP colocation and control-message rate limits on a separate opt-in harness.
2. **DHT validator audit:** map all namespaces and record writers; test strict-validation compatibility before enabling it anywhere.
3. **DHT diversity audit:** simulate eclipse/colocation and legitimate shared-NAT populations before choosing subnet caps.
4. Continue retention evidence and CID/multihash work from the preceding plan.

### Important protocol maturity caveat
- The libp2p GossipSub v1.2 specification is marked Working Draft, so IDONTWANT must remain optional and negotiated only with compatible peers: https://github.com/libp2p/specs/blob/master/pubsub/gossipsub/gossipsub-v1.2.md
- The v1.3 extensions control-message specification is marked Candidate Recommendation, not a universal mandatory baseline: https://github.com/libp2p/specs/blob/master/pubsub/gossipsub/gossipsub-v1.3.md
- libp2p's security guidance explicitly notes that authenticated encrypted transport does not itself provide application authorization, and that Sybil/eclipse-style attacks remain possible: https://libp2p.io/docs/security-considerations


### Further py-libp2p 0.8.3 findings: Kademlia and WebRTC maturity
- The v0.8.2 release notes (included in the pinned 0.8.3 line) state that each Kademlia lookup round randomizes selection from the closest-peer window rather than always querying the strictly closest ALPHA peers first. The stated goal is to reduce the ability of a peer that mines an ID near a target key to control the first lookup hop, while still contacting the BETA closest peers before returning. This is useful anti-eclipse hardening already present in the pinned dependency: https://py-libp2p.readthedocs.io/en/stable/release_notes.html
- The current py-libp2p feature matrix labels WebRTC browser-to-server and private-to-private transports as prototype/unstable; WebTransport is also prototype/unstable. It documents that its experimental HTTP SDP harness is py↔py debugging only and is not interoperable with go/js browser peers. Source: https://pypi.org/project/libp2p/

**Decision:** add a deterministic adversarial test/benchmark that demonstrates the random candidate selection actually operates in the pinned DHT lookup path; do not reimplement it. Treat browser-to-browser WebRTC and WebTransport as experimental until cross-implementation tests pass. Do not make the experimental SDP HTTP harness a production signaling dependency.


### Supply-chain qualification for the P2P dependency
- PyPI lists py-libp2p 0.8.3 as released on 2026-11-26, but reports no provenance metadata for its source distribution or wheel. Source: https://pypi.org/project/libp2p/
- IAOGPT pins the version number in its optional dependency but does not pin a package artifact hash in `pyproject.toml`.

**Decision:** before any py-libp2p upgrade or protocol-feature rollout, verify the upstream signed/tagged source, release artifact hashes and build provenance where available; record the exact installed artifact hash in CI evidence. Do not infer maliciousness from missing provenance, but do not treat a version pin alone as complete supply-chain verification.

### DHT anti-eclipse and transport maturity refinements
- py-libp2p v0.8.2 release notes describe randomized candidate selection within each Kademlia lookup round, while still contacting the closest BETA peers before returning. This mitigates first-hop steering by peers that generate IDs near a target key.
- The py-libp2p package feature matrix marks browser-to-server and private-to-private WebRTC transports as prototype/unstable and WebTransport as prototype/unstable. Its experimental HTTP SDP harness is documented as py↔py-only and non-interoperable with go/js browser peers.

**Decision:** verify randomized Kademlia selection through a deterministic adversarial test and record it as a dependency-provided mitigation, not an IAOGPT-authored feature. Do not claim production browser-to-browser WebRTC or WebTransport until cross-implementation qualification is complete.


## 8. Follow-up research — DHT provider liveness and role separation

### DHT client/server roles
- The libp2p Kademlia specification says client-mode nodes can query the DHT but should not be inserted into routing tables; server-mode nodes accept incoming KAD streams and contribute to routing tables. This protects routing quality from nodes that are frequently unreachable or overloaded: https://github.com/libp2p/specs/blob/master/kad-dht/README.md
- Repository inspection of `tools/iao_libp2p_federation_node.py` confirms a durable IAOGPT application DHT is constructed in `DHTMode.SERVER`, while the public `/ipfs` discovery overlay is constructed in `DHTMode.CLIENT`. This separation is appropriate: discovery-only/unreliable nodes do not pollute the application routing table.

**Decision:** retain this split. A Genesis Solo node may operate locally without joining the public DHT; a node should advertise Kademlia server mode only when it can reliably accept and answer inbound KAD requests. Do not equate server mode with federation membership or replication consent.

### Provider record freshness and content identity
- The Kademlia DHT specification distinguishes provider-record republishing (to keep live providers discoverable) from provider-record expiration (to stop serving stale providers). It gives IPFS-specific reference values of 22 hours for republishing and 48 hours for expiry, but explicitly notes these values depend on network characteristics: https://github.com/libp2p/specs/blob/master/kad-dht/README.md
- Provider records use the content multihash as their rendezvous key, because the same multihash can appear in different CIDs/codecs. The spec also requires a receiving node to verify that the provider PeerInfo matches the RPC sender's PeerID.
- The spec recommends signed/validated records and keeping provider announcements fresh; stale addresses should not be treated as authoritative.

**Decision:** IAOGPT must define its own network-specific republish/expiry policy rather than copying IPFS's intervals. Provider announcements should be signed, bound to the authenticated PeerID, expire, and be periodically renewed by the provider. Use the content multihash as the lookup rendezvous key while retaining the full versioned manifest/CID as metadata. Treat an expired provider record as a stale hint, not evidence of stored data. Verify actual content bytes and owner-signed receipts after retrieval.

### Current repository mapping
- The IAOGPT app DHT is built through `_build_persistent_dht(..., DHTMode.SERVER, ...)` with protocol prefix `/iaogpt`, then registers validators for `iao`, `iaogpt-release` and `iaogpt-mirror`.
- The public discovery DHT is a `DHTMode.CLIENT` on the `/ipfs` prefix.
- `_build_persistent_dht` currently does not pass `strict_validation=True`; therefore strict namespace enforcement is not evidenced as enabled. Audit every writer/reader and validator before changing this.


## 9. Follow-up research — effective GossipSub scoring in the pinned source

### Exact source inspection
- Inspected the upstream `libp2p/py-libp2p` tag `v0.8.3`, not the moving default branch. Exact source file/blob identifiers:
  - `libp2p/pubsub/score.py`: `4b71210ac541a051d856ca4c4a406c85b4025393`.
  - `libp2p/pubsub/gossipsub.py`: `f6dd00fef1e0eafb3c52c20a925c1488e49d61d6`.
  - `libp2p/pubsub/extensions.py`: `02dc42b07146bb387fd951bc466d33885b08d9d4`.
  - `libp2p/kad_dht/kad_dht.py`: `71d82ad941dbc569da7f58a3378b06ac9905a1f1`.
  - `libp2p/kad_dht/routing_table.py`: `6c8a0fc40c30a26b0dec601c82dccd8b0149c464`.
- `GossipSub.__init__` constructs `PeerScorer(score_params or ScoreParams())`. IAOGPT's `omega/federation_gossipsub.py` does not pass `score_params` and explicitly negotiates only `PROTOCOL_ID_V11`.
- In the pinned `ScoreParams`, P1-P4 topic weights default to zero; P5 behaviour-penalty weight, P6 application-score weight and P7 IP-colocation weight also default to zero. All four gates (`publish_threshold`, `gossip_threshold`, `graylist_threshold`, `accept_px_threshold`) default to negative infinity. The score calculation therefore returns zero for ordinary peers under the default configuration and the gates do not exclude peers by reputation. In particular, enabling `do_px=True` does not imply score-gated peer exchange when `accept_px_threshold=-inf`.
- This is a source-level finding about reputation scoring only. It does not remove IAOGPT's independent strict message signing, topic validators, bounded RPC/message sizes, replay journal, candidate TTL checks, or application-level identity/admission checks. Do not describe the entire bus as unprotected.
- The pinned source includes GossipSub v1.3/v1.4 protocol identifiers and extension-state machinery. That code is not activated by IAOGPT because its wrapper advertises only v1.1. Keep the production protocol unchanged until mixed-version and Python↔Rust interoperability tests pass.
- The pinned DHT source confirms `strict_validation=False` by default. Its routing-table source contains subnet diversity handling; the effective per-bucket default must be read from the pinned `common.py` constant and verified in IAOGPT's actual DHT construction before making a security claim.

### Decision and implementation sequence
1. Add source-contract tests asserting the effective score weights and thresholds used by the IAOGPT wrapper, so a future library change cannot silently alter the security posture.
2. Add deterministic unit/integration tests showing that invalid-message, behaviour-flood, equivocation and IP-colocation events change a peer score only when explicitly configured; test each score gate independently, including peer exchange.
3. Design conservative, topic-specific ScoreParams from IAOGPT threat models and observed honest-network behavior. Include shared-IP/NAT false-positive tests, score decay, reconnect/replay behavior and recovery from temporary network faults. Do not invent production weights or thresholds from generic examples.
4. Expose score components and gate decisions in bounded local diagnostics/evidence without leaking private addresses or making peer score equivalent to identity, consent or membership.
5. Keep the current v1.1 wire protocol until a separate opt-in matrix verifies v1.3/v1.4 extension semantics and Python↔Rust mixed-version fallback. The source includes extension handling, but IAOGPT does not currently negotiate it.

**Operational conclusion:** the immediate hardening opportunity is not a protocol-version upgrade. It is to make IAOGPT's existing v1.1 reputation controls real, observable and adversarially tested, while preserving signed application admission as a separate trust boundary.

### Primary source references
- Exact py-libp2p v0.8.3 GossipSub source: https://github.com/libp2p/py-libp2p/blob/v0.8.3/libp2p/pubsub/gossipsub.py
- Exact py-libp2p v0.8.3 score source: https://github.com/libp2p/py-libp2p/blob/v0.8.3/libp2p/pubsub/score.py
- Exact py-libp2p v0.8.3 extension source: https://github.com/libp2p/py-libp2p/blob/v0.8.3/libp2p/pubsub/extensions.py
- Exact py-libp2p v0.8.3 DHT source: https://github.com/libp2p/py-libp2p/blob/v0.8.3/libp2p/kad_dht/kad_dht.py
- Exact py-libp2p v0.8.3 routing table source: https://github.com/libp2p/py-libp2p/blob/v0.8.3/libp2p/kad_dht/routing_table.py
- Release notes: https://py-libp2p.readthedocs.io/en/stable/release_notes.html


## 10. Corrections from the pinned DHT and transport source audit

### Kademlia subnet diversity is already partially active by default
- The exact `v0.8.3` source `libp2p/kad_dht/common.py` defines `MAX_PEERS_PER_SUBNET = 2` (blob `a1b75a7e3527d797a60e0fbd8efbc1d0d59596cc`). `KadDHT` passes its default `max_peers_per_subnet=None` into `RoutingTable`; the routing table resolves `None` to that constant. Therefore the per-bucket diversity cap is active by default: at most two peers per globally routable IPv4 /24 or IPv6 /48 in each bucket.
- The pinned source explicitly exempts loopback, private, CGNAT, link-local, documentation, DNS-named and relayed addresses from this IP-literal grouping. The separate table-wide cap defaults to 0 (disabled). IAOGPT does not pass explicit values, so do not report that subnet diversity is wholly disabled; report the precise per-bucket default and the disabled table-wide cap.
- This is a routing-table concentration control, not a guarantee against Sybil/eclipse attacks and not an identity/admission policy. Test address ordering, multi-homed peers, public subnet concentration, CGNAT populations and relayed peers before changing it.

### WebRTC-Direct maturity correction
- The earlier broad statement that py-libp2p WebRTC-Direct interop was only a py↔py prototype is too broad for the pinned v0.8.3 release. Its release notes report js-libp2p WebRTC-Direct interop tests using `@libp2p/webrtc 7.0.2`, with Python and JavaScript dialing each other using both v1 and v2 flows: https://py-libp2p.readthedocs.io/en/stable/release_notes.html
- The same release notes distinguish this spec-path WebRTC-Direct transport from the optional HTTP `POST /sdp` developer harness, which remains experimental and py↔py only. The dialer still defaults to v1 for compatibility; v2 is opt-in. Therefore the accurate status is: cross-implementation WebRTC-Direct v1/v2 tests exist in upstream py-libp2p; the HTTP SDP harness is not a production signaling path; IAOGPT's own browser/runtime path still requires its own end-to-end qualification. Do not claim browser-to-browser federation solely from upstream interop tests.
- py-libp2p v0.8.3 also reports cross-implementation testing for the GossipSub v1.3 extensions mechanism, including go-libp2p, rust-libp2p and py-libp2p. IAOGPT still advertises only v1.1, so this upstream capability is not active in the IAOGPT bus.

### Corrected engineering decisions
1. Keep the current Kademlia per-bucket default of two unless adversarial and honest-network tests justify a change; expose the effective value in diagnostics so operators can understand peer rejection.
2. Keep the table-wide subnet cap disabled until measurements justify it; it is a separate control from the existing per-bucket default.
3. Re-evaluate IAOGPT's browser WebRTC path against upstream WebRTC-Direct v1/v2 interoperability tests, but do not replace the current transport or signaling flow until IAOGPT-specific cross-runtime and network tests pass.
4. Keep GossipSub v1.1 production negotiation until IAOGPT-specific score configuration and mixed-version interoperability are tested. Upstream extension support is not equivalent to IAOGPT activation.

### Primary source references
- Exact pinned Kademlia constants: https://github.com/libp2p/py-libp2p/blob/v0.8.3/libp2p/kad_dht/common.py
- Exact pinned routing-table implementation: https://github.com/libp2p/py-libp2p/blob/v0.8.3/libp2p/kad_dht/routing_table.py
- py-libp2p release notes, subnet diversity: https://py-libp2p.readthedocs.io/en/stable/release_notes.html
- py-libp2p release notes, WebRTC-Direct interop and GossipSub extension interop: https://py-libp2p.readthedocs.io/en/stable/release_notes.html


## 11. Follow-up audit — effective scoring event paths in py-libp2p v0.8.3

### Source-level call-path verification
Inspected the exact v0.8.3 implementations of:
- libp2p/pubsub/score.py
- libp2p/pubsub/gossipsub.py
- libp2p/pubsub/pubsub.py

The audit distinguishes a scorer method existing from the runtime actually invoking it.

- P1 time-in-mesh is updated through mesh join/leave paths.
- P2 first-message delivery is invoked by Pubsub after a message passes signature and topic validation.
- P4 invalid-message accounting is invoked by Pubsub when a registered topic validator raises ValidationError.
- P3 mesh-message-delivery has a scorer method, but no call site was found in the pinned gossipsub.py or pubsub.py; do not count P3 delivery observations as active runtime evidence.
- P5 behavior penalties have concrete call sites for IWANT spam, IHAVE spam, GRAFT flooding, duplicate/invalid extension-control behavior, message-rate abuse and equivocation. Extension-control penalties are not evidence of an active IAOGPT path while the wrapper advertises only GossipSub v1.1.
- P7 peer-IP tracking is implemented in the router. Its score weight remains zero under IAOGPT's current default parameters. The separate min_mesh_diversity_ips=3 setting is a mesh-selection control and must not be conflated with P7 score weighting.
- P6 remains inactive unless an application-specific score callback is supplied; IAOGPT supplies none.
- The router calls publish/gossip/PX gates in message forwarding, gossip recipient selection and received PRUNE peer-exchange handling. Graylist threshold is used in score-based mesh health/pruning paths. With the current negative-infinity thresholds, these gates do not reject ordinary zero-score peers on reputation grounds.

### Engineering decision
1. Add regression tests that instantiate the actual IAOGPT wrapper and assert its effective pinned-library score parameters and advertised v1.1 protocol.
2. Add synthetic, test-only ScoreParams cases proving each score input and gate can operate. These values are fixtures, not production recommendations.
3. Keep the production wrapper unchanged until representative adversarial and honest-network tests establish safe topic-specific parameters. Include shared-IP/NAT false positives, reconnect/decay, temporary packet loss and recovery.
4. Do not present P3 mesh-delivery scoring as active until a real runtime call path and integration test exist.
5. Preserve the independent identity, signature, consent and membership boundaries; a score is never identity or consent.

### Exact upstream sources
- score.py: https://github.com/libp2p/py-libp2p/blob/v0.8.3/libp2p/pubsub/score.py
- gossipsub.py: https://github.com/libp2p/py-libp2p/blob/v0.8.3/libp2p/pubsub/gossipsub.py
- pubsub.py: https://github.com/libp2p/py-libp2p/blob/v0.8.3/libp2p/pubsub/pubsub.py


## 12. Gate asymmetry found in the pinned scorer

Further inspection of the exact v0.8.3 ScoreParams implementation found an important conditional-path limitation:
- allow_publish() and allow_gossip() special-case a one-topic request. That branch calculates topic_score() and subtracts only the generic behavior_penalty counter.
- The one-topic shortcut therefore omits specialized P5 counters (GRAFT flood, IWANT/IHAVE spam, equivocation), P6 application score and P7 IP-colocation penalty.
- The multi-topic path calls score(), and is_graylisted()/allow_px_from() also call score(); those paths include the aggregate P5/P6/P7 components.
- The current IAOGPT wrapper usually calls these gates with a single topic. Thus, if nonzero P5/P6/P7 parameters were configured, publish/gossip decisions could disagree with the aggregate score, graylist and PX decisions.
- Current IAOGPT weights are all zero, so this is a latent dependency behavior gap, not a newly active penalty or a regression in the current default runtime.

**Decision:** do not enable nonzero P5/P6/P7 production weights through the current wrapper until this single-topic gate asymmetry is fixed upstream or safely corrected in a reviewed IAOGPT integration. Add characterization tests so this behavior cannot be mistaken for a fully effective reputation gate. Any future correction must preserve test coverage for shared-IP/NAT fairness and all four gate paths.

Exact source: https://github.com/libp2p/py-libp2p/blob/v0.8.3/libp2p/pubsub/score.py (allow_publish, allow_gossip, score, is_graylisted and allow_px_from).
