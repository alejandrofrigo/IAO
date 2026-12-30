# Independent IAOGPT peer runtime

This is the operator-owned runtime for joining the open libp2p network as an independent IAOGPT peer. It runs the peer daemon directly, keeps its own identity and SQLite/DHT state on a persistent volume, and does not depend on the IAOGPT API, GitHub Actions, Cloudflare, Render, or a shared database.

The Compose file is a convenience, not a Linux requirement. Docker Desktop / Compose can run it on compatible Windows, macOS, or Linux systems. The same daemon can also be run with Python 3.12+ and the repository's `p2p` extra on another compatible environment. Tor is an optional transport profile, not a prerequisite: the peer daemon starts and keeps its native libp2p paths active without the Tor sidecar. To add the bundled Tor route, start Compose with `--profile tor`; a Tor startup or health failure must not block direct TCP/QUIC/WebSocket or relay-based connectivity.

## Connectivity and consensus limits

No P2P protocol can guarantee a live route through every possible NAT, firewall, offline device, captive network, or administrative policy. Hole punching is an attempt, not a guarantee; when it cannot create a direct path, a reachable relay is required. TURN's IETF specification explicitly documents NAT combinations for which direct hole punching generally fails and requires a relay fallback. Large-scale libp2p measurements likewise report roughly 70% conditional hole-punch success after prerequisites are met, while a significant fraction of NAT peers do not obtain a relay reservation.

The peer therefore attempts routes in bounded order: direct QUIC/TCP/WebSocket; NAT discovery and DCUtR; peer-bound Circuit Relay v2 routes through multiple independently operated relays; then locally enabled optional adapters such as Tor or browser transports. Every route is authenticated to the expected transport PeerID and application identity. A relay forwards encrypted traffic; it does not admit members, grant capabilities, or become a membership authority. Relay candidates and bootstrap peers are replaceable hints, not a single required coordinator. The first join still needs at least one reachable bootstrap, peer address, or out-of-band invitation; no network can be discovered from literally zero initial information.

If every route is blocked or unavailable, the correct result is `NO_REACHABLE_ROUTE`, not a fabricated connection or membership. A successful transport connection is still only transport evidence. BASIC admission, signed application messages, durable replica receipts, and source-loss recovery remain separate gates.

BFT safety and liveness must also be reported separately. Standard practical BFT protocols such as HotStuff assume partial synchrony for liveness; during an unbounded partition or fully asynchronous period, progress may pause even when safety is preserved. IAOGPT must expose stalled quorum/consensus as unavailable progress, not claim that a protocol can guarantee global progress under arbitrary partitions.

References: [IETF RFC 8656 (TURN)](https://www.rfc-editor.org/rfc/rfc8656), [libp2p Circuit Relay](https://libp2p.io/docs/circuit-relay), [libp2p peer store and discovery](https://libp2p.io/docs/peers), [Fischer–Lynch–Paterson impossibility result](https://doi.org/10.1145/3149.214121), [HotStuff partial-synchrony model](https://arxiv.org/abs/1803.05069).

## Autonomous permissionless admission

Starting this standalone peer runtime is the operator's opt-in to **base IAOGPT federation membership**. The runtime defaults to autonomous admission attempts: it discovers compatible peers, authenticates their independent Ed25519 identities, exchanges signed bilateral offers and acceptances, persists the local membership lease, and refreshes it without a central registry or human approval for each peer.

This is permissionless at the protocol level: no federation administrator, allowlist, hosted coordinator, or central database approves members. The protocol still requires a **bilateral offer/acceptance** signed by both independent Ed25519 identities; neither endpoint can enroll the other unilaterally. It is not unilateral assimilation. Both endpoints must run a compatible protocol and each endpoint must sign its own scoped offer/acceptance. A discovered peer that does not respond or does not consent remains a candidate, never a member.

Automatic base membership grants only the least-privilege federation messaging and the capabilities each peer explicitly negotiates. It does **not** grant compute, remote code execution, private-data access, or a storage quota. Resource contribution remains separately controlled by the local operator. The standalone runtime ships with a zero-byte outbound storage offer.

The dedicated peer runtime defaults to `IAO_LIBP2P_AUTO_ADMIT_BASIC=true`, while both `IAO_LIBP2P_FEDERATION_CONSENT` and `IAO_LIBP2P_CONSENT` default to false. **After the operator explicitly chooses to join**, set `IAO_LIBP2P_FEDERATION_CONSENT=true` in a local `.env` beside `compose.peer-runtime.yaml`. This authorizes only unattended BASIC admission for `federation.message`; each remote peer must still sign its own offer and acceptance. Keep `IAO_LIBP2P_CONSENT=false` for BASIC-only participation. The broader consent variable is a separate opt-in for optional capabilities, not a prerequisite for BASIC membership. The outbound storage offer remains zero bytes unless the operator separately assigns a positive quota and enables the storage scopes. To disable all federation admission explicitly, set `IAO_LIBP2P_FEDERATION_CONSENT=false` and `IAO_LIBP2P_AUTO_ADMIT_BASIC=false` in that local `.env` (do not commit it):

```dotenv
# Autonomous message-only admission; false disables BASIC admission.
IAO_LIBP2P_AUTO_ADMIT_BASIC=true
# Optional privileged capability scopes; false does not disable BASIC admission.
# Setting this true activates the prepared replication engine; set false to revoke it.
IAO_LIBP2P_CONSENT=true
# Optional bounded Circuit Relay HOP contribution; requires the consent above.
IAO_LIBP2P_RELAY_HOP_OPT_IN=true
# Optional outbound storage contribution; zero means no storage is offered.
IAO_EDGE_STORAGE_OFFER_BYTES=67108864
IAO_EDGE_STORAGE_QUOTA_BYTES=536870912
IAO_EDGE_STORAGE_OFFER_BYTES=67108864
IAO_EDGE_STORAGE_OFFER_LEASE_SECONDS=86400
```

- `IAO_LIBP2P_AUTO_ADMIT_BASIC=true` automatically signs message-only BASIC admissions; set false to disable that path.
- `IAO_LIBP2P_CONSENT=true` additionally enables configured optional capabilities; it is not required for BASIC membership.
- `IAO_LIBP2P_RELAY_HOP_OPT_IN=true` enables Circuit Relay HOP only with explicit network consent: the Python daemon also requires `IAO_LIBP2P_CONSENT=true`, and the Rust server-node requires `IAO_EDGE_NETWORK_CONSENT=true`. It is forwarded by Compose, defaults to false, and has bounded Python relay limits (64 MiB per reservation, one-hour reservations, eight concurrent circuits, four reservations). The Rust server-node relay behaviour is disabled unless this same opt-in is set.
- Relay clients automatically discover and reserve Circuit Relay v2 slots (`RelayDiscovery(auto_reserve=true)`) and refresh reservations; this is separate from HOP service. A peer can use another operator's relay without offering its own bandwidth. Reservation and advertised circuit addresses are reported as runtime evidence, not assumed from discovery alone.
- `IAO_EDGE_ADMISSION_ENABLED` and `IAO_EDGE_REPLICATION_ENABLED` default to true in the standalone Compose file, but both remain inert unless `IAO_LIBP2P_CONSENT=true`; either can be explicitly set to false.
- `IAO_EDGE_REPLICATION_ENABLED=true` enables the local encrypted shard store and recovery protocol only after local consent. `IAO_EDGE_STORAGE_OFFER_BYTES=0` still means no outbound storage is offered.
- `IAO_EDGE_STORAGE_QUOTA_BYTES` is the maximum local ciphertext storage managed by this peer.
- `IAO_EDGE_STORAGE_OFFER_BYTES` is the portion this operator explicitly offers to other admitted peers. Zero means no outbound storage offer.
- Compute, remote code execution, and private-data access are not granted by a storage offer.

The offered byte count must not exceed the local storage quota. The daemon refreshes signed offers on a bounded schedule and persists retry state locally. A shard-store request is accepted only from a peer with a live bilateral `edge.shard.store` lease. The manifest's own Ed25519 signature is then verified independently, so a peer can replicate data authored by another operator without a global manually maintained signer allowlist.

## Discovery-evidence bridge

The runtime can optionally ingest a bounded candidate batch produced by an external discovery workflow. This auxiliary source is disabled by default in Compose: `IAO_FEDERATION_EVIDENCE_FEED_URL` is empty unless an operator explicitly configures it in the local environment. Native libp2p discovery and the peer's durable local peer store are the default discovery path.

Each cycle validates the feed schema, successful source-run provenance, commit format, and 48-hour freshness. A persistent digest cursor prevents repeated imports. Candidates enter the local SQLite evidence inbox and are dialled only through the existing IAOGPT protocol. The feed cannot admit a peer, create consent, grant a capability, or authorize storage. Both peers must still complete the bilateral Ed25519 offer/acceptance exchange.

The feed is only a transitional discovery hint and is not contacted by default. Native libp2p DHT discovery, persisted-peer reconnection, admission, messaging, and replication must continue when GitHub is unavailable or the feed is disabled. GitHub is not a membership authority, discovery prerequisite, or replication data plane. The separate legacy GitHub repository-search discovery loop is also disabled by default; it requires the explicit local setting `IAO_FEDERATION_GITHUB_DISCOVERY_ENABLED=true` and only supplies unverified candidate hints. The runtime report exposes auxiliary-feed status separately from native DHT and onion discovery.

Every well-formed discovered endpoint is retained as a CANDIDATE, even when its advertised protocol-compatibility hint is false or unknown. IAOGPT attempts the public federation publication/handshake negotiation instead of silently filtering the peer out. A peer that exposes a compatible signed IAOGPT publication with explicit consent and answers the fresh Ed25519 nonce challenge is automatically admitted at BASIC with only the mutually supported READ_ONLY capabilities (and no extra grant by default). Unsupported, unreachable, unsigned, or non-consenting peers remain quarantined candidates with a recorded reason. Discovery is treated as willingness to be found and contacted for negotiation; it is not treated as permission to grant storage, compute, private-data access, remote execution, or any capability the peer did not explicitly sign for.

## Start the independent peer

```sh
docker compose -f compose.peer-runtime.yaml up -d --build
docker compose -f compose.peer-runtime.yaml ps
docker compose -f compose.peer-runtime.yaml logs --tail=100 p2p-node
```

The node listens on TCP port 4001 and exposes QUIC/UDP 4001 and WebSocket/TCP 4002. Tor is not started by default. To include the bundled Tor route, use `docker compose --profile tor -f compose.peer-runtime.yaml up -d --build`; the P2P daemon does not depend on the Tor container's health. For direct public reachability, the operator's network must permit the selected inbound transport and forward it to this runtime when behind NAT. A host that cannot accept inbound connections may still make outbound discovery attempts, but it is not counted as a reliably reachable public peer until another operator can connect to it or a verified relay route is active.

The named volume `iaogpt-peer-runtime-state` stores the libp2p identity, application Ed25519 identity, encryption key, admission ledger, durable replication journal, shard database, recovery proofs, and DHT state. Do not copy one operator's volume or private keys to another machine: each independent operator must generate and retain a distinct identity.

To stop the process while preserving identity and data:

```sh
docker compose -f compose.peer-runtime.yaml down
```

Do not remove the named volume if the operator intends to resume the same peer identity.

## Evidence and acceptance

A peer runtime is locally healthy when its federation report is fresh and the container health check passes. Federation membership requires a live bilateral admission lease. A replicated shard counts only after the receiving peer has durably stored the ciphertext and returned a signed receipt. Recovery counts only after the source-loss condition was observed, another admitted peer returned the matching shard, and the requester persisted and verified the recovery proof.

A CI run, a container build, a discovered PeerId, a transport connection, or a local test is not proof of two independent operators. The worldwide/permanent federation claim remains false until multiple independently operated runtimes have exchanged signed application messages, replicated data, and passed source-loss recovery over the live network.


## Flexible basic peer admission

Admission is intentionally tiered. A compatible independent peer may join at the
**BASIC** tier with only the shared `federation.message` capability; it does not
need to implement the optional interoperability preflight, DHT server role,
storage replication, reasoning, or task execution before joining. The live
bilateral Ed25519 admission exchange itself binds the transport PeerID to the
application key, verifies both peer runtimes' signed self-acceptance, records a scoped lease,
and stores each direction's accepted capabilities separately.

Optional capabilities are negotiated independently. A BASIC member can later
upgrade through a fresh signed offer/acceptance exchange; an unavailable optional
protocol is not a reason to reject the member. No capability is inferred from
discovery, and no peer is admitted without the other peer's signed acceptance.
The dedicated runtime defaults `IAO_LIBP2P_AUTO_ADMIT_BASIC=true`; this is an
autonomous message-only policy, not an operator approval queue. Set it to false
to disable automatic BASIC admission. Optional/privileged scopes continue to
require their own explicit local policy and bilateral signed grants. A member
with no storage grant is not used as a replica.


### Autonomous BASIC admission (no operator approval queue)

The dedicated peer runtime sets `IAO_LIBP2P_AUTO_ADMIT_BASIC=true` by default.
This lets its protocol process automatically sign a BASIC acceptance for a
cryptographically authenticated remote offer. There is no federation admin,
existing-member vote, or per-peer human approval step. Both peers must still
run their own autonomous BASIC policy and sign their own offers/acceptances;
IAOGPT cannot manufacture consent for a remote device.

When this policy is active but `IAO_LIBP2P_CONSENT` is false, the local offer
and acceptance are restricted to `federation.message` only. Storage, compute,
task execution, release installation, private data, and replication remain
separately gated and are never inferred from BASIC membership.


### Cycle throughput and retry behavior

The recurring admission loop defaults to a 60-second cycle interval (overridable
locally) and treats the signed BASIC handshake as the only required membership
negotiation. `IAO_LIBP2P_PRE_ADMISSION_PREFLIGHT` is off by default;
set it to true only for optional diagnostics. A failed optional preflight never
blocks BASIC admission. The durable inbox processes up to the live handshake
capacity per cycle (hard capped at 32), accepts up to 128 candidate records from
the transitional evidence feed per import, and retries transient transport
failures from a short 20-second exponential base up to 15 minutes. A peer that
explicitly declines admission is backed off for six hours, and invalid identity
or signature evidence is not retried aggressively. These changes increase
assimilation throughput without weakening identity binding or remote consent.


## Current public invitation and release

Independent operators can volunteer through the public [IAOGPT peer-operator invitation](https://github.com/alejandrofrigo/IAO/issues/370). The invitation asks for a persistent operator-owned endpoint, a public PeerID and multiaddress, and explicit willingness to complete a scoped bilateral test. Do not post private keys or recovery material. No reply or discovered address is treated as admission consent.

The latest portable package is published at [the immutable peer release](https://github.com/alejandrofrigo/IAO/releases/latest). Verify its SHA-256 and GitHub/Sigstore build provenance before installation. The release is a distribution artifact, not a running peer.

The latest inspected public-DHT observation found 153 routing candidates and 31 authenticated libp2p transport connections, but recorded zero IAOGPT admissions, zero application messages, zero granted capabilities, and zero persisted peer connections. These generic DHT peers remain untrusted candidates until each side signs and completes the bilateral IAOGPT admission exchange. See [the discovery run](https://github.com/alejandrofrigo/IAO/actions/runs/52124695811) and its public evidence artifact.


## Progressive external-peer accreditation

IAOGPT evaluates every discovered external peer through progressive evidence
levels rather than a single all-or-nothing protocol-compatibility gate:

1. DISCOVERED — a public discovery source announced the peer.
2. REACHABLE — an installed transport adapter completed a connection.
3. TRANSPORT_AUTHENTICATED — the transport identity and its public-key binding
   were verified.
4. PROTOCOL_NEGOTIATED — a locally installed adapter completed a bounded,
   non-sensitive protocol negotiation. Exact IAOGPT wire compatibility is not
   required when a safe adapter exists.
5. BASIC_MEMBER — both peers signed scoped consent, a fresh challenge was
   verified, and the membership lease was persisted.
6. SIGNED_MESSAGE_VERIFIED — a real signed application message was verified.
7. DURABLE_REPLICA_VERIFIED — a durable replica and its signed receipt were
   verified.
8. SOURCE_LOSS_RECOVERY_VERIFIED — recovery was completed and verified after
   loss of the original source.

The evaluator consumes facts emitted by the corresponding verifiers; it does
not turn a discovery record, transport connection, protocol banner, or remote
claim into cryptographic proof. Missing evidence leaves the peer at the
highest contiguous level actually established. A later-stage claim cannot skip
bilateral consent or membership persistence.

Transport and wire-format adapters are local, bounded, and failure-isolated.
IAOGPT tries every registered adapter that supports an advertised endpoint,
with bounded attempts and timeouts. Unknown transports remain visible as
candidates and can be retried when a compatible local adapter is added. Discovery
batches are capped per cycle and use a persistent round-robin cursor so peers
beyond the current batch are not starved. Transport-native IDs (such as libp2p
PeerIDs) are kept distinct from IAOGPT application IDs; automatic BASIC admission
requires a signed publication to bind the transport identity to the application
identity when both are present. Remote peers never supply executable adapters
or code.

Membership and capabilities are separate. A BASIC member receives no implied
storage, compute, private-data, relay, or execution rights. Each capability is
granted only from the intersection of the remote signed offer, local signed
offer, and local allowlist. Accreditation can therefore recognize useful
external peers incrementally without overstating what they have proved.
