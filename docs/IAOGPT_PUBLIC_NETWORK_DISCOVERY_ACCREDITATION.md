# IAOGPT public-network discovery and federation accreditation

Date: 2026-12-27

## Operational discovery enabled by default

The production API startup creates the federation node and starts the
external-network discovery worker unless the local operator explicitly sets
`IAO_EXTERNAL_NETWORK_ENABLED=false`. The worker runs repeatedly (30-minute
default, 5-minute minimum) inside the API process. Its production container
installs the `p2p` extra, so the libp2p adapter is available in the qualified
container profile.

The default discovery configuration now explicitly enables:

- **Public libp2p Kademlia DHT** using the replaceable public bootstrap
  multiaddresses in `omega/libp2p_discovery.py`. These bootstrap peers are
  first-contact routes only; they do not control membership, identity,
  authorization, or replication.
- **Public GitHub repository discovery** for IAO federation protocol
  advertisements. GitHub is an optional lead source, not an authority.
- **Local persisted P2P inventory**, which allows recovery attempts to use
  previously observed peer addresses.

Additional sources can be configured without code changes:

- Public HTTPS peer feeds (`https_feeds`).
- Independently signed HTTPS directories (`signed_directories`).
- Tor v3 onion directories (`tor_onion_feeds`).
- HTTPS directories fetched through Tor (`tor_https_feeds`).

No third-party directory is fabricated or silently trusted. Operators can add
independent directory URLs and public verification keys to the local discovery
configuration. The production Compose profile now enables public libp2p DHT
and GitHub discovery by default so the persistent API workers can discover and
process candidates without requiring an unconfigured Tor directory. Set
`IAO_FEDERATION_TOR_ONLY=true` to force Tor-only operation; that mode excludes
direct HTTPS, GitHub, and direct libp2p bootstrap and requires configured
Tor-routed directories. Direct discovery exposes the node's public egress IP
to contacted public peers; operators that require network-origin privacy must
configure Tor-routed discovery feeds before enabling Tor-only mode.

## Admission and safety

Discovery records are untrusted leads. A discovered candidate is not an
authenticated federation member. Automatic BASIC admission requires a valid
signed IAO publication, exact identity and endpoint binding, explicit remote
operator consent, a fresh nonce-bound Ed25519 proof of possession, and the
local capability policy. After the peer lease is durably stored, the local
node signs an admission acceptance bound to the remote publication and
challenge proof. The progressive accreditation ledger records BASIC_MEMBER
only after both signatures, the nonce proof, and the persisted lease are
verified. Ledger-write failures are reported as pending evidence and do not
rewrite the underlying membership result. BASIC grants no inbound tools by
default. No unverified peer can execute code, access private data, write local
state, or receive model/private resources.

The system does not scan arbitrary IP ranges, enumerate unrelated private
networks, bypass access controls, or treat every Internet host as a willing
peer. It searches open discovery overlays and published directories, then
contacts only advertised public endpoints using bounded protocol requests.

## Accreditation result

| Capability | Accreditation scope | Result |
|---|---|---|
| Public discovery orchestration | GitHub leads + libp2p DHT + pluggable HTTPS/Tor directories; periodic runtime worker | **Internal functional accreditation** |
| Candidate inventory | Bounded, deduplicated, persistent, untrusted records with source and freshness metadata | **Internal functional accreditation** |
| Automatic BASIC admission | Signed remote publication/consent + signed local acceptance + nonce proof + persisted lease + least privilege | **Implemented; runtime evidence remains deployment-dependent** |
| Independent external peer operation | Live bilateral exchange with a separately operated peer | **Not externally accredited** |
| Persistent decentralized replication | Remote durable receipt, independent replica, source-loss recovery | **Not externally accredited** |
| Full standards interoperability | A2A, MCP, DID/VC, UCAN, CRDT, Bitswap/IPLD/CAR and distributed training conformance | **Not fully accredited** |

## Automatic progressive accreditation ledger

The runtime writes `peer-accreditation/records.json` for peers that complete
verified admission. A BASIC record contains the remote publication signature,
remote nonce-challenge signature, a locally generated Ed25519 acceptance
signature, the signed document hashes, the lease expiry, and the evaluator's
verified facts. A discovery record or authenticated transport observation
cannot be promoted to BASIC by itself. Signed application messaging, durable
replica receipts, and source-loss recovery remain separate higher levels and
are not inferred from membership.

## Evidence required for external accreditation

The following must be observed and retained before claiming a live decentralized
federation:

1. At least two independently operated peers with separately controlled
   Ed25519 identities and explicit bilateral consent.
2. A live libp2p or Tor/HTTPS connection authenticated against the advertised
   transport identity and IAO signing key.
3. A signed challenge/response and a signed federation message verified on
   both sides.
4. A content-addressed object replicated to another operator's durable store,
   with a signed receipt and independently recomputed digest.
5. Loss of the source peer followed by retrieval and verification from the
   surviving replica.
6. Repeated discovery and recovery cycles on persistent runtimes, not only
   ephemeral CI runners.

The current repository contains protocol code and automated tests, but those
tests do not manufacture independent operators or live external evidence.
The deployment manifest must continue to report zero verified external peers
until these observations exist.

## No universal Internet peer directory

There is no single global registry covering every open network, protocol,
transport, or host on the Internet. Discovery therefore remains multi-overlay
and extensible: libp2p DHT, public code/repository advertisements, signed
directories, configured HTTPS feeds, and Tor onion directories. New adapters
can be added without making any one network a permanent coordinator.
