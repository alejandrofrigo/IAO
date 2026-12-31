# Genesis Solo — zero-peer startup contract

## Purpose

Genesis Solo is the first vertical slice of IAOGPT Genesis Mesh. A fresh
installation must create its own identity and signed genesis record, enter
autonomous local mode, and remain usable with zero peers and no network.

This does not claim that one isolated instance is a connected global federation.
Remote messaging, discovery, distributed inference and replication are
unavailable until another independently operated participant voluntarily
connects. Their absence must never prevent local startup or local operation.

## Invariants

- No PeerID, bootstrap address, relay, directory, DNS service, GitHub account,
  cloud provider or remote API is required to initialize Genesis.
- The Ed25519 private key is generated and retained locally, never transmitted.
- genesis.json is self-certifying: its canonical body is SHA-256 identified and
  Ed25519 signed by the corresponding local identity.
- Initialization is idempotent. A modified record or key/record mismatch is a
  hard error, never silently repaired by minting a replacement identity.
- peer_count starts at zero. Discovery is optional and separate from Genesis.
- No network call, remote code execution, remote storage, or remote capability
  grant occurs during initialization.
- State files are local and permission-restricted. This is local persistence,
  not a remote replica.

## State semantics

AUTONOMOUS_READY means only that local identity and signed genesis state are
available. It does not mean DISCOVERY_ACTIVE, FEDERATION_CONNECTED,
REPLICA_VERIFIED, or GLOBAL_MESH_OPERATIONAL.

## Verification

Offline Genesis Solo startup (no listener, peer, bootstrap or network):

    python tools/iao_peer_runtime.py --genesis-only --state-dir ~/.local/share/iaogpt

The normal persistent peer daemon initializes the same signed genesis before
opening its libp2p host, using the same local Ed25519 application identity.
A later peer start therefore retains the same identity. The operation is
idempotent.

Run focused tests: python -m pytest tests/test_genesis_mesh.py tests/test_iao_peer_runtime.py -q

## P2P and replication handoff

The persistent peer daemon calls Genesis Solo before opening listeners or
starting discovery. A clean installation bundles no bootstrap PeerIDs or
endpoints. Operators can supply optional, replaceable first-contact multiaddrs
through IAO_LIBP2P_BOOTSTRAP_PEERS or exchange a peer card out of band. With no
contact, the instance remains fully usable locally while remote discovery and
replication remain idle.

The repository contains a consent-gated libp2p replication path: Noise-secured
streams, bilateral signed capability grants, X25519 recipient-key binding,
Ed25519-signed application envelopes and acknowledgements, durable SQLite WAL
outbox/inbox, retryable leases, encrypted shard storage, signed replica receipts
and source-loss recovery. The daemon runs bounded replication work inside its
existing cycle. This implementation is not proof of real remote replicas until
independent persistent operators complete the exchange and source-loss recovery.

Tests cover zero-peer startup, idempotence, signature/tamper detection, and
symlink rejection. Runtime, model availability, browser persistence,
cross-device networking, independent operators, and global reachability remain
separate acceptance gates.


## Explicit runtime scopes

- BASIC P2P membership only: `python tools/iao_peer_runtime.py --run --consent`
- Encrypted federation event replication: add `--replication-consent`.
- Federated memory synchronization: add `--memory-sync-consent` as a separate opt-in.
- Hosting encrypted shards: add `--storage-quota-bytes N` with a positive byte quota.

Each broader scope requires BASIC consent and replication consent where applicable.
BASIC consent alone never grants memory, storage, compute, relay hosting, device
control or private-data access. No shard-storage quota is offered by default.
An optional out-of-band peer multiaddr can be supplied in
`IAO_LIBP2P_BOOTSTRAP_PEERS`; no peer address is bundled or required for
Genesis Solo startup.
