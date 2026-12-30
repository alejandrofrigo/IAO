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

Run: python -m pytest tests/test_genesis_mesh.py -q

Tests cover zero-peer startup, idempotence, signature/tamper detection, and
symlink rejection. Runtime, model availability, browser persistence,
cross-device networking, independent operators, and global reachability remain
separate acceptance gates.
