# ADR-013: Continuous edge payload publishing and replication

Status: publisher implementation added; live multi-peer replication and mobile delivery are not yet qualified.

## Purpose

IAOGPT needs a durable path from approved model/data payloads to its P2P replication queue. A one-shot CLI invocation is insufficient for a continuously operated node. This decision adds an opt-in inbox publisher that watches only an operator-designated directory and continuously queues approved payloads for the existing persistent libp2p replication loop.

## Runtime contract

- The publisher reads only regular files ending in `.ready` from `IAO_EDGE_SOURCE_DIR`. It never recursively crawls the host, user directories, phone storage, or arbitrary mounted files.
- Files must be staged by the operator or a separately verified IAOGPT model-update process. A file is considered committed for ingestion only after it has its final `.ready` suffix.
- The publisher checks the file type, canonical parent directory, size ceiling, and before/after file metadata to avoid ingesting a file while it is being modified.
- It encrypts payload chunks with AES-256-GCM, signs the manifest with the persistent IAOGPT federation-node Ed25519 identity, stores the local ciphertext copy, and enqueues a durable replication job.
- A SQLite digest ledger makes ingestion idempotent across repeated scans and process restarts. A crash after queue insertion but before ledger insertion is safe because the replication queue is idempotent by manifest ID.
- The publisher never stores the encryption key in the manifest, database, or peer payload. The key is supplied through `IAO_EDGE_ENCRYPTION_KEY` and remains operator-managed.
- The existing libp2p node processes pending/degraded replication jobs against currently verified peers and accepts only signed receipts bound to authenticated peer identities.
- The local node automatically pins its own persistent publisher signing key. Additional publisher keys remain explicit out-of-band pins in `IAO_EDGE_SIGNER_TRUST_KEYS`.

## Opt-in deployment

The production Compose file contains an `edge-publisher` profile, disabled by default. It requires the operator to:
1. Set `IAO_EDGE_REPLICATION_ENABLED=true` in `/etc/iao/worker.env` so the P2P node opens its replication data plane.
2. Set a random 32-byte hexadecimal `IAO_EDGE_ENCRYPTION_KEY` in a separate protected `/etc/iao/edge-publisher.env` file. Do not expose this key to the P2P node container.
3. Stage only approved IAOGPT model/data payloads in `/var/lib/iao/edge-publish/inbox`, using the `.ready` suffix after the file is fully written.
4. Enable the `edge-publisher` Compose profile on the already provisioned persistent node.

The profile is intentionally opt-in: it must not start publishing arbitrary data or consume storage/network resources without operator configuration. The publisher uses a dedicated env file so its content-encryption key is not injected into the P2P node or other worker containers. The publisher's default maximum input size is 512 MiB per file, configurable locally; this is a local safety bound, not a global federation capacity ceiling.

## Security and privacy

- Only ciphertext is distributed; storage peers do not decrypt or execute payloads.
- No personal files or phone directories are scanned.
- The encryption key is never distributed with the payload.
- The P2P node accepts only manifests signed by its own local publisher key or additional explicitly pinned signer keys.
- Mobile devices retain their independent 500,000-byte total quota, ciphertext-only policy, and one-time owner opt-in.
- CPU execution and remote code execution remain disabled for mobile storage peers.

## Evidence boundary

Automated tests can prove directory filtering, stable-file checks, encryption, idempotent queue insertion, and local receipt-driven replication behavior. A successful queue insertion is not proof of a remote replica. A remote replica is counted only after a real authenticated libp2p peer returns a valid signed receipt.

This publisher does not solve the still-open native mobile transport gap. The Android worker still has no concrete libp2p host, and the iOS package is not yet a signed installable app with a concrete background P2P transport. No physical-phone transfer, global mobile rollout, or worldwide node count is claimed by this ADR.
