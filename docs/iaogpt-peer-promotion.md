# IAOGPT peer release promotion and recovery

## Standalone peer deployment

`compose.peer.yaml` defines a peer-only stack with its own libp2p node, persistent DHT store, Tor SOCKS/onion sidecar, and continuous self-evolution runtime. It does not start or depend on the API service, central web coordinator, Render, Cloudflare, or a central database. Each independent machine uses its own persistent peer-state volume and trust pins.

## Local trust model

Every peer keeps its own public-key trust pins at:

`/var/lib/iao/federation/trusted-peer-keys.json`

The document schema is `IAOGPT_TRUSTED_PEERS_V1` and contains a `peers` array. Each enabled entry has:
- `node_id`: first 16 lowercase hex characters of SHA-256(public-key bytes)
- `public_key`: 32-byte Ed25519 public key as 64 lowercase hex characters
- `enabled`: `true`

Trust pins are local to each peer. They must be enrolled through the existing authenticated device/peer enrollment process or another independently verified bootstrap. A DHT advertisement or self-signed discovery handshake alone is not sufficient to enter this trust set. No central server can add a key to every peer's trust store.

`IAO_PROMOTION_QUORUM` defaults to 2 and cannot be configured below 2. A node excludes its own identity and requires distinct trusted peers to sign the exact same manifest digest.

## Attestation and promotion

A peer attestation binds:
- the immutable candidate manifest digest;
- an `ISOLATED_TESTS_PASSED` qualification;
- the named test suite and its result digest;
- a timestamp and unique nonce;
- the signing peer's Ed25519 identity.

Attestations can be exchanged over the authenticated libp2p protocol capability `federation.release.attest`; the receiver path is integrated, while automatic outbound attestation scheduling and independent test-receipt production remain pending. Receivers bind the attestation to the authenticated transport/application identity, store it in a bounded local inbox, and independently re-check the trusted peer key, signature, timestamp, manifest and quorum before promotion.

The continuous self-evolution loop checks pending repair candidates every cycle. Promotion writes an immutable, locally signed release and an outbox receipt. It does not execute model-generated code, replace the active source tree, or restart a production process. A separate activation/rollback supervisor remains a required gate.

## Persistence and recovery

Each libp2p node configures py-libp2p `KadDHT(persist_dir=...)` under its own persistent state volume. The DHT's value/provider stores are configured for persistence across process restarts. The node report deliberately keeps `restart_recovery_e2e_verified` false until a real stop/start test proves records survive.

The autonomous engine independently verifies locally promoted release manifests and file digests after restart. The peer Tor sidecar has its own persistent state volume and onion service mapped to the local P2P listener. An onion hostname is reported when present; an end-to-end onion route is not claimed until tested from an independent network.

## Current qualification boundary

The code and CI can qualify the promotion protocol, signature validation, quorum enforcement, immutable release writing, and local recovery checks. Production accreditation still requires:
1. a real trust set with at least two independent peer keys;
2. independent peers to run the same candidate in an isolated qualification environment and sign real test receipts;
3. attestation exchange over live libp2p connections;
4. restart recovery and record republication tests on independent nodes;
5. physical Android clients on separate networks;
6. a separately verified activation supervisor with health checks and automatic rollback.

No peer count, onion reachability, physical-device test, or production activation is inferred from CI.

## Automatic authorization policy

The persistent runtime uses `omega.autonomous_authorization` as a deterministic, node-local policy. The GPT planner cannot grant itself privileges or override this policy.

- Read-only diagnostics are automatically authorized.
- Code repair staging, static validation, and rollback are automatically authorized only in a quarantine workspace outside the active source tree.
- Promotion is automatically dispatched, but the promotion handler independently requires signatures from the configured quorum of distinct locally trusted peers over the exact manifest digest.
- Live activation, switching the active release, and restarting production on generated code remain denied until an independently qualified activation supervisor, health gate, and rollback evidence exist.

This removes repetitive human approval for bounded routine work without creating a central authority or allowing the model to approve its own production code. Every node evaluates its own local policy and trust set.


## Independent qualification executor and reversible release pointer

`tools/isolated_repair_executor.py` is invoked by the persistent self-evolution runtime for each pending staged repair that has no local receipt. It builds the node-local `Dockerfile.repair-test` image when absent and runs the full allowlisted test suite in a disposable container with network disabled, read-only root and candidate mounts, all Linux capabilities dropped, no-new-privileges, PID/memory/CPU bounds, and a bounded timeout. A successful run writes a node-signed receipt and a peer promotion attestation to `federation/promotions/attestation-outbox`; the libp2p peer gossips that attestation to independently verified peers. The rootless local Docker socket is configured as `DOCKER_HOST` in the peer Compose stack; if the node's rootless daemon is unavailable, qualification fails closed and no receipt is issued.

The receipt is signed by the node's federation Ed25519 identity. Remote peers still trust the signer and the signed qualification claim; the current P2P attestation schema does not yet transport and independently verify the full receipt payload. Do not treat the receipt as a remote reproducible proof until that protocol binding is completed.

`omega.release_activation.ReleaseActivationSupervisor` verifies the locally promoted release signature and every file digest, switches an atomic node-local `active-release` symlink, runs a trusted node-configured health command, and restores the previous pointer on failure. It does not restart or hot-reload the already-running Compose process. A service must be launched through the active pointer and be managed by a qualified process supervisor before live activation can be accredited.

## Physical network and Android evidence boundary

The Tor probe unit tests exercise SOCKS5 protocol handling, but do not prove an independent public Tor route. The P2P/DHT unit tests and container builds do not prove two physical nodes on independent networks. The Android app currently contains a storage-only vault and a transport interface; it has no embedded libp2p transport and its worker deliberately does not join the network. Android CI assembles the APK only. Two-device accreditation requires a concrete Android libp2p transport and real devices on separate networks with signed session receipts.
