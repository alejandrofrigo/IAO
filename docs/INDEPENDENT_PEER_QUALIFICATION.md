# Independent public-peer qualification — source-loss proof still required

This document defines the evidence contract for an operator-run qualification. It is deliberately not a claim that independent public-peer recovery has already been demonstrated.

No recurring workflow is started, stopped, cancelled, or reconfigured by this procedure. GitHub Actions is CI evidence only and is never a peer, runtime, coordinator, registry authority, or trust authority.

## Sovereignty constraints

A qualifying peer must be a digital endpoint independently controlled by its operator. The qualification path must run on a supported non-Linux, non-Android endpoint without requiring a hosted relay, hosted coordinator, central API, central registry, or central storage service.

A public-IP connection alone does not prove independent ownership, durable storage, or decentralization. The two operators must attest separately to control of their endpoints. Network and storage participation must be opt-in and revocable by each operator.

## Decentralized discovery and bootstrap model

The peer host uses several complementary discovery paths rather than a privileged discovery service:

- Kademlia DHT for distributed peer/provider routing and provider records.
- mDNS for opportunistic local-network discovery.
- Operator-supplied multiaddresses and a bounded local cache of previously authenticated public peer addresses as replaceable entry hints.
- libp2p Identify: after an authenticated connection, advertised addresses are bound to that authenticated Peer ID, added to the local DHT routing view, and eligible public addresses are cached for later restarts.
- DNS multiaddresses are supported by the libp2p transport stack where an operator supplies them.

Bootstrap addresses are untrusted network-entry hints, not authorities: they do not grant identity, storage, or governance privileges. The node verifies the libp2p transport identity and challenge-bound application identity/consent separately. Learned peers can expand the routing view, so no single fixed bootstrap host, hosted rendezvous service, relay, or cloud provider is designated as the network authority.

A completely isolated peer with no known address, no local peer, and no out-of-band discovery information cannot discover an unknown network from zero information. Initial entry therefore requires at least one reachable peer hint or local discovery; resilience comes from multiple independently sourced hints, peer exchange, and the distributed DHT—not from pretending that bootstrap can be eliminated mathematically.

The server-capable DHT peer role is now included in macOS and Windows portability compilation, so Linux is not the only build target for a full peer role. Cross-platform compilation is not by itself proof of runtime reachability or independent operation.

## Current implementation boundary

The qualification client now:
- Connects to a configured globally routable public peer over authenticated libp2p transport.
- Verifies the target's challenge-bound peer descriptor and signed storage-consent fields.
- Publishes an owner-signed manifest and encrypted shard, then fetches the manifest and ciphertext back from that peer.
- Uses the owner-held recovery key supplied at runtime to recover plaintext and compare its digest with the source's in-memory original.
- Emits a signed proof transcript and validates the remote replica receipt.

This is an **immediate read-after-write recovery observation while the source process remains online**. It is not a source-loss test. The proof format therefore explicitly records `mode=immediate_read_after_write_source_online`, `source_loss_tested=false`, and `source_loss_recovery_proven=false`. The verifier rejects transcripts that mislabel this observation as source-loss recovery.

The owner recovery key is supplied only at runtime. It must never be committed, logged, included in the manifest, or uploaded in a public proof artifact.

The current `iaogpt-edge-node` standalone daemon's documented deployment path is Linux-specific and must not be treated as the mandatory sovereign peer runtime. A supported non-Linux/non-Android runtime and its durable-storage behavior still need independent demonstration.

## Evidence required before independent public-peer recovery is declared

1. A supported non-Linux/non-Android peer runtime is built and exercised without making Linux, Android, a hosted service, GitHub Actions, or a central coordinator mandatory.
2. Two independently controlled digital endpoints are operated by separate operators, with persistent identities and separately controlled durable storage.
3. A direct authenticated public-network peer connection is demonstrated without a mandatory hosted relay or coordinator.
4. The remote operator provides fresh challenge-bound Ed25519 identity and explicit, signed, revocable network and storage consent, including quota and expiry.
5. The publisher-signed manifest and ciphertext are stored on the remote peer; the peer's signed receipt binds the exact manifest, shard, peer identity, and operation.
6. The remote peer is restarted and independently verifies its persisted manifest and ciphertext.
7. The source endpoint is made unavailable. The owner then fetches the manifest and ciphertext from the restarted remote peer and recovers the original plaintext using the owner-held key.
8. Separate operator attestations and offline-verifiable signed evidence bind the exact software commit, peer identities, storage operation, restart, source-loss event, and recovered plaintext digest.

A receipt created during the initial write is not evidence of persistence after restart or recovery after source loss. A source-signed transcript is not, by itself, independent proof that the remote peer retained or served the content after restart.


Before producing a proof, each peer operator creates or loads a separate local operator-control key:

```sh
python tools/iao_operator_control_key.py --state-dir <operator-owned-state-directory>
```

The command prints only the public key and its SHA-256 fingerprint. The private key remains in `operator-control-ed25519.key` in that peer's state directory (mode 0600 on POSIX). Each operator must keep their own state directory and must not copy or share this key. This key proves possession of a distinct cryptographic control credential; it does not prove unique human identity.

### Dual-signed operator-control evidence (proof v3)

A source-loss proof must now be signed twice by each participating peer: once by the peer's admitted Ed25519 application identity and once by a separate Ed25519 operator-control key. The verifier derives each operator-control ID from the SHA-256 fingerprint of that public key; caller-supplied operator labels are not trusted. It rejects reuse of the same operator-control key for both peers, reuse of a peer key as its operator key, mismatched peer/admission keys, and a replica restart attestation that occurs after the source recovery attestation.

The live cycle evaluator consumes the verified proof inbox and binds both proof PeerIDs and their node public keys to current bilateral admissions and the persistent peer registry. Only then can the operator-control and source-loss-recovery gates pass. This proves two distinct cryptographic operator-control keys bound to two admitted peers. **It does not prove two distinct human beings or legal entities**; that uniqueness cannot be established by self-issued keys alone without an external identity or anti-Sybil trust mechanism. The report therefore exposes this exact scope rather than claiming human uniqueness or worldwide autonomy.

## Safe reporting

The current client can report a remote content-recovery observation only for its immediate read-after-write flow. It must continue to report `source_loss_recovery_proven=false` and `worldwide_autonomy_proven=false` until the separate operator-run restart/source-loss qualification above is completed and independently verified.

CI compilation, loopback tests, hosted previews, and ephemeral runners do not prove independent public peers, persistent replication, or worldwide autonomy.

All changes toward qualification must remain additive and isolated. Do not alter existing recurring workflows or active cycles as part of this work.
