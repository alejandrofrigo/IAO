# Independent public-peer qualification — source-loss proof still required

This document defines the evidence contract for an operator-run qualification. It is deliberately not a claim that independent public-peer recovery has already been demonstrated.

No recurring workflow is started, stopped, cancelled, or reconfigured by this procedure. GitHub Actions is CI evidence only and is never a peer, runtime, coordinator, registry authority, or trust authority.

## Sovereignty constraints

A qualifying peer must be a digital endpoint independently controlled by its operator. The qualification path must run on a supported non-Linux, non-Android endpoint without requiring a hosted relay, hosted coordinator, central API, central registry, or central storage service.

A public-IP connection alone does not prove independent ownership, durable storage, or decentralization. The two operators must attest separately to control of their endpoints. Network and storage participation must be opt-in and revocable by each operator.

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

## Evidence required before this PR is ready to merge

1. A supported non-Linux/non-Android peer runtime is built and exercised without making Linux, Android, a hosted service, GitHub Actions, or a central coordinator mandatory.
2. Two independently controlled digital endpoints are operated by separate operators, with persistent identities and separately controlled durable storage.
3. A direct authenticated public-network peer connection is demonstrated without a mandatory hosted relay or coordinator.
4. The remote operator provides fresh challenge-bound Ed25519 identity and explicit, signed, revocable network and storage consent, including quota and expiry.
5. The publisher-signed manifest and ciphertext are stored on the remote peer; the peer's signed receipt binds the exact manifest, shard, peer identity, and operation.
6. The remote peer is restarted and independently verifies its persisted manifest and ciphertext.
7. The source endpoint is made unavailable. The owner then fetches the manifest and ciphertext from the restarted remote peer and recovers the original plaintext using the owner-held key.
8. Separate operator attestations and offline-verifiable signed evidence bind the exact software commit, peer identities, storage operation, restart, source-loss event, and recovered plaintext digest.

A receipt created during the initial write is not evidence of persistence after restart or recovery after source loss. A source-signed transcript is not, by itself, independent proof that the remote peer retained or served the content after restart.

## Safe reporting

The current client can report a remote content-recovery observation only for its immediate read-after-write flow. It must continue to report `source_loss_recovery_proven=false` and `worldwide_autonomy_proven=false` until the separate operator-run restart/source-loss qualification above is completed and independently verified.

CI compilation, loopback tests, hosted previews, and ephemeral runners do not prove independent public peers, persistent replication, or worldwide autonomy.

All changes toward qualification must remain additive and isolated. Do not alter existing recurring workflows or active cycles as part of this work.
