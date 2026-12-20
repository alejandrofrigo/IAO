# Independent public-peer qualification — blocked pending a supported digital endpoint

This document defines the evidence contract for an operator-run qualification. It is deliberately **not an execution recipe yet**: the current peer daemon path is Linux-specific, and this project must not make Linux, Android, a hosted service, GitHub Actions, or any central coordinator a production requirement.

No recurring workflow is started, stopped, cancelled, or reconfigured by this procedure. GitHub Actions is CI evidence only and is never a peer, runtime, coordinator, registry authority, or trust authority.

## Sovereignty constraints

A qualifying peer must be a digital endpoint independently controlled by its operator. The qualification path must run on a supported non-Linux, non-Android endpoint without requiring a hosted relay, hosted coordinator, central API, central registry, or central storage service.

A public-IP connection alone does not prove independent ownership, durable storage, or decentralization. The two operators must attest separately to control of their endpoints. Network and storage participation must be opt-in and revocable by each operator.

## Current implementation boundary

The current `iaogpt-edge-node` standalone daemon is not an acceptable mandatory peer runtime for this qualification because its documented defaults and operational path are Linux-specific. Do not use the `server-node` build instructions as a substitute for a verified non-Linux endpoint.

The qualification client in this PR is not yet sufficient to establish a complete end-to-end qualification. In particular:

- A supported non-Linux/non-Android peer runtime and its persistent storage behavior have not been demonstrated.
- The qualification client now rejects non-global IPv4 ranges (including shared, documentation, benchmarking, reserved, and multicast space) and IPv6 outside global unicast plus explicit special-purpose/documentation exclusions; the new unit tests still require CI execution.
- The qualification client now places an owner-authorized AES-256-GCM recovery envelope for the content key inside the publisher-signed manifest. The owner-held recovery key is supplied only at runtime and is never written to the manifest or proof. A local durable-store test exercises close/reopen, envelope retrieval, key recovery, plaintext verification, wrong-key rejection, and ciphertext-tamper rejection. This is not yet proof of remote peer content recovery after source loss: the public-peer protocol still needs a manifest-and-shard fetch/recovery round trip.
- A signed receipt at one point in time is not proof of persistence after restart or recovery after loss of the source.
- CI compilation, loopback tests, hosted previews, and ephemeral runners do not prove independent public peers.

## Evidence required before qualification

1. Two independently controlled digital endpoints on supported non-Linux, non-Android platforms.
2. A direct authenticated peer connection using globally routable unicast addresses, with no mandatory hosted relay or coordinator.
3. Fresh challenge-bound Ed25519 identities and explicit, signed, revocable network and storage consent, including quota and expiry.
4. A publisher-signed manifest and a peer-signed receipt binding the exact stored shard, manifest, peer identity, and operation.
5. The owner-authorized recovery envelope is implemented and locally tested; public-peer qualification still requires fetching the signed manifest and ciphertext from an independent peer and recovering the original content after source loss.
6. Proof that the replica survives its own restart, followed by recovery after the source endpoint is unavailable.
7. Separate operator attestations, exact software commit, timestamps, and an offline-verifiable evidence bundle.

## Safe current status

Owner-authorized key wrapping and local durable-store recovery are implemented in the PR branch, pending CI validation. Until independent non-Linux/non-Android endpoints, remote manifest-and-shard retrieval, and source-loss recovery are demonstrated, report public-peer qualification as **BLOCKED — independent endpoint and remote recovery evidence pending**. Do not present a CI pass or a signed one-time receipt as proof of worldwide autonomy, continuous uptime, or sovereign decentralization.

All changes toward qualification must remain additive and isolated. Do not alter existing recurring workflows or active cycles as part of this work.
