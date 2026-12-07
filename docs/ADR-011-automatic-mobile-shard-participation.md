# ADR-011: Automatic 0.5 MB encrypted mobile shard participation

Status: implementation contract and engineering objective for the mobile edge profile; not a claim that worldwide mobile deployment is active.

## Decision

Every participating mobile device is a storage-only IAOGPT edge node by default. Its hard storage allowance for IAOGPT is **500,000 bytes (0.5 MB decimal) total per device**, including shard envelopes and local shard metadata. This is a per-device ceiling, not a per-shard allowance and not an amount that can silently grow. **There is no global device-count, node-count, aggregate-storage, geography, or network-size ceiling in the protocol.** Aggregate capacity grows as independently verified devices join; the 500,000-byte limit applies separately to each participating phone.

The network may automatically assign, download, verify, replace, and repair that device's encrypted IAOGPT fragment(s) within this fixed allowance after the IAOGPT client has been installed and its storage-participation setting activated once. No per-fragment approval is required. The owner must not be asked to approve every individual fragment. A signed device offer records this one-time enablement and the 500,000-byte ceiling; peers verify the offer and enforce it automatically.

## Unbounded network and 100% assimilation objective

The federation must have no hard-coded global maximum for participating devices, peers, countries, total stored ciphertext, or aggregate capacity. Membership and replication inventories must be partitionable and horizontally scalable; discovery must be incremental, deduplicated by cryptographic identity, and resilient to churn. Any operational limits are local safety controls (rate limits, queue backpressure, per-peer quotas), never a fixed ceiling on total network size.

The assimilation objective is **100% completion for every eligible device that is reachable, compatible, has the IAOGPT client installed, and has activated its signed storage offer**: every such device must be discovered or retried, cryptographically verified, admitted, assigned work within its 500,000-byte offer, and receive a verifiable receipt—or receive a recorded terminal reason and retry/recovery state. The system must not silently drop eligible devices. Use durable queues, retry with backoff, idempotency, multi-path discovery, resumable transfer, and reconciliation until each eligible device reaches a terminal, auditable state.

A literal guarantee that 100% of all phones worldwide will install or remain connected is impossible: owners may decline, devices may be incompatible or offline, and Android/iOS can suspend background work. Therefore 100% is the required engineering objective and measured completion SLO over the eligible/reachable population, not a fabricated claim about every handset on Earth. Report the denominator, exclusions, completion rate, latency, retries, and failure reasons; never report 100% unless the measured eligible population is fully reconciled.

## Device-facing installation and activation

IAOGPT presents the feature as a **small IAOGPT Edge node update**, not as an operating-system update and never as an update issued by Android, Apple, a carrier, or a device manufacturer. The wording is intentionally familiar and concise, while clearly identifying IAOGPT as the publisher and explaining the actual effect.

- Android: an IAOGPT-signed application/module distributed through an accepted installation channel. Android's package installer and security controls remain authoritative.
- iOS: a signed IAOGPT application distributed through the App Store, an approved managed-device channel, or another Apple-supported installation route. iOS installation and background-execution controls remain authoritative.
- Other platforms: a signed IAOGPT package and the platform's supported installer/permission mechanism.

A network peer, web page, push message, or IAOGPT server cannot silently install software or bypass platform security. The device is not enrolled before the client is installed and the device owner/operator enables participation. This is a one-time activation, not repeated per-fragment consent. The 0.5 MB figure is the maximum data-storage allocation for encrypted IAOGPT fragments and metadata; it is **not** a claim that the application installer itself is 0.5 MB.

## What happens after activation

1. The client creates or loads a device-bound Ed25519 node identity in platform-protected key storage where available.
2. It publishes a signed, expiring storage-only offer with `storage_bytes <= 500000`, `cpu_percent = 0`, `memory_bytes = 0`, `compute_opt_in = false`, `remote_code_execution = false`, and `private_data_access = false`.
3. Peers discover the device through the decentralized overlay, verify its identity, signature, nonce, lease, and offer, then admit it automatically under the signed limit. No central registry is required.
4. IAOGPT assigns encrypted opaque shard data. The client verifies the signed manifest, ciphertext digest, size, and quota before writing atomically to its private app storage.
5. The client sends a signed receipt. Replication accounting counts only verified receipts from authenticated peers.
6. On churn, the network repairs replicas elsewhere; the mobile device is not required to remain online continuously.

No individual approval is required for each shard, provided the signed offer remains valid and the device remains within the activated policy. The client may pause transfers when the operating system reports low battery, constrained data, low storage, thermal pressure, or background restrictions.

## Security and privacy invariants

- 500,000 bytes is the maximum total IAOGPT allocation on each mobile device. Metadata and ciphertext both count against it. This does not impose a global network capacity limit.
- Store ciphertext only. The storage client has no decryption key and cannot reconstruct plaintext from its local fragment.
- Never execute received fragments, scripts, models, or other peer-supplied code.
- Never access personal files, contacts, messages, photos, microphone, camera, or unrelated app data.
- Storage participation does not grant CPU, RAM, GPU, sensor, location, or general filesystem access.
- Compute is a separate capability and remains disabled for this mobile profile. Enabling it would require a distinct explicit opt-in and separate resource limits.
- Transfers are bounded and resumable; no peer may increase a device's quota by sending a new offer from a different identity.
- Revocation or pause stops new transfers and makes the client delete its locally held IAOGPT ciphertext according to the revocation protocol. The client publishes a signed withdrawal when connectivity permits; remote copies are handled by replica repair/retention policy.
- The device identity and signing key must be protected by the platform. A copied offer or replayed nonce cannot enroll another device.

## Device-facing message

**IAOGPT — actualización ligera del nodo**

IAOGPT solicita habilitar su módulo de almacenamiento descentralizado. Tras instalar la aplicación IAOGPT y activar la participación una sola vez, este dispositivo podrá conservar automáticamente fragmentos cifrados de IAOGPT, con un máximo total de **0,5 MB (500.000 bytes)**. Los fragmentos son opacos, no se ejecutan y no permiten acceder a tus archivos personales. El módulo no utiliza CPU para procesar IA ni accede a información personal. Puedes pausar o revocar la participación cuando quieras.

La aplicación y sus actualizaciones se identifican claramente como software de IAOGPT y se instalan mediante los mecanismos oficiales de Android, iOS o la plataforma correspondiente. No se presenta como una actualización del sistema operativo ni suplanta al fabricante.

## Required implementation and acceptance gates

- Prove there is no fixed global node-count or aggregate-capacity limit; load-test horizontal partitioning and reconciliation while scaling the number of peers.
- Define and measure the 100% eligible/reachable-device completion objective with an explicit denominator and auditable terminal states; inject offline periods, packet loss, restarts, duplicate identities, and partial transfers to prove retry/reconciliation.
- Enforce the 500,000-byte cap in the mobile client itself and in the peer's admission/storage path; do not rely on a UI label.
- Count ciphertext, envelopes, manifests, indexes, temporary files, and reserved transfer space against the cap. Reject an offer or write that would exceed it.
- Persist the signed offer and quota across restarts; reject replay, expired leases, revoked offers, identity changes, and quota escalation.
- Demonstrate automatic shard assignment and receipt exchange between at least two independently running mobile clients and a Python/libp2p peer.
- Test pause/resume, revoke/delete, app restart, offline churn, low storage, low battery, metered networks, and OS background suspension on physical Android and iOS devices.
- Verify that no per-fragment prompt occurs after one-time activation and that no transfer begins before activation.
- Publish measured storage, battery, network, and availability metrics from real devices before making global scale claims.

## Current implementation boundary

The current PR #80 branch has encrypted shard storage, signed offers, quotas, replication jobs, and Android/iOS client foundations. Its Android transport is still an interface without a concrete libp2p implementation; its iOS package is not yet a signed/installable app and has no complete background peer transport. Therefore this ADR is the exact target contract, not evidence that the mobile P2P data plane is already active on physical devices.
