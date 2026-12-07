# ADR-011: Automatic 0.5 MB encrypted mobile shard participation

Status: implementation contract for the mobile edge profile; not a claim that worldwide mobile deployment is active.

## Decision

Every participating mobile device is a storage-only IAOGPT edge node by default. Its hard storage allowance for IAOGPT is **500,000 bytes (0.5 MB decimal) total per device**, including shard envelopes and local shard metadata. This is a per-device ceiling, not a per-shard allowance and not an amount that can silently grow.

The network may automatically assign, download, verify, replace, and repair that device's encrypted IAOGPT fragment(s) within this fixed allowance after the IAOGPT client has been installed, activated, and granted its storage-participation setting once. The owner must not be asked to approve every individual fragment. A signed device offer records this one-time enablement and the 500,000-byte ceiling; peers verify the offer and enforce it automatically.

## Device-facing installation and activation

IAOGPT communicates the installation request to the device through a platform-supported installation path:

- Android: an installable, signed Android application distributed through an accepted installation channel. Android's package installer and security controls remain authoritative.
- iOS: a signed application distributed through the App Store, an approved managed-device channel, or another Apple-supported installation route. iOS installation and background-execution controls remain authoritative.
- Other platforms: a signed package and the platform's supported installer/permission mechanism.

A network peer, web page, push message, or IAOGPT server cannot silently install software or bypass platform security. The device is not enrolled before the client is installed and the device owner/operator enables participation. This is a one-time activation, not repeated per-fragment consent.

## What happens after activation

1. The client creates or loads a device-bound Ed25519 node identity in platform-protected key storage where available.
2. It publishes a signed, expiring storage-only offer with `storage_bytes <= 500000`, `cpu_percent = 0`, `memory_bytes = 0`, `compute_opt_in = false`, `remote_code_execution = false`, and `private_data_access = false`.
3. Peers discover the device through the decentralized overlay, verify its identity, signature, nonce, lease, and offer, then admit it automatically under the signed limit. No central registry is required.
4. IAOGPT assigns encrypted opaque shard data. The client verifies the signed manifest, ciphertext digest, size, and quota before writing atomically to its private app storage.
5. The client sends a signed receipt. Replication accounting counts only verified receipts from authenticated peers.
6. On churn, the network repairs replicas elsewhere; the mobile device is not required to remain online continuously.

No individual approval is required for each shard, provided the signed offer remains valid and the device remains within the activated policy. The client may pause transfers when the operating system reports low battery, constrained data, low storage, thermal pressure, or background restrictions.

## Security and privacy invariants

- 500,000 bytes is the maximum total IAOGPT allocation on each mobile device. Metadata and ciphertext both count against it.
- Store ciphertext only. The storage client has no decryption key and cannot reconstruct plaintext from its local fragment.
- Never execute received fragments, scripts, models, or other peer-supplied code.
- Never access personal files, contacts, messages, photos, microphone, camera, or unrelated app data.
- Storage participation does not grant CPU, RAM, GPU, sensor, location, or general filesystem access.
- Compute is a separate capability and remains disabled for this mobile profile. Enabling it would require a distinct explicit opt-in and separate resource limits.
- Transfers are bounded and resumable; no peer may increase a device's quota by sending a new offer from a different identity.
- Revocation or pause stops new transfers and makes the client delete its locally held IAOGPT ciphertext according to the revocation protocol. The client publishes a signed withdrawal when connectivity permits; remote copies are handled by replica repair/retention policy.
- The device identity and signing key must be protected by the platform. A copied offer or replayed nonce cannot enroll another device.

## Device-facing message

**IAOGPT wants to install its edge-storage app on this device.**

After you install the app and turn on participation once, this device can automatically store a tiny encrypted IAOGPT fragment: **no more than 0.5 MB in total**. The fragment is unreadable to this device, is never executed, and does not include your personal files. IAOGPT uses the device only as a limited storage peer; computing AI, accessing personal data, and using additional storage are not part of this permission.

This message explains the purpose. It does not bypass the operating system's installation or activation controls.

## Required implementation and acceptance gates

- Enforce the 500,000-byte cap in the mobile client itself and in the peer's admission/storage path; do not rely on a UI label.
- Count ciphertext, envelopes, manifests, indexes, temporary files, and reserved transfer space against the cap. Reject an offer or write that would exceed it.
- Persist the signed offer and quota across restarts; reject replay, expired leases, revoked offers, identity changes, and quota escalation.
- Demonstrate automatic shard assignment and receipt exchange between at least two independently running mobile clients and a Python/libp2p peer.
- Test pause/resume, revoke/delete, app restart, offline churn, low storage, low battery, metered networks, and OS background suspension on physical Android and iOS devices.
- Verify that no per-fragment prompt occurs after one-time activation and that no transfer begins before activation.
- Publish measured storage, battery, network, and availability metrics from real devices before making global scale claims.

## Current implementation boundary

The existing PR #80 branch has encrypted shard storage, signed offers, quotas, replication jobs, and Android/iOS client foundations. Its Android transport is still an interface without a concrete libp2p implementation; its iOS package is not yet a signed/installable app and has no complete background peer transport. Therefore this ADR is the exact target contract, not evidence that the 0.5 MB cap or automatic mobile data plane is already enforced end-to-end on physical devices.
