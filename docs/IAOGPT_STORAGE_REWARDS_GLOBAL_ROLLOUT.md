# IAOGPT — Global storage-for-rewards rollout plan

**Status: PREPARATION ONLY — NOT A LIVE REWARD PROGRAM**

This document defines the release contract for inviting Android participants worldwide to contribute a small encrypted IAOGPT shard in exchange for independently verifiable rewards. It does not represent that a mesh, issuer, reward pool, redemption rail, or public Android release is live.

## 1. Product contract

- Android is the only supported mobile client in this rollout. No iOS client is in scope.
- A participant may opt in to store one or more encrypted shards only within the signed offer's aggregate quota, with a hard ceiling of 500,000 bytes per device.
- Storage is private app data. Received shards are opaque ciphertext: never execute them, interpret them as code, or inspect personal files.
- Storage consent is explicit, revocable locally, and separate from network transfer, background/battery use, CPU, and compute. All permissions other than the exact storage offer default to false.
- The participant can pause or leave at any time. Local opt-out stops work and removes the app's local IAOGPT ciphertext shards. A remote revocation invalidates assignments and future rewards.
- Do not advertise income, cash value, token value, guaranteed earnings, or redemption until a funded and legally reviewed settlement mechanism exists.

## 2. What earns a reward

A reward is earned only for a verified storage service, not for installing the app, registering, keeping it open, or merely announcing a PeerID.

1. Participant signs a bounded storage offer with Ed25519; it binds device identity, authenticated libp2p PeerID, quota, storage-only permissions, expiry, and revocation state.
2. An authorized assignment identifies the exact ciphertext digest, byte length, shard index, target PeerID, lease, and two independent verifier peers.
3. The target receives the exact ciphertext through native libp2p P2P (direct or Tor onion TCP path), persists it in app-private storage, and returns a signed receipt.
4. Two independent enrolled verifier peers retrieve the ciphertext from the assigned target and independently check the expected digest and length. Verifier identities must be bound to their authenticated PeerIDs; the target cannot verify itself.
5. The issuer validates the assignment, offer quota, consent and revocation state, unique challenge, signatures, verifier independence, and digest equality before issuing a signed receipt.
6. Repeated retrieval audits are required for continuing durability. A one-time challenge is evidence of a retrieval at that moment, not proof of continuous storage.
7. Revocation, expiry, failed retrieval, quota violation, duplicate assignment, replay, or signature mismatch blocks new credit and triggers the documented dispute/recovery path.

No credit may be issued solely on an unverified peer advertisement, a self-reported capacity, an API response, or a local UI counter.

## 3. Reward economics — required before public launch

The current code describes credits as non-monetary and unfunded. The redemption switch must remain disabled until all of these are supplied and independently reviewed:

- Named legal issuer/operator and jurisdictional assessment for every launch region.
- A disclosed reward unit and exact conversion/redemption terms, if any.
- A funded reserve or other enforceable source of settlement, with proof of available funds and a published maximum liability.
- Public rate schedule: storage-byte-hours, lease duration, uptime/retrieval criteria, caps, fees, expiration, and treatment of outages. Do not invent rates in code or marketing.
- A deterministic budget guard that refuses assignments and issuance beyond the funded reserve.
- Public issuer verification keys, key rotation/revocation process, and participant-verifiable receipts.
- A dispute, fraud, Sybil, verifier-collusion, and appeal process.
- Clear participant disclosures: no CPU or compute is requested by the storage offer; network and battery permissions are separate; rewards are not guaranteed beyond the signed offer and funded terms.

Until then, the app may show only clearly labelled **test credits / non-redeemable points**, with redemption disabled and no monetary equivalence.

## 4. Decentralization requirements

The P2P storage plane must not depend on a single API, database, bootstrap node, or hosting vendor. Bootstrap addresses are untrusted hints, not admission authorities. Tor v3 onion transport is an optional reachability path; libp2p Noise/PeerID authentication remains mandatory.

The current reward prototype uses a persistent Ed25519 issuer and SQLite ledger. That is a single-issuer trust and availability boundary, even if the storage plane is P2P. Before describing rewards as fully decentralized, replace or augment this with a threshold issuer quorum, independently operated verifiers, replicated append-only receipt state, and a public deterministic reconciliation rule. No one peer may unilaterally mint redeemable value.

Kademlia MemoryStore is not a durable global DHT. Local shard inventories and bounded bootstrap caches improve recovery but do not by themselves establish global persistence or discovery.

## 5. Release gates

### Gate A — source and CI
- Merge Android P2P runtime, Tor transport, peer-cache recovery, reward protocol, and PeerID binding only after dependency order and branch conflicts are resolved.
- All relevant GitHub Actions on final heads pass: Python, Rust, Android Gradle/ABI, container qualification, security/quality gates, and mobile integration.
- Android release artifact builds reproducibly; signing configuration is reviewed; release keystore remains private and is never committed.
- Static checks confirm 500,000-byte quota, storage-only default, no remote code execution, no personal-data access, and fail-closed reward issuance.

### Gate B — two physical Android devices
- Two independently operated Android phones on independent networks establish authenticated libp2p sessions.
- Verify direct P2P and, separately, Tor onion TCP/SOCKS5 path; do not infer QUIC/UDP works through Tor.
- Transfer encrypted shard; verify digest and byte length at rest and after retrieval.
- Kill/restart app and device; confirm peer and shard recovery.
- Revoke one participant; prove new assignments stop and local ciphertext is removed.
- Collect a signed evidence bundle containing app build hash, PeerIDs, network path, offer, assignment, receipts, verifier identities, digests, timestamps, restart/retrieval results, and revocation result. Redact personal identifiers.

### Gate C — independent mesh
- At least three physical peers, controlled by independent operators, on independent networks.
- Demonstrate two independent verifiers, repeated retrieval audits, loss/recovery, duplicate/replay rejection, and no single-peer authority.
- Measure real capacity, retrieval success, latency, churn, bandwidth, battery impact, and Tor reachability.
- Publish a reproducible qualification report. CI loopback tests do not satisfy this gate.

### Gate D — rewards pilot
- Start with a capped, invitation-based pilot after Gates A–C.
- Publish funded terms, issuer keys, reserve proof, budget cap, redemption/dispute process, and privacy/security disclosures.
- Reconcile every credit against a signed receipt and funded budget. Pause issuance automatically on reserve, verifier, or audit failure.

### Gate E — public worldwide rollout
- Open voluntary enrollment only after the pilot is stable and all regional legal/product requirements are met.
- Publish signed Android APK/AAB through a controlled release channel, release hashes, update/revocation policy, support and incident-response process.
- Expand gradually by region and cohort. Global availability is not the same as global adoption; report actual active peers, verified stored bytes, successful independent retrievals, uptime, and reward liabilities.

## 6. Current known blockers (must be rechecked against live GitHub state)

- PR #86 Android Rust/libp2p runtime is open; CI and physical qualification are not yet proven.
- PR #90 Android Tor/onion runtime is open and branch integration has been reported as divergent/not mergeable; resolve before integration.
- PR #95 bootstrap cache recovery is open and depends on PR #90.
- PR #91 reward issuer/wallet is open; P2P transport is still an integration seam, issuer-key pinning is pending, credits are unfunded/non-redeemable, and CI is pending.
- PR #92 PeerID binding is open; end-to-end reward registry/assignment/fetch integration is pending.
- No verified live onion peer, two-phone transfer, independent three-peer mesh, signed production APK, funded reserve, or redemption rail is established by this document.

## 7. Launch communications rule

Permitted statement before all gates pass:

> IAOGPT is preparing an Android-only, voluntary P2P storage pilot. Participants may be invited to store a small encrypted shard. Any test credits are non-monetary and non-redeemable unless a specific signed, funded reward offer says otherwise.

Prohibited until proven: “worldwide network is live,” “earn guaranteed money,” “cash out now,” “all phones are connected,” “fully decentralized rewards are active,” or any unverified node/capacity/deployment count.

## 8. Go / no-go rule

The rollout is **NO-GO** if any mandatory source/CI, physical network, consent, quota, ciphertext integrity, revocation, reward funding, issuer-key, verifier-independence, legal, or incident-response gate is missing. A green build is not a production deployment; a pilot is not worldwide adoption; a signed receipt is not a funded payment.
