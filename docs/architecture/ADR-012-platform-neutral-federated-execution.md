# ADR-012: Platform-neutral federated execution; no Linux node requirement

- Status: Proposed implementation contract
- Decision date: 2026-12-17

## Decision

The federation's identity, authorization, discovery, execution, lease, checkpoint,
replication, and recovery protocols MUST NOT require a Linux host, SSH access,
`/etc/iao`, a systemd service, a single-machine supervisor, or a provider-specific
persistent disk.

A participant is a cryptographic identity plus an explicitly consented execution
adapter. Adapters may run in browser/WebWorker/WASM, Android, iOS, desktop, or
other supported runtimes. The OS is an implementation detail, not a federation
identity or trust boundary.

## Portable execution contract

- Ed25519-signed leases bind task, issuer, holder PeerID, capability, policy digest,
  expiry, and monotonically increasing fencing token.
- A participant may execute only the capability named by a valid, unexpired lease
  and its locally accepted consent policy.
- Checkpoints are content-addressed and signed by the executing participant. They
  bind task, lease, holder, fencing token, and monotonically increasing sequence.
- Replicated lease/checkpoint backends MUST reject stale fencing tokens and duplicate
  commits. No single coordinator is authoritative; conflicting claims require a
  deterministic quorum/consensus policy before execution is accepted.
- Discovery records are hints, not authorization. Peer identity, consent, capability
  and revocation are revalidated at execution time.
- Transport adapters may combine libp2p, WebRTC, Tor, HTTPS and content-addressed
  exchange. No one transport is mandatory for every participant.

## Compatibility boundary

`omega.runtime_supervisor`, local SQLite stores, container entrypoints, and SSH-based
deployment remain optional legacy adapters during migration. They MUST NOT be used
as proof that the federation itself is deployed, nor be required by the portable
participant contract.

This ADR does not claim that browser tabs or WebRTC provide permanent availability.
Persistent recovery requires enough independently controlled participants to retain
replicas and resume leases. The protocol can remove Linux as a requirement; it cannot
manufacture compute, storage, network reachability, or consent.

## Acceptance criteria for completing the migration

1. A browser/WASM participant can enroll with signed consent and a PeerID without
   Linux-specific setup.
2. Two distinct runtime adapters can claim/renew/revoke leases using replicated
   fencing state and reject stale workers.
3. Checkpoints survive loss of the participant that created them and can be verified
   and resumed by another participant.
4. The federation continues when any one adapter/runtime disappears; no local
   supervisor is required for gossip, lease renewal, or recovery.
5. Tests distinguish in-process multi-peer simulations from independent public
   network evidence. Neither is mislabeled as the other.
