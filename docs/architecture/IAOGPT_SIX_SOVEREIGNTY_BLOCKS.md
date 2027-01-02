# IAOGPT six sovereignty blocks — implementation and evidence contract

## Purpose

This document defines the six implementation tracks required for a decentralized-only IAOGPT federation. It is a delivery contract, not a certificate that the tracks are complete.

The executable gate is `omega/sovereign_six_blocks.py`. It refuses to mark a criterion ready from a boolean, a discovery result, or a CI status alone. Each criterion needs a traceable evidence envelope: verifier identity, observation timestamp, evidence URI and SHA-256 digest. The gate validates envelope shape only; it does not fetch artifacts or verify their signatures.

## Six blocks and exit criteria

### 1. P2P federation
- Multiple replaceable discovery routes (DHT/bootstrap), with no directory as membership authority.
- Transport adapters selected from actual runtime capabilities; authenticated direct or peer-operated-relay connectivity.
- Public reachability and transport outcomes measured separately from discovery candidates.
- Exit evidence: at least two independently operated peers, distinct authenticated transport identities, and externally observed reachability.

### 2. Identity and admission
- Canonical Ed25519 IAOGPT identity, with transport identifiers bound by signed, expiring aliases.
- Fresh nonce/challenge handshake and bilateral BASIC consent signed by both operators.
- Least-privilege, renewable membership grants, durable membership ledger, revocation and replay protection.
- Exit evidence: two independent operators verify both signatures, persist membership across restart, and demonstrate revocation/expiry.

### 3. Storage and replication
- Content-addressed objects and signed manifests; encryption and explicit per-peer storage consent.
- Durable replica receipts from independently controlled peers; bounded quotas and integrity checks.
- Recovery must retrieve and verify data after the original source is unavailable.
- Exit evidence: source-loss test across independent operators, matching content hashes, durable receipts and recovery receipt.

### 4. Consensus and governance
- Explicit quorum membership based on independently operated identities, not multiple processes or aliases on one host.
- Signed proposals/votes/decisions, deterministic conflict handling and monotonic fencing against stale leaders.
- Defined membership, upgrade, policy-change, dispute and emergency-revocation rules.
- Exit evidence: reproducible quorum decision, Byzantine/fault-injection tests, stale-writer rejection and recovery after member loss.

### 5. Operational autonomy
- Autonomous discovery, compatibility negotiation, opt-in admission, health monitoring, scheduling, repair, upgrade and recovery.
- Every action constrained by operator-granted capabilities, local resource budgets, signed policy and revocation.
- No remote code execution or resource allocation merely because a peer was discovered or admitted.
- Exit evidence: unattended lifecycle/recovery exercise across independent peers, with signed audit trail and policy-limit enforcement.

### 6. Distributed AI
- Interchangeable local/peer inference adapters and explicit capability negotiation.
- Verifiable model provenance, content hashes, version/policy constraints and resource budgets.
- Task assignment, signed result receipts, reproducibility/quality checks and privacy boundaries.
- Exit evidence: inference performed by independently operated peers, verifiable model provenance and task receipts, while the system remains functional without one mandatory inference provider.

## Non-negotiable cross-block invariants

- Discovery is not identity; identity is not admission; admission is not capability grant.
- A transport alias is not an independent operator or an additional quorum vote.
- A GitHub Actions runner is a validator, not a persistent federation peer.
- GitHub, Cloudflare, Vercel, Render or another hosted provider cannot be required for federation operation or membership authority.
- No device, compute, bandwidth, storage, private data or relay service is used without explicit, scoped, revocable operator authorization.
- Existing scheduled workflows retain non-cancelling concurrency; this change does not cancel or replace them.

## Current integration boundary

The repository already contains partial implementations for Ed25519 admission, transport identity binding, libp2p discovery/transports, local durable replication journals, browser BASIC flow and native Iroh/Mainline experiments. These components are not equivalent to six completed blocks. In particular, independent public peer operation, durable cross-operator source-loss recovery, a fully qualified decentralized quorum, unattended lifecycle operation and provider-independent distributed inference remain separate acceptance obligations.

## Evidence gate semantics

`evaluate_six_blocks(report)` returns:
- `BLOCKED_OR_UNPROVEN`: no block has all required evidence envelopes.
- `PARTIAL`: at least one block has all required evidence envelopes, but not all six.
- `EVIDENCE_COMPLETE_PENDING_INDEPENDENT_AUDIT`: all six envelopes are present and structurally valid. This is not cryptographic verification, external accreditation, or proof that the referenced artifacts are genuine.

The gate is deliberately conservative. Missing or malformed evidence remains incomplete; it must never be replaced with a guessed success value.
