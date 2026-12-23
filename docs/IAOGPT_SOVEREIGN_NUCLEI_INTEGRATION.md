# IAOGPT Sovereign Nuclei Integration — V1

## Integrated nuclei

The local sovereign brain exposes four callable autonomy operations through
`brain.autonomy`, backed by `omega/sovereign_autonomy.py`:

1. **Autonomous replication** — create Ed25519-signed, SHA-256-verified bundles
   from an explicit allowlist and stage trusted bundles into quarantine only.
   Staged software is never installed or executed.
2. **Distributed memory** — export signed append-only brain-event snapshots,
   authenticate them against a node-local trusted-key map, merge idempotently,
   and reject equivocation. This API syncs brain events, not the complete
   epistemic database or arbitrary private files.
3. **Self-improvement** — create evidence-linked proposals, stage changes using
   the existing sovereign change gate and `CodeRepairStager`, and invoke the
   existing no-network isolated test executor. Successful test receipts do not
   authorize deployment; independent peer attestations and federated promotion
   remain separate gates.
4. **Self-expansion** — run an explicit discovery cycle and optionally invoke
   the existing federation admission protocol, which checks signed publication,
   consent, identity challenge, endpoint binding and lease. Discovery alone
   never enrolls or trusts a candidate.

## API outline

- `brain.autonomy.build_replica_bundle(source_root, relative_paths)`
- `brain.autonomy.stage_replica_bundle(bundle, quarantine_root)`
- `brain.autonomy.export_memory_snapshot()`
- `brain.autonomy.import_memory_snapshot(snapshot)`
- `brain.autonomy.propose_self_improvement(claim_id, objective, summary, suites)`
- `brain.autonomy.stage_improvement(stager, change_payload)`
- `brain.autonomy.validate_improvement(...)`
- `brain.autonomy.discover_and_expand(state_dir=..., federation_node=...)`
- `brain.autonomy.status()`

Signing identity and trusted peer keys are injected locally; no key, peer,
provider or central coordinator is silently created or trusted. Network
discovery/admission runs only when the explicit method is called. No background
worker or existing schedule is started or modified by this integration.

## Sovereignty and safety

- Each node controls its own identity, trusted-key set, state and admission policy.
- No central coordinator, Cloudflare service, GitHub runtime, external model
  vendor or paid infrastructure is introduced.
- Software replicas are written only beneath a quarantine root, restricted to
  `omega/`, `tools/` and `docs/`; workflow files and secrets are excluded.
- Memory imports are signature-verified, append-only and idempotent.
- Improvement proposals and staged changes are not deployments.
- Remote execution and capability grants remain disabled.
- Discovery is not trust; admission requires the existing bilateral cryptographic
  handshake and explicit remote consent.

## Evidence boundaries

Unit tests can prove signing, hash validation, local quarantine staging,
append-only merge and the admission call path. They cannot prove that two
independently operated persistent nodes are online or exchanging data over the
public Internet. End-to-end acceptance still requires independent node
identities, persistent storage, real signed P2P transcripts, restart recovery,
and receipts from separate fault domains. A successful ephemeral CI run is not
proof of 24/7 availability or a global mesh.

## Continuity

This change does not modify workflow definitions, schedules, cron expressions,
concurrency groups, cancellation behavior, or existing federation loops.
