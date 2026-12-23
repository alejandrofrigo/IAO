# IAOGPT Sovereign Nuclei Integration — V1

## Purpose

This integration connects the existing IAOGPT subsystems to the local sovereign
digital brain through a read-only inventory. It avoids creating duplicate
engines and makes the difference between code presence, integration maturity,
runtime evidence and independent multi-node proof explicit.

## Registered nuclei

1. Reasoning and planning
2. Distributed memory
3. Identity and security
4. Open-Internet discovery
5. Autonomous replication
6. Recovery and resilience
7. Self-improvement
8. Self-expansion
9. Federated consensus
10. Governed execution
11. Federated intelligence
12. Distributed compute

The authoritative code-level inventory is `omega/sovereign_nuclei.py`.
It checks the presence of existing component files and reports declared
maturity plus missing evidence. It does not import optional transports, start
workers, perform network access, or mutate node state.

## Integration with the brain

`SovereignDigitalBrain.status()` includes the nuclei inventory. Existing
federation telemetry can therefore report the same local snapshot through its
already failure-isolated status path. Inventory failure must not interrupt a
federation cycle.

## Evidence semantics

- `LOCAL_FOUNDATION`: local code foundation exists; no claim of full operation.
- `PARTIAL`: useful components exist, but integration or end-to-end behavior
  remains incomplete.
- `GATED`: the capability is deliberately restricted pending authorization
  and safety proof.
- `NOT_ATTESTED`: runtime operation has not been proven by this inventory.
- `NOT_VERIFIED`: no independent persistent multi-node proof is asserted.

A file existing or a unit test passing is not proof of live connectivity,
replication, consensus, distributed inference, or 24/7 availability.

## Sovereignty and continuity invariants

- Every node keeps its own identity, policy and local state.
- No central coordinator, cloud provider, GitHub runtime, Cloudflare service,
  or model vendor becomes mandatory.
- Discovery is not admission; admission requires cryptographic proof and
  bilateral consent under local policy.
- No nucleus may use this inventory to grant capabilities or execute proposals.
- Generated changes remain quarantined until independent validation and
  distributed authorization are implemented and evidenced.
- Existing workflows, schedules, cron expressions, concurrency groups and
  cancellation behavior are not modified by this integration.

## Validation

Run:

```sh
python -m pytest -q tests/test_sovereign_nuclei.py tests/test_sovereign_digital_brain.py
```

Full CI remains the merge gate. Real-world acceptance still requires at least
two independently operated persistent nodes, signed transcripts, real
peer-to-peer exchanges, restart/recovery evidence and verifiable state
integrity. CI and loopback tests are not substitutes.
