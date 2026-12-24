# Federated memory events and six-stage mesh cycle

IAOGPT's persistent libp2p peer daemon now has an explicit, opt-in memory-event exchange on the existing end-to-end encrypted replication stream.

## Memory synchronization contract

- Both local and remote operators must enable `IAO_LIBP2P_CONSENT` and `IAO_FEDERATED_MEMORY_SYNC`; the latter is independent of ordinary peer admission and defaults off.
- The peer must have a current bilateral admission for `federation.memory.sync`. A discovery record or transport connection is insufficient.
- Only bounded `OBSERVATION_RECORDED` and `PROPOSAL_QUARANTINED` metadata events are eligible. Raw prompts, private files, credentials, local model data, and executable content are not exported.
- Events travel through `/iao/federation/replication/1.0.0`, using the existing recipient-bound encrypted envelope and signed remote acknowledgement.
- The receiver checks the admitted application identity and memory-sync capability, verifies a deterministic event digest, and stores the event in `federated_memory_events`. It does not merge remote claims into local epistemic memory or execute remote proposals.
- Export and inbound-consumption ledgers are durable and idempotent. Rejected records are quarantined with a reason; ordinary replication events are ignored by this memory-specific consumer.

## Six-stage federation mesh cycle

Every persistent peer cycle now publishes a consolidated `IAOGPT_FEDERATION_MESH_CYCLE_V1` report:

1. Discovery and bilateral admission.
2. Reciprocal signed application exchange.
3. Federated memory-event synchronization.
4. Durable remote shard replication.
5. Independent source-loss recovery.
6. Persistent independent peer connectivity.

The summary is fail-closed. It never equates discovered peers with members, CI runners with persistent nodes, or local test success with a worldwide federation. `worldwide_permanent_federation_verified` remains false until independent multi-operator evidence over time establishes that broader claim.

The recurring public discovery and replica audit schedules are not changed.
