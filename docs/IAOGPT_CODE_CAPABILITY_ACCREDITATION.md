# IAOGPT — code capability accreditation

Audit baseline: `main` at `41f47fb725092ab274e11fdb484672bc9ee1ed35`.
This is a source-code and test-contract inventory, not a claim that every capability is deployed or currently running on a public node.

## Accreditation vocabulary

- **Integrated in code**: implementation exists in the audited source tree.
- **Wired into runtime**: an executable runtime handler or cycle invokes it.
- **Tested**: repository tests exercise the stated contract. Unit/contract tests do not prove a live independent peer.
- **Live evidence**: an execution artifact demonstrates the operation against an external peer or persistent runtime.
- **Not accredited**: no sufficient live evidence was found. This is not a statement that the code is absent.

## Capability inventory

| Capability | Main implementation | Test coverage | Code accreditation | Live operational accreditation |
|---|---|---|---|---|
| Self-evolution cycle and planner | `omega/self_evolution.py`, `omega/self_evolution_runtime.py` | `tests/test_self_evolution.py`, `tests/test_self_evolution_runtime.py`, `tests/test_self_evolution_perpetual_cycle.py` | Integrated; persistent loop and handlers exist | Runtime process and model/provider availability require host evidence |
| Isolated repair staging and validation | `omega/repair_stager.py`, `tools/isolated_repair_executor.py` | `tests/test_self_evolution_runtime.py`, repair-stager tests | Integrated; staged changes are not automatically treated as deployed | Container/runtime availability and successful promotion need live evidence |
| Peer-assisted promotion and recovery | `omega/peer_promotion.py`, `omega/activation_supervisor.py` | `tests/test_peer_promotion.py`, recovery tests | Integrated with quorum/attestation gates | Independent peer attestations and activation receipts not established by code inspection |
| GitHub auto-merge adapter | `omega/github_auto_merge.py` | `tests/test_github_auto_merge.py` | Integrated and invoked from each evolution plan | Requires runtime `IAO_GITHUB_TOKEN` or `GH_TOKEN` with sufficient PR/check/auto-merge permissions; secret presence and successful mutation not attested here |
| Public libp2p discovery | `omega/libp2p_discovery.py`, `omega/federation_discovery.py` | `tests/test_libp2p_discovery_candidates.py`, `tests/test_public_peer_connection_cycle.py` | Integrated | GitHub run #52033049955 observed 141 DHT candidates and 27 authenticated transport connections; discovery only |
| Bilateral signed BASIC admission and application messages | `omega/sovereign_peer_cycle.py`, `omega/sovereign_libp2p_transport.py`, `omega/sovereign_cycle_network.py` | `tests/test_sovereign_peer_cycle.py`, `tests/test_sovereign_libp2p_transport.py`, `tests/test_sovereign_cycle_network.py` | Integrated; runtime wiring added by this change | No independent live bilateral consent or application exchange is inferred from DHT discovery |
| Encrypted federation transport | `omega/federation_replication_transport.py`, `omega/native_peer_transports.py`, `omega/advanced_peer_transports.py` | corresponding federation/native transport tests | Integrated | Live transport-specific operation requires runtime evidence |
| Durable encrypted shard store and signed replica receipts | `omega/edge_replication.py`, `omega/durable_federated_backend.py` | `tests/test_edge_replication.py`, `tests/test_independent_replication_proof.py`, `tests/test_durable_federated_backend.py` | Integrated; verifies peer-bound signed receipts and shard digests | No remote durable receipt from an independent operator was established in the audited run |
| Independent source-loss recovery | `omega/independent_peer_recovery.py`, `omega/independent_peer_recovery_transport.py`, `omega/independent_recovery_cycle.py` | `tests/test_independent_peer_recovery.py`, `tests/test_independent_recovery_cycle.py`, `tests/test_independent_peer_recovery_gate.py` | Integrated; bounded, consent-gated recovery path exists | No live source-offline recovery from a separate durable peer was established |
| Federated memory exchange | `omega/federated_memory_sync.py` | `tests/test_federated_memory_sync.py` | Integrated; allowlisted, consent-gated event exchange and quarantine | No live peer exchange accredited |
| Federated consensus and fencing | `omega/federated_consensus.py`, `omega/federated_durable_fencing.py`, `omega/federated_fencing_ledger.py` | corresponding consensus/fencing tests | Integrated | No multi-operator live quorum accredited |
| Tor/onion peer transport | `omega/onion_discovery.py`, `omega/onion_peer_tunnel.py`, `omega/tor_peer_tunnel.py` | onion/Tor tests | Integrated | SOCKS handshake or hostname presence alone is not end-to-end onion routing proof |
| Evidence ingestion and improvement proposals | `omega/federation_evidence_feed.py`, `tools/ingest_p2p_discovery_evidence.py`, `tools/iao_sovereign_cycle.py` | evidence-feed and sovereign-cycle tests | Integrated; proposals remain quarantined pending review/quorum | Feed run #52033285431 generated proposals; it did not change source code or create a PR |

## Runtime integration change in this branch

The persistent self-evolution runtime previously exposed `peer_discovery` as a read-only observation of its local libp2p report. It did not invoke `omega.sovereign_cycle_network.execute_network_stage` from that handler.

This branch:
1. Schedules `peer_discovery` in every self-evolution cycle unless the planner already supplied it.
2. Reads only the node-local `federation/libp2p/federation-report.json`.
3. Invokes the bounded sovereign network stage and records its result in the cycle action.
4. Supplies the runtime's existing state directory as the default `IAO_STATE_DIR`, avoiding a duplicate path configuration.
5. Preserves the explicit `IAO_P2P_PERSISTENT_RUNTIME` attestation gate. Missing attestation still returns `SKIPPED_EPHEMERAL_RUNTIME`; the code does not promote a GitHub runner into a persistent peer.
6. Keeps the GitHub auto-merge scan in every cycle and does not alter existing workflow schedules or concurrency settings.

New tests: `tests/test_runtime_network_cycle_activation.py`.

## Credential and external-resource boundary

The repository code can check whether a token is present and whether GitHub accepts its permissions, but this audit cannot read repository secrets. Never print token values into logs or artifacts. A successful GitHub Actions run using its own `GITHUB_TOKEN` is not proof that the separate persistent runtime has `IAO_GITHUB_TOKEN` or `GH_TOKEN`.

The following require real external evidence and cannot be manufactured by a code change:
- Persistent state volume mounted and surviving process restart.
- Runtime credentials present with minimum required permissions.
- Two or more independently operated peers.
- Peer-signed bilateral consent and successful application messages.
- Remote shard storage plus verified signed receipts.
- Source peer made unavailable and shard restored from another admitted peer.
- Runtime cycle logs showing successful handler execution and resulting state.

## Current decision

The code capabilities above are accredited as **implemented** where stated, and their listed tests are the evidence boundary. The end-to-end seven-stage cycle is **not yet accredited as live and complete**. The discovery run #52033049955 explicitly reported `discovery_only: true`, `application_messages_exchanged: false`, `enrollment_performed: false`, and `remote_code_executed: false`.

Do not interpret a green CI run, a source-code module, a GitHub Actions runner, or a DHT PeerID as proof of persistent independent federation.
