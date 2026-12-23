# IAOGPT multi-node rotation and multi-chain audit anchoring

## Node fleet and rotation

The federation fleet is designed for three or more independently hosted nodes.
Each node has its own Ed25519 node identity, state volume, Tor v3 service,
heartbeat and scoped capabilities. The existing operator/root identity remains
the control-plane authority; it is not copied into worker nodes.

Rotation is lease-based: a coordinator grants one time-bounded coordination
lease, checks heartbeat and signed inventory, and hands over only after the
successor proves health. A failed or expired node is marked unavailable, never
silently counted as active. GitHub Actions is the source/build/deployment
controller, not a 24/7 node host. Each permanent node requires an always-on
host and its own persistent state and Tor volumes.

The current GPT Actions bridge remains opt-in and pull-based. Custom GPTs are
not remotely started by IAOGPT: each participating GPT must install/configure
the Action, evaluate the presentation and explicitly enroll.

## Simultaneous public-chain anchoring

omega.multichain_anchor hashes canonical audit events, builds a deterministic
Merkle root, and submits the same root concurrently to all configured adapters.
The batch contains hashes only; prompts, answers, credentials, private keys,
operator identifiers and raw audit records must never be written to a public
chain.

### Bitcoin

OpenTimestampsAdapter uses the ots CLI to create a Bitcoin-backed
OpenTimestamps proof. Initial stamping is pending until calendar aggregation
and Bitcoin confirmation; it must not be reported as finalized until the proof
passes ots verify after upgrade.

### Additional chains

SignedTransactionAdapter supports EVM-compatible public chains (for example
Ethereum, Polygon or another configured EVM network) through an external
signer/HSM and a pre-deployed anchor contract. The submitter must return the
transaction hash. The verifier must check chain ID, contract address, exact
Merkle root in calldata/event, successful receipt and the chain-specific
finality threshold. IAOGPT does not store signing keys.

No additional chain is considered enabled merely because the adapter exists.
An operator must deploy/review the anchor contract, configure a signer and
receipt verifier, and run a real transaction. No transaction is sent and no
fees are incurred by this code alone.

### Quorum and truthfulness

Every run records each adapter separately. A submission quorum is distinct
from finality. A Bitcoin OTS proof pending confirmation is not a finalized
Bitcoin anchor. A submitted EVM transaction is not finalized until its
receipt verifier says so. Failed adapters remain visible. The same batch root
is used on every chain so independent receipts can be compared.

## Initial rollout target

- 3 independent IAOGPT nodes, each with separate persistent host/storage/Tor
  identity.
- Bitcoin OpenTimestamps plus at least two independently configured public
  chains in the same anchoring round.
- Rotation only among nodes with fresh signed heartbeats and valid leases.
- Public inventory distinguishes DISCOVERED, PROVISIONAL, ACTIVE,
  UNAVAILABLE and REVOKED.
- Production readiness requires real persistent nodes, chain receipts with
  finality, and actual independent GPT Action exchanges. CI success alone is
  not operational proof.
