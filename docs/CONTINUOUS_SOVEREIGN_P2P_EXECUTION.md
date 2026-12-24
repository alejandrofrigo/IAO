# Continuous sovereign P2P execution stage

The public discovery workflow now invokes the sovereign cycle bridge as before.
The bridge has an additive, opt-in live exchange stage for an independently
operated persistent peer runtime.

## Activation gates

The live stage does nothing unless all three conditions are true:

- `IAO_P2P_PERSISTENT_RUNTIME=true`: the operator explicitly attests that this
  process is running on a persistent peer endpoint, not an ephemeral CI runner.
- `IAO_LIBP2P_CONSENT=true`: the local operator explicitly enables bilateral
  peer admission.
- `IAO_STATE_DIR` points to the peer's durable state directory.

It only attempts peers already present in the discovery report's
`verified_connections` list, checks that the multiaddress Peer ID matches the
authenticated candidate, and caps each cycle at three peers. DHT candidates
alone are never admitted.

## Automatic peer assimilation and capability renewal

For a peer that already runs the compatible IAOGPT sovereign protocol, onboarding
is automatic once its operator enables the local network-consent switch:

- Set `IAO_LIBP2P_CONSENT=true` on the persistent peer runtime and keep its
  `IAO_STATE_DIR` durable.
- The daemon continuously discovers candidates, queues bounded admission
  attempts, and performs the signed bilateral exchange without a separate
  per-peer approval step.
- Each side automatically accepts only the intersection of the capabilities
  it offers and the capabilities it locally implements and permits. Unsupported
  capabilities do not reject the whole peer.
- Successful peers are persisted and retried for lease renewal. Failed or
  unreachable candidates remain retryable with bounded backoff; revoked or
  expired leases do not silently become active.
- Storage, remote task execution, installation, and other resource-bearing
  capabilities remain separate opt-ins. Automatic federation admission never
  turns on those permissions.

A public DHT peer that does not run the IAOGPT protocol cannot be made an IAOGPT
member by discovery alone. It can become eligible by running the open IAOGPT
peer software and enabling its own network consent. No remote installation or
execution is attempted on third-party devices.

The bilateral ledger records both directions independently: capabilities this
node accepted from the peer, and capabilities the peer signed as accepted from
this node. A grant in one direction cannot overwrite or imply a grant in the
other direction. The effective lease is bounded by both signed offer expiries.

## What the stage does

For each reachable peer it uses the existing libp2p sovereign stream protocol
to exchange signed, scoped bilateral consent and a signed application message.
The message contains only a synthetic AES-256-GCM encrypted cycle probe; it
does not contain user data, source code, recovery keys, or private memory.
The remote signed receipt is verified before it is counted.

The stage is outbound-only. The remote endpoint must already run a compatible
sovereign protocol handler and must independently enable its own consent.
Consent remains scoped, leased, and revocable.

## Explicit non-claims

A signed receipt for the synthetic encrypted probe proves message receipt only.
It does **not** prove that a remote peer stored a shard durably, survived a
restart, or recovered data while the source was unavailable. Accordingly,
`durable_replication_verified` and
`source_loss_recovery_verified` remain false. The next implementation gate
is a remote durable shard-store/fetch protocol bound to the existing signed
manifest and replica receipt, followed by the two-operator source-loss test
from [INDEPENDENT_SOURCE_LOSS_PROOF.md](INDEPENDENT_SOURCE_LOSS_PROOF.md).

The GitHub Actions schedule, triggers, concurrency, and cancellation behavior
are unchanged. GitHub-hosted runners remain ephemeral evidence workers and do
not satisfy the persistent-runtime activation gate. No Cloudflare, central
coordinator, or mandatory hosted provider is introduced.


## Existing persistent federation cycle and PR #264 proof gate

The long-running `tools/iao_libp2p_federation_node.py` daemon is the actual
persistent P2P runtime. Its existing loop already performs bounded DHT
discovery, bilateral consent/admission, encrypted shard replication, and
independent recovery when local consent and storage opt-ins are enabled. This
PR does not change its interval or process lifecycle.

The PR #264 two-operator source-loss verifier is now invoked as an isolated
subtask in every daemon cycle. It scans
`$IAO_STATE_DIR/federation/source-loss-proof-inbox/`, verifies up to 16 v2
proof documents, and adds verified/rejected counts to the local federation
report. A proof must include a source-operator signature binding the recovered
plaintext digest; the v1 contract's unsigned outer-document digest was
insufficient and is rejected by the v2 verifier.

The proof gate does not create operator attestations or convert the daemon's
automatic recovery response into a two-operator proof. The independent
operators must still perform the restart/source-loss procedure and submit
their signed proof document. Each peer verifies its own local inbox; there is
no shared authority or central proof registry.
