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
