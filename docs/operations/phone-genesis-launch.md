# IAOGPT phone genesis launcher

## Decision

The owner-controlled phone is a one-time genesis and authorization surface. It is
not an API host, worker, storage provider, model runtime, relay dependency, or
required coordinator. After launch, the federation must continue if the phone
is offline.

## Launch sequence

1. The owner opens the IAOGPT launcher and explicitly approves a genesis action.
2. The device identity signs a short-lived launch authorization bound to the
   IAOGPT network ID, nonce, creation time, expiry, and intended bootstrap
   descriptor set. The private key never leaves the device.
3. The launch client submits only the signed authorization and public
   descriptors to independently operated bootstrap peers.
4. Each peer verifies the signature, freshness, network ID, replay protection,
   operator policy, and descriptor signatures before accepting the launch.
5. The peers exchange authenticated libp2p identity and peer-exchange data.
   Discovery hints never grant capabilities or remote execution.
6. Once independent peers confirm the network, the launcher can disconnect.
   Durable tasks and recovery belong to the distributed runtime, not the phone.

## Independence requirements

- At least two public bootstrap peers, with distinct PeerIDs, operator IDs,
  and public hosts.
- No single provider, domain, IP, relay, or coordinator is a hard dependency.
- Bootstrap descriptors are replaceable, signed, and independently verifiable.
- Discovered peers remain untrusted until challenge-bound identity verification.
- Identity admission does not grant compute, storage, task execution, or admin
  capabilities.
- The launcher has no background service requirement and no always-on role.

## Current implementation boundary

The genesis manifest validator in `scripts/validate_genesis_manifest.py`
checks structural requirements and fails closed on a single peer, repeated
operator/host, private LAN addresses, or missing Ed25519 key/signature fields.
It does **not** cryptographically verify signatures or prove reachability.
Those checks must be implemented in the runtime and demonstrated with live
independent peers before launch can be marked successful.

The current Android application in the production-scope PR is a persistent
foreground P2P node, not a one-time genesis launcher. It must not be deleted
until its owner-authorized identity/signing flow is either adapted to this
launcher role or replaced by an equivalent verified client. Do not silently
reuse its network-node consent as launch authorization.

## Acceptance evidence

A launch is accepted only when an evidence bundle records:

- signed owner authorization and nonce/expiry verification;
- at least two independently operated peers accepting the same network ID;
- authenticated PeerIDs from an independent network;
- successful peer exchange and a post-launch task/message round trip;
- phone disconnected, with the federation still discoverable and responsive;
- restart/recovery evidence showing no dependence on the original launcher.

Until all items are present, status remains `GENESIS_LAUNCH_BLOCKED`.
