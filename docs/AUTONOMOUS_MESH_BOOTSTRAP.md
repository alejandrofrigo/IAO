# Autonomous IAOGPT mesh: first-contact startup

## Purpose

IAOGPT must be able to begin with zero previously admitted IAOGPT peers. The
first local process creates/reuses its persistent cryptographic identity,
joins the public libp2p Kademlia discovery fabric through replaceable
first-contact routes, discovers candidates, and attempts signed bilateral
admission. A discovered peer is never treated as an IAOGPT member merely
because it appears in a public DHT.

## Start

From a checkout of this repository with the Python dependencies installed:

```text
python tools/start_iaogpt_mesh.py
```

The launcher starts the existing persistent libp2p federation daemon. It
enables consent for this local node's outbound federation attempts by default,
because invoking this launcher is an explicit request to participate. To
disable local participation, set `IAO_LIBP2P_CONSENT=false` before starting.

This local setting does not grant consent to any remote peer. A remote
participant must independently run compatible software and complete the
existing signed identity handshake and bilateral capability admission.
Storage replication remains separately opt-in; this launcher does not enable
remote storage or software installation.

## First-run persistence

When no state directory is configured, the launcher uses `~/.iao` so an ordinary user can create a durable identity and peer cache without root privileges or a Linux-specific `/var/lib` path. An explicit `IAO_STATE_DIR` takes precedence. The launcher creates the directory with owner-only permissions where supported.

## First-contact and decentralization boundary

The default first-contact list uses multiple regionally distinct public libp2p Amino DHT bootstrap peers (sg1, sv15, am6, ny5, and va1) published by the IPFS project. These are first-contact routes, not authorities. Their addresses are replaceable and are not an IAOGPT dependency once independent peers have been learned and persisted. They do not issue IAOGPT identities, decide membership, authorize
capabilities, coordinate consensus, or store sovereign state. The DHT's
random walk and discovered peers expand the candidate set; the persistent
peer registry and bilateral signatures establish trust. Persisted independent
peers take precedence for reconnect, and bootstrap fallback is used when no
known independent peer reconnects.

No network can be discovered from literal zero information: a first process
needs at least one reachable peer address or a public discovery entry point.
This implementation uses public libp2p bootstrap routes as replaceable
discovery seeds, not as mandatory runtime infrastructure. A future seedless
deployment can exchange signed peer records through any compatible open
transport without changing the trust model.

## What this does not claim

- It does not create remote machines or install IAOGPT on devices without
  their owners' authorization.
- It does not make GitHub Actions a persistent node.
- It does not prove that a worldwide IAOGPT mesh already exists.
- It does not enable remote storage, release installation, or arbitrary
  remote code execution.
- A running process still requires a powered-on device, network access, and
  durable local storage to remain available across restarts.

## Evidence required for a real mesh

A production mesh claim requires independently operated persistent peer
identities, successful signed remote manifest negotiation, bilateral
admission, application-level signed receipts, encrypted shard transfer,
remote durable-storage receipts, and recovery after loss of the source.
Public DHT discovery counts and CI tests are not substitutes for these proofs.

The launcher does not edit or replace existing GitHub Actions schedules,
triggers, concurrency groups, or cancellation policies.
