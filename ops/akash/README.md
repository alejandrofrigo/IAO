# Akash deployment profile for IAOGPT

Status: **prepared, not deployed**.

This profile targets the existing dedicated worker image built from `Dockerfile.worker`.
It is intentionally an example until an OCI image is published and pinned by digest,
runtime secrets are injected through a secure mechanism, and an operator-authorized
Akash account can create and fund a lease.

## Why Akash

Akash supplies decentralized provider-hosted container compute. It is not a Tor
service and does not itself provide a Dark Web network. The worker must use the
Tor SOCKS endpoint for onion/P2P traffic; the Akash provider supplies CPU, memory,
and persistent volume.

## Required before deployment

1. Build `Dockerfile.worker` and publish the image to an OCI registry reachable
   by Akash providers. Pin it as `image@sha256:<digest>`. The current
   `container-build.yml` only builds qualification images; it does not publish.
2. Confirm the image contains the exact worker runtime and runs as the non-root
   `iao` user. Do not publish signing keys, wallet keys, operator credentials,
   or LLM provider secrets in the image or SDL.
3. Provide production runtime configuration using a secret injection mechanism
   supported by the selected provider/deployment workflow. Do not put secrets in
   Git, the SDL, or public deployment metadata.
4. Set a reviewed maximum price in the SDL, inspect provider bids, and select a
   provider. A lease consumes funded escrow while active.
5. Verify persistent state after container restart and provider restart. Akash
   persistent storage is provider-bound and does not survive lease termination;
   export encrypted backups before changing providers or closing a lease.
6. Verify outbound Tor connectivity, onion v3 identity, signed peer handshake,
   independent peer reachability, and restart recovery from an external Tor client.

## Security and acceptance

- The node must join federation only after explicit signed consent and identity /
  capability validation. Discovery never admits a peer or executes its code.
- Keep API and administrative ports private unless a separately reviewed onion
  service is configured. Do not expose a public control endpoint by default.
- Never paste a seed phrase or private key into ChatGPT, GitHub, SDL, or workflow
  logs. Transaction signing must occur in an authorized wallet.
- Do not claim production until a chain deployment ID, active lease/provider,
  provider manifest status, health evidence, persistent-state recovery evidence,
  and external Tor/P2P test receipts are recorded.

## Current blocker

No Akash wallet/Console API authorization, funded account, OCI image publication,
or active Akash lease is available through the connected tools in this session.
This file is deployment preparation only.
