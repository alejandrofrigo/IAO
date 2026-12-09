# IAOGPT external genesis publisher

This is the first publication adapter for the genesis design. It publishes a signed
network-genesis manifest to an IPFS node and can announce the resulting CID through
multiple Nostr relays. Publication is discovery only: it does not start a libp2p
node, create remote compute, enroll a device, or grant membership.

## Requirements

Install the optional publisher dependencies:

```bash
python -m pip install '.[genesis]'
```

The IPFS API must be an operator-controlled Kubo API endpoint. Do not expose the
Kubo admin API to the public Internet. Public gateways are for retrieval, not
untrusted write access.

## First publication

1. Generate the Ed25519 genesis root once and back up the 32-byte key securely:

```bash
python tools/genesis/iaogpt_genesis.py init-root --key-file ./secrets/iaogpt-genesis-root.key
```

2. Provision a separate Nostr secp256k1 announcement key. Set
   `IAOGPT_NOSTR_ANNOUNCER_SECRET_HEX` only when publishing to Nostr. It is
   deliberately not the Ed25519 genesis root and cannot authorize membership.

3. Publish through an IPFS Kubo API and at least two independently operated relays:

```bash
python tools/genesis/iaogpt_genesis.py publish \
  --key-file ./secrets/iaogpt-genesis-root.key \
  --ipfs-api http://127.0.0.1:5001 \
  --source https://discovery.example.net/iaogpt/genesis.json \
  --relay wss://relay-one.example \
  --relay wss://relay-two.example
```

Replace the example domains with real endpoints under the operator's control.
The example command is not a live publication and does not imply that any relay,
gateway, bootstrap peer, or IAOGPT node is already available.

## Trust and security contract

- The manifest signature uses Ed25519 and the exact domain separator and canonical
  JSON contract consumed by the Rust verifier.
- The root public key must be pinned by an authenticated installer/update channel.
  A key carried only inside an announcement is not a trust anchor.
- Nostr uses a separately provisioned secp256k1 key to sign NIP-01 events. Relays
  carry untrusted discovery hints; consumers must fetch the manifest and verify
  the Ed25519 signature, network ID, protocol, expiry, and source bounds.
- Never expose the Kubo API admin endpoint publicly. Use HTTPS/TLS or a protected
  local/private interface.
- Do not put private keys in source control, CI logs, Android builds, or public
  environment dumps. The CLI currently reads the Ed25519 root key to create the
  manifest, so perform signing in a protected environment; an offline signing
  workflow is a remaining hardening task.
- This tool does not yet resolve advertised sources, dial peers, execute the
  libp2p admission challenge, or prove that independent public nodes exist.

## Acceptance evidence still required

A successful IPFS add must return a CID; each Nostr relay must return an explicit
positive `OK` acknowledgement. Then an independent client must retrieve the CID
through a different gateway, verify the manifest using a separately pinned root
key, discover a peer, and complete the IAOGPT authenticated admission handshake.
Two physical nodes on separate networks are required before claiming external
network birth.
