# IAOGPT external genesis publisher

This adapter publishes a signed IAOGPT network-genesis manifest to IPFS and
optionally announces its CID through multiple Nostr relays. Publication is only
discovery metadata: it does not start a libp2p node, create remote compute, enroll
a device, or grant network membership.

## Requirements

Install optional dependencies:

```bash
python -m pip install '.[genesis]'
```

The IPFS API must be an operator-controlled Kubo API endpoint. Never expose the
Kubo admin API to the public Internet. Public gateways are retrieval endpoints,
not write endpoints.

## Create and publish

1. Generate the Ed25519 root once and back up the 32-byte private key offline:

```bash
python tools/genesis/iaogpt_genesis.py init-root --key-file ./secrets/iaogpt-genesis-root.key
```

2. Sign the manifest in the protected signing environment. This step performs no
network publication:

```bash
python tools/genesis/iaogpt_genesis.py create-manifest \
  --key-file ./secrets/iaogpt-genesis-root.key \
  --output ./out/iaogpt-genesis.json \
  --source https://discovery.example.net/iaogpt/genesis.json
```

3. Provision a separate Nostr secp256k1 announcement key. Set
`IAOGPT_NOSTR_ANNOUNCER_SECRET_HEX` only in the publishing environment. It must
not be the Ed25519 root key and cannot authorize IAOGPT membership.

4. Publish the pre-signed manifest, supplying the trusted root public key through
an authenticated channel:

```bash
python tools/genesis/iaogpt_genesis.py publish \
  --manifest-file ./out/iaogpt-genesis.json \
  --trusted-root-public-key <64-hex-root-public-key> \
  --ipfs-api http://127.0.0.1:5001 \
  --relay wss://relay-one.example \
  --relay wss://relay-two.example
```

Replace example endpoints with real, independently operated services. These
commands are instructions only; they do not imply that publication has occurred.

## Discover a published genesis

A joining node can query multiple independent Nostr relays and retrieve the
announced manifest through one or more HTTPS IPFS gateways. The trusted root
must already be pinned by the installer or another authenticated channel:

```bash
python tools/genesis/iaogpt_genesis.py discover \
  --trusted-root-public-key <64-hex-root-public-key> \
  --relay wss://relay-one.example \
  --relay wss://relay-two.example \
  --gateway https://ipfs.io \
  --gateway https://dweb.link
```

The client validates the Nostr event ID/signature, announcement schema and
network identifier, manifest digest, manifest Ed25519 signature, protocol,
expiry, and source bounds. Relay and gateway responses are untrusted hints.
This command retrieves a valid genesis manifest; it does not yet resolve the
manifest's secondary discovery sources or connect to a libp2p peer.

## Trust and security contract

- Manifest signatures use Ed25519, canonical JSON, and the same domain separator
  as the Rust verifier.
- The root public key must be pinned by an authenticated installer/update
  channel. A key carried only inside an announcement is not a trust anchor.
- Nostr uses a separately provisioned secp256k1 key to sign NIP-01 events. Relays
  carry untrusted discovery hints. Consumers must retrieve the manifest and
  verify its Ed25519 signature, network ID, protocol, expiry, and source bounds.
- Never expose the Kubo API admin endpoint publicly. Use a protected local/private
  interface or authenticated TLS endpoint.
- Never put private keys in source control, CI logs, Android builds, or public
  environment dumps. The Ed25519 private key is used by the local signing step;
  the publication command accepts only the pre-signed manifest and pinned public
  key.
- This publisher does not yet resolve discovery sources, dial peers, execute the
  libp2p admission challenge, or prove that independent public nodes exist.

## Acceptance evidence still required

A successful IPFS add must return a CID. Each Nostr relay must return a positive
`OK` acknowledgement. An independent client must then retrieve the CID through
a different gateway and verify it against a separately pinned root key. Finally,
two physical nodes on separate networks must discover one another and complete
the IAOGPT authenticated admission handshake before external network birth can
be claimed.
