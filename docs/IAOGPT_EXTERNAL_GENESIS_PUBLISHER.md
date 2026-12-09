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

## Publish and discover participating nodes

The standalone node's `/fed/v1/identity` response includes
`signed_peer_announcement` when `IAO_P2P_PUBLIC_MULTIADDR` is configured with
one or more reachable libp2p multiaddresses ending in that node's exact
`/p2p/<PeerID>`. The node signs the network ID, PeerID, Ed25519 public key,
multiaddresses, protocol version, and one-hour validity window with its own
libp2p identity key.

Save that object as a JSON file (not the whole HTTP identity envelope), then
publish it using a separately provisioned Nostr announcer key:

```bash
curl -fsS https://<node-host>/fed/v1/identity |
  jq -c '.signed_peer_announcement' > ./out/peer-announcement.json

IAOGPT_NOSTR_ANNOUNCER_SECRET_HEX=<separate-64-hex-key> \
python tools/genesis/iaogpt_genesis.py publish-node \
  --announcement-file ./out/peer-announcement.json \
  --relay wss://relay-one.example \
  --relay wss://relay-two.example
```

A new node can search the same independent relays:

```bash
python tools/genesis/iaogpt_genesis.py discover-nodes \
  --relay wss://relay-one.example \
  --relay wss://relay-two.example
```

The client verifies the Nostr event signature, the node's Ed25519 signature,
the PeerID derived from that public key, the network ID, expiry, and that every
multiaddress names that same PeerID. Results are marked
`FOUND_AUTHENTICATED_IDENTITY_NOT_ADMITTED`: they are discovery candidates,
not network members. A candidate still must be dialed and complete the existing
nonce-bound IAOGPT admission challenge before its address can be durably trusted.
The native Rust API now exposes `connect_and_admit_peer(multiaddr, network_id)`
to perform those two steps in one call: it dials the advertised PeerID, waits
for the connection, generates a fresh challenge nonce, verifies the returned
Ed25519 descriptor against that exact libp2p identity and network, and only then
requests durable admission. It does not trust the Nostr relay signature as
membership proof.

## Continuous node publication and peer admission

The node daemon exposes a local-only admission endpoint at
`POST /fed/v1/connect`. It is enabled only when
`IAO_LOCAL_CONTROL_TOKEN` is configured and the HTTP listener is bound to a
loopback address. The endpoint accepts a bounded JSON body containing one
multiaddress and invokes the native dial + nonce-bound identity challenge.
It does not accept a peer ID without a matching multiaddress and does not
grant access based on a Nostr signature.

Run the supervisor beside the native daemon on the same host:

```bash
export IAO_LOCAL_CONTROL_TOKEN="$(openssl rand -hex 32)"
export IAOGPT_NOSTR_ANNOUNCER_SECRET_HEX="<separate-64-hex-Nostr-key>"
python -m pip install -e '.[genesis]'
python tools/genesis/iaogpt_genesis.py supervise-nodes \
  --relay wss://relay.damus.io \
  --relay wss://nos.lol \
  --publish-self \
  --control-url http://127.0.0.1:8080 \
  --identity-url http://127.0.0.1:8080/fed/v1/identity \
  --state-file /var/lib/iao-edge/discovery-state.json
```

Set the same `IAO_LOCAL_CONTROL_TOKEN` in the daemon and supervisor
environment. Keep the Nostr announcer secret separate from the node's Ed25519
identity seed. Bind the daemon's HTTP listener to `127.0.0.1`; the daemon
refuses to start with a non-loopback HTTP bind when local control is enabled.
The systemd unit template is
`deploy/systemd/iaogpt-peer-discovery.service`; edit its relay list and paths
for the host, then install it alongside the node service.

The supervisor republishes the node's own signed identity on a 30-minute
interval, queries independent Nostr relays, verifies each candidate, and
tries only public literal IPv4/IPv6 TCP or QUIC multiaddresses. It rejects
DNS names and private, loopback, link-local, or otherwise non-global IPs at
this stage to avoid turning discovery into a private-network dialing proxy.
Successfully admitted PeerIDs are persisted in the discovery state file.
Unreachable candidates are retried with bounded backoff; the candidate batch
and polling interval are capped.

The supervisor is an independently restartable process, not yet an Android
background service. Each participating host must install and run it
voluntarily. A successful local admission proves only that the local node
completed the challenge with that peer; external multi-host operation still
requires deployment and observation on independently operated hosts.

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
