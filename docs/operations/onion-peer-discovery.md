# IAOGPT signed onion peer discovery

IAOGPT polls bounded signed peer directories during each persistent libp2p federation cycle. It supports two discovery transports:

- **Tor v3 directories** in `tor_onion_feeds`: fetched through the peer Tor sidecar using SOCKS5h. This keeps onion DNS resolution inside Tor.
- **HTTPS mirrors** in `tor_https_feeds`: fetched directly with TLS certificate verification, no environment proxy, no redirects, and bounded response bodies. HTTPS is an optional bootstrap mirror, not a membership authority or a substitute for onion transport.

Both transports accept only the `IAOGPT_ONION_PEER_DIRECTORY_V1` schema and the same signed, time-bounded peer records. Each candidate must bind its Ed25519-signed peer record to a v3 onion hostname and a peer-specific `/onion3/.../p2p/<peer-id>` multiaddress.

## Directory document

A directory serves JSON with a `schema` field equal to `IAOGPT_ONION_PEER_DIRECTORY_V1` and a `records` array. Each item contains a key (`/iao/peer/<16-hex-node-id>`) and value (the complete signed peer record). The peer record includes schema, key, node_id, public_key, libp2p_peer_id, listen_addresses, onion_hostname, capabilities, created_at, expires_at, and signature.

The optional public HTTPS mirror is published from `web/federation/tor-directory.json` at:

`https://alejandrofrigo.github.io/IAO/federation/tor-directory.json`

The file is currently an empty directory template. After the merged revision is deployed by GitHub Pages, it will be a valid directory document, **not evidence that any onion peer is online**. The Pages host is only a replaceable discovery bootstrap; it does not approve members, hold peer identities, or participate in application messaging. Direct Tor feeds and DHT discovery remain separate inputs.

## Configure feeds

Add up to eight v3 onion directory URLs to `tor_onion_feeds` and up to eight public HTTPS mirror URLs to `tor_https_feeds` in `config/network-discovery.json`. Onion URLs must use v3 hostnames. HTTPS mirrors must use public DNS hostnames and cannot use credentials, IP literals, local hostnames, fragments, or onion hosts.

IAOGPT does not crawl arbitrary onion sites or treat directory membership as consent. Redirects are disabled, response bodies are limited to 1 MiB, and no more than 64 records per feed are inspected.

## Trust boundary and evidence

Directory discovery only produces dial candidates. A successful fetch or transport connection does not establish identity, membership, resource sharing, or permission to execute tasks. The existing libp2p Ed25519 handshake and bilateral consent flow remain mandatory. Invalid, expired, malformed, unsigned, or peer-address-mismatched records are rejected and never admitted.

A directory reporting zero verified records must remain zero in the federation evidence. An empty directory, successful Pages deployment, or successful feed fetch is not evidence of an independent peer.
