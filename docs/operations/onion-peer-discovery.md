# IAOGPT onion peer discovery

IAOGPT polls a bounded list of v3 onion directory feeds during each persistent libp2p federation cycle. Feed requests use the peer Tor sidecar through a SOCKS5h proxy; redirects are disabled and response bodies are limited to 1 MiB.

## Directory document

A directory serves JSON with schema IAOGPT_ONION_PEER_DIRECTORY_V1 and a records array. Each item contains a key (/iao/peer/<16-hex-node-id>) and value (the complete signed peer record). The peer record includes schema, key, node_id, public_key, libp2p_peer_id, listen_addresses, onion_hostname, capabilities, created_at, expires_at, and signature.

An onion listen address has the form /onion3/<56-character-v3-host>:4001/p2p/<libp2p-peer-id>. The signed onion hostname must match the peer-bound /onion3 address.

## Configure feeds

Add up to eight v3 onion directory URLs to tor_onion_feeds in config/network-discovery.json. The checked-in list is intentionally empty until real directory operators publish verifiable IAOGPT peer records. IAOGPT does not crawl arbitrary onion sites or treat directory membership as consent.

## Trust boundary

Onion discovery only produces dial candidates. A successful fetch or transport connection does not establish identity, membership, resource sharing, or permission to execute tasks. The existing libp2p Ed25519 handshake and bilateral consent flow remain mandatory. Invalid, expired, malformed, or unsigned records are rejected and are never admitted.