# IAOGPT Dark-P2P onion discovery

## Runtime

The `omega.onion_discovery` supervisor periodically queries only explicitly configured
voluntary onion registries through the local Tor SOCKS5 listener (default
`127.0.0.1:9050`). It does not enumerate or scan arbitrary onion services.

Configure `/etc/iaogpt/onion-discovery.env` with:

- `IAOGPT_NETWORK_ID`: the exact 64-character IAOGPT federation network identifier.
- `IAOGPT_ONION_REGISTRIES`: comma-separated HTTPS v3 onion registry URLs, each
  publishing a JSON object with a `manifests` array.
- Optional `IAOGPT_TOR_SOCKS_HOST`, `IAOGPT_TOR_SOCKS_PORT`, and
  `IAOGPT_ONION_DISCOVERY_INTERVAL`.

Install the optional Tor dependency (`.[tor]`) and run the systemd unit
`iaogpt-onion-discovery.service`. The service persists its candidate inventory at
`/var/lib/iaogpt/onion-candidates.json`.

## Signed peer manifest contract

Each registry entry is a JSON object with exactly these fields:

- `schema`: `iaogpt-onion-peer-manifest`
- `version`: `1`
- `peer_id`: libp2p Ed25519 PeerID derived from `public_key`
- `public_key`: 32-byte Ed25519 public key, lowercase hex
- `onion_url`: HTTPS URL on a valid Tor v3 onion address; onion public key must
  match the manifest signing key
- `network_id`: exact configured IAOGPT network identifier
- `protocols`: list of advertised protocol identifiers
- `federation_open`: `true`, explicitly signed by the peer operator
- `issued_at`, `expires_at`: bounded lease timestamps
- `remote_code_execution`, `private_data_access`: both `false`
- `signature`: Ed25519 signature over canonical JSON of all preceding fields,
  prefixed by `IAOGPT-ONION-PEER-MANIFEST-V1\0`

## Admission boundary

A valid manifest is recorded as
`CONSENTED_CANDIDATE_HANDSHAKE_REQUIRED` with `admission_status=NOT_ADMITTED`.
This is discovery evidence, not active federation membership. The next stage must
perform an authenticated protocol handshake, validate the peer's capability
offer and lease, and obtain the admission decision from the existing local
admission policy. No remote code is executed and no capabilities are granted by
this discovery process.

Tor has no complete global onion-service index. Coverage is therefore limited to
the configured registries and any additional voluntary discovery feeds integrated
later; exhaustive discovery of all onion services cannot be claimed.
