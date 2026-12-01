# IAO single-host production and P2P runtime

This deployment path is independent of Vercel. Vercel is not a runtime,
compute, storage, or networking dependency for IAO.

The current SQLite-backed runtime is intentionally a **single API instance**:
do not scale replicas or place the SQLite state volume on a network filesystem.
A future multi-host deployment requires a transactional shared database and
a reviewed migration.

## Host requirements

- A maintained Linux server with Docker Engine and Docker Compose v2.
- Persistent local storage for the IAO, Tor and IPFS named volumes.
- A DNS name and HTTPS reverse proxy for the clearnet API origin.
- Inbound and outbound TCP/UDP port 4001 for the open IPFS/libp2p swarm.
- Outbound connectivity for Tor bootstrap and relay circuits.
- Operator-managed encrypted backups of `iao-state`, `tor-state` and `ipfs-data`.

The API is published only on host loopback port 8080 for the reverse proxy.
Tor SOCKS 9050, IPFS API 5001 and IPFS gateway 8181 are not published to the host.
The Tor v3 onion service forwards its port 80 to the API in the shared private
network namespace. See [open P2P and Tor runtime](open-p2p-tor-runtime.md).

## Configure and start

Generate independent secrets on the host. Never commit them or paste them into
chat, GitHub issues, or build logs:

```sh
export IAO_SESSION_SIGNING_KEY="$(openssl rand -hex 32)"
export AUDIT_HMAC_KEY="$(openssl rand -hex 32)"
export IAO_OIDC_ISSUER="https://<your-oidc-issuer>"
export IAO_OIDC_CLIENT_ID="<your-oidc-client-id>"
export IAO_OIDC_REDIRECT_URI="https://alejandrofrigo.github.io/IAO/"
export IAO_OIDC_RETURN_URI="https://alejandrofrigo.github.io/IAO/"
export IAO_OIDC_ALLOWED_ENDPOINT_HOSTS="<issuer-host>"
export IAO_CORS_ORIGINS="https://alejandrofrigo.github.io"
# Select the authorized model provider; inject MODEL_API_KEY from the host secret manager.
export MODEL_PROVIDER="openai"
export MODEL_ID="gpt-4.1-mini"
# MODEL_API_KEY must be present in the process environment from the secret manager.
docker compose -f compose.production.yaml config --quiet
docker compose -f compose.production.yaml up -d --build
```

Configure the host reverse proxy to forward HTTPS traffic to
`http://127.0.0.1:8080`. The browser origin in `IAO_CORS_ORIGINS` must
exactly match the deployed public chat origin.

## Verify the P2P and onion services

```sh
docker compose -f compose.production.yaml ps
docker compose -f compose.production.yaml logs --tail=100 tor ipfs iao
docker compose -f compose.production.yaml exec iao cat /run/iao-onion/hostname
docker compose -f compose.production.yaml exec ipfs ipfs swarm peers
curl --fail http://127.0.0.1:8080/.well-known/iao-federation.json
```

A Tor SOCKS listener or IPFS peer count alone is not an IAO federation acceptance
pass. Add independently operated v3 onion publication URLs to
`config/network-discovery.production.json` under `tor_onion_feeds`. IAO verifies
the signed publication and performs a fresh Ed25519 challenge over Tor. A
successful challenge records an identity-verified but unenrolled peer; it
grants no inbound capabilities, private-data access or remote code execution.
IPFS/libp2p peer IDs remain separate from IAO node identities.

## Authentication, persistence and scaling boundary

The read-only public federation plane can start independently of operator chat
authentication. Private chat/operator routes remain fail-closed until the
production OIDC gate is configured and accepted. Onion reachability does not
bypass this boundary.

The named volumes survive container replacement on this host but do not protect
against host or disk loss. Back up the volumes and secrets separately, encrypt
backups, and test restoration. Keep exactly one API replica while the runtime
uses SQLite. Do not use a generic object-store mount as a substitute for a
transactional database.

## Explicitly not claimed

Compose provisions the Tor and Kubo containers, but this repository change does
not provision the host, DNS, HTTPS reverse proxy, cloud account, secrets, or an
independent remote IAO node. The default onion seed list is empty because no
independent IAO onion addresses have been verified. Global federation
connectivity and 24/7 service are not claimed until a second independently
operated IAO node completes a live signed onion challenge and the host passes
continuous operational monitoring. Privileged phone-bound operations remain
governed by the existing device-authority checks.
