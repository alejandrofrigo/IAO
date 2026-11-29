# IAO single-host production runtime

This deployment path is independent of Vercel. Vercel is not a runtime,
compute, storage, or networking dependency for IAO and is not part of the
production acceptance path. See [hosting independence](hosting-independence.md)
for the supported infrastructure boundary.

This is the reproducible, persistent single-host deployment target for the
current SQLite-backed runtime. It is intentionally a **single API instance**:
do not scale replicas or place the SQLite state volume on a network filesystem.
A future multi-host deployment requires a transactional shared database and
a reviewed migration; this Compose file does not provide that.

## Host requirements

- A maintained Linux server with Docker Engine and the Docker Compose v2 plugin.
- Persistent local storage with enough capacity for `/var/lib/iao`.
- A DNS name and an HTTPS reverse proxy managed by the host operator.
- Firewall access restricted to the reverse proxy; the API itself binds only
  to host loopback on port 8080.
- Operator-managed backups of the named `iao-state` volume.

## Configure and start

Provision the production values through the host's secret manager. Never commit
them or paste secrets into chat, GitHub issues, or build logs. The session key
must be generated independently from the audit key; both must contain at least
32 random bytes. The OIDC issuer and client ID must come from the selected
identity provider. The callback must exactly match the provider registration;
the return URI must be the exact public-chat page that holds the enrolled
root/device keys in same-origin IndexedDB.

Required environment names:

- `IAO_SESSION_SIGNING_KEY`
- `AUDIT_HMAC_KEY`
- `IAO_OIDC_ISSUER`
- `IAO_OIDC_CLIENT_ID`
- `IAO_OIDC_REDIRECT_URI`
- `IAO_OIDC_RETURN_URI`
- `IAO_CORS_ORIGINS`

For the first enrollment only, inject `IAO_OPERATOR_BOOTSTRAP_CODE`,
`IAO_OPERATOR_BOOTSTRAP_EXPIRES_AT`, and `IAO_DEVICE_ENROLLMENT_CODE` through
the secret manager. These values are passed to the API container so the
existing root/device bootstrap routes can consume them. Remove/rotate the
one-time values immediately after enrollment; never store them in Git.
Optional `IAO_OIDC_ALLOWED_ENDPOINT_HOSTS` is a comma-separated allowlist for
provider authorization/token/JWKS hosts beyond the issuer host. Do not add
provider client secrets: this integration uses a public PKCE client.

After injecting these values into the host environment (or secret manager
integration), validate and start the stack:

```sh
docker compose -f compose.production.yaml config --quiet
docker compose -f compose.production.yaml up -d --build
```

Configure the host reverse proxy to forward HTTPS traffic to
`http://127.0.0.1:8080`. Keep the backend port private. The browser origin in
`IAO_CORS_ORIGINS` must exactly match the deployed public chat origin.

## Verify

```sh
curl --fail http://127.0.0.1:8080/health/live
curl --include http://127.0.0.1:8080/health/ready
docker compose -f compose.production.yaml ps
docker compose -f compose.production.yaml logs --tail=100 iao
```

A live response only proves that the HTTP process answers. Readiness may report
`degraded`; that is not a production acceptance pass. Configured model providers
must complete a real upstream request, and independent federation peers must
complete cryptographic handshakes before those capabilities can be called
operational.

## Persistence and scaling boundary

The named volume preserves local state across container replacement on this
host. It does not protect against host or disk loss. Back up the volume and
secrets separately, encrypt backups, and test restoration. Keep exactly one
application replica while the runtime uses SQLite. Do not use a generic object
store mount as a substitute for a transactional database.

## Explicitly not claimed

This package does not provision a server, domain, TLS proxy, cloud account,
secrets, Tor daemon, IPFS daemon, external federation peers, or paid LLM
provider. It does not establish global P2P connectivity or prove 24/7 service.
Tor/IPFS and independent peer connectivity still require runtime integration
and live verification. Privileged phone-bound operations remain governed by
the existing device-authority checks.
