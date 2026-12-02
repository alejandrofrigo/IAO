# IAO production stack: API, Tor v3 onion service, and dedicated worker

This stack supplies a runnable host topology. The API and Tor daemon share a network namespace, so the existing federation transport uses loopback SOCKS5 at 127.0.0.1:9050. Tor maps hidden-service port 80 to API port 8080. API and worker share the same durable state volume. The worker is deliberately profile-gated so it is not started before operator-root and primary-phone enrollment.

## Host prerequisites

Use a dedicated Linux Docker Engine host with Docker Compose v2 and outbound Internet access. Create protected host files (never commit them): `/etc/iao/api.env`, `/etc/iao/worker.env`, and `/etc/iao/llm-providers.json`. Both env files must contain identical `OMEGA_TOKEN_KEY` and `AUDIT_HMAC_KEY` values (each at least 32 characters), production settings from `PERSISTENT_WORKER_DEPLOYMENT.md`, and a real `GEMINI_API_KEY`. Keep secret files mode 0600. The provider file must define Gemini with `key_env` set to `GEMINI_API_KEY`.

## Start API and Tor

From the repository root:

```sh
docker compose -f compose.production.yaml build
docker compose -f compose.production.yaml up -d api tor
docker compose -f compose.production.yaml ps
```

The API binds host loopback only at 127.0.0.1:8080. Configure a separately managed authenticated HTTPS ingress if the public Pages chat needs HTTPS access. The onion service does not require an inbound firewall port.

Read the generated v3 address and verify local services:

```sh
docker compose -f compose.production.yaml exec tor cat /var/lib/tor/iao/hostname
docker compose -f compose.production.yaml exec tor python3 -c "import socket; s=socket.create_connection(('127.0.0.1',9050),5); s.close(); print('TOR_SOCKS_LISTENING')"
curl --fail http://127.0.0.1:8080/health/live
```

A generated onion address is not proof of external reachability. From a separate Tor-enabled host, request `http://<onion-hostname>/fed/v1/identity` and validate the signed identity document.

## Complete trust bootstrap before worker start

Complete the audited operator-root and primary-phone enrollment using the signed bootstrap flow. `/health/live` alone is not readiness: require `/health/ready` to return 200 and verify the active root, primary-device binding, identity rollback anchor, and audit chain. Remove the one-time bootstrap code and expiry from the protected API env file after successful enrollment, then recreate the API:

```sh
docker compose -f compose.production.yaml up -d --force-recreate api
```

Only then start the dedicated worker:

```sh
docker compose -f compose.production.yaml --profile worker up -d worker
```

The API and worker mount the same `iao-state` volume at `/var/lib/iao`. The worker gets `OMEGA_STATE_DIR=/var/lib/iao`; the API gets `IAO_STATE_DIR=/var/lib/iao`. Verify worker heartbeat and queue state through authenticated operational diagnostics. Submit a signed queued chat request from the enrolled phone, poll its task ID to a terminal state, and verify audit evidence identifies the real Gemini provider. A healthy container or mocked test is not a live model proof.

## Publish the onion identity and verify federation

After obtaining the generated hostname, add these exact values to the protected API environment file and recreate the API:

```dotenv
IAO_FEDERATION_PUBLIC_PEERING=true
IAO_FEDERATION_PUBLIC_ORIGIN=http://<56-character-v3-id>.onion
```

Verify `/fed/v1/publication` returns the signed publication and that a second independently operated node retrieves it over Tor. Complete bilateral signed challenge/response, explicit capability approval, signed messages in both directions, revocation, restart, and post-restart denial before claiming federation success.

## Persistence and security

Back up both `iao-state` (identity, queue, audit and trust records) and `iao-tor-state` (private onion keys) securely. Test controlled API/worker restarts and confirm identity, trust ledger, queue, audit chain, and onion hostname remain unchanged. The Tor container shares the API network namespace intentionally; SOCKS5 is loopback-only and is not published as a host port. The worker is opt-in via the `worker` Compose profile to enforce bootstrap ordering.

This stack is deployment code, not proof of deployment. Live acceptance still requires an authorized host, real secret injection, phone bootstrap, a reachable onion endpoint, a successful Gemini request, and an independently operated second IAO node.


## Deployment authority and Cloudflare independence

The production runtime described here is the IAO node itself: Docker Compose starts the API, Tor v3 hidden service, and persistent worker on an independently operated Linux host. Cloudflare Workers Builds is not used to build, publish, route, or supervise this node and is not an acceptance criterion for this deployment path. A failed Cloudflare GitHub App check must remain visible as a failed external integration check; it must not be relabeled as a successful IAO node test or used as a substitute for the checks below.

Repository CI remains required for source, container, Compose, API-contract, and worker fail-closed qualification. Those checks establish build/configuration quality only. They do not establish that a host is deployed, that a Gemini request succeeded, or that a second peer completed federation. The IAO node's own live acceptance evidence is authoritative for those runtime claims.

The static public chat frontend is a separate delivery concern. It may be served from GitHub Pages or another static host; its existence does not make Cloudflare Workers a dependency of the API/worker/Tor runtime. Browser access to an onion-only API requires a Tor-capable client or a separately secured bridge; do not expose the private API by weakening its loopback binding.
