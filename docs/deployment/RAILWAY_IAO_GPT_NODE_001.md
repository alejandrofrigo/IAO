# Railway deployment plan — IAO-GPT Node 001

## Purpose and acceptance boundary

Deploy a persistent, independently addressable IAO federation node on Railway under the service identity `iao-gpt-node-001`. The service label does not make this ChatGPT conversation or the hosted ChatGPT model a continuously running process. It hosts an IAO runtime that can exchange signed federation messages while this conversation is closed.

This plan is deliberately fail-closed. A Railway service being marked Active is not proof of federation membership. The node is accepted only after the live acceptance probe reports `INDEPENDENT_P2P_CONFIRMED`, with:
- persistent Ed25519 identity across redeployments;
- a live Tor v3 onion publication;
- Tor SOCKS connectivity from the API;
- Kubo RPC and at least one live IPFS swarm peer;
- at least one independently operated IAO onion peer completing a fresh signed challenge;
- a separate, explicit operator approval before any trust contract or capability is granted.

Identity verification alone must never auto-enroll a peer, grant capabilities, expose private data, or enable remote code execution.

## Repository baseline audited

The P2P/Tor implementation is in PR #25, branch `codex/open-p2p-tor-onion-runtime-20261129`.

The current Compose topology depends on all of the following:
- API, Tor and Kubo sharing the API container's network namespace;
- Tor SOCKS bound to `127.0.0.1:9050`;
- Tor onion forwarding to `127.0.0.1:8080`;
- Kubo RPC and gateway bound to loopback;
- an onion-hostname handoff volume mounted read-only into the API.

Railway deploys each service as a separate container. Its private network provides encrypted service-to-service connectivity, but it does not reproduce Docker Compose `network_mode: service:iao`. Therefore the current Compose file must not be imported and treated as production-ready without adapting the Tor and Kubo listeners and the API's discovery configuration.

The root `Dockerfile` builds the API only; it does not install or start Tor or Kubo. The current `config/network-discovery.production.json` points Kubo RPC to loopback, which will not reach a separate Railway service. The Tor config also forwards to loopback, which will not reach a separate API service.

The production API deliberately keeps private operator/chat routes fail-closed because production OIDC is not implemented. The public read-only federation plane can be qualified independently; this deployment must not claim private chat/control production readiness.

## Intended Railway topology

Create a dedicated Railway project/environment for this node. Do not attach it to an existing production API or reuse its state volume.

| Railway service | Source/build | Persistent storage | Network exposure |
|---|---|---|---|
| `iao-gpt-node-001-api` | IAO repository, dedicated Railway deployment Dockerfile/config | `/var/lib/iao` | Private service networking; expose only required health/federation endpoints after review |
| `iao-gpt-node-001-tor` | `deploy/tor/Dockerfile`, adapted Tor config | Tor data/hidden-service key volume | Private SOCKS endpoint only; onion service forwards to API private DNS |
| `iao-gpt-node-001-ipfs` | `deploy/ipfs/Dockerfile`, adapted Kubo config | Kubo data volume | Private RPC only; public swarm ports only if Railway's supported TCP/UDP networking is verified |

Use Railway private DNS between services. The API must use the Tor service's private hostname for SOCKS and the Kubo service's private hostname for RPC. Tor must forward its onion service to the API's private hostname and port. Do not expose Tor SOCKS or Kubo RPC publicly.

## Required implementation changes before deployment

1. Add a Railway-specific Tor configuration that binds SOCKS only to the private interface and forwards onion port 80 to the API's private DNS name. Do not use loopback assumptions from Compose.
2. Add a Railway-specific Kubo initialization configuration that binds RPC only to the private interface, retains `Gateway.NoFetch=true`, and does not expose the gateway.
3. Add a Railway discovery configuration with Kubo RPC set to the Kubo private DNS name. Keep onion feeds empty until a real, independently operated IAO peer is verified.
4. Provide a safe public-hostname handoff from Tor to the API. The API may receive only the public onion hostname/origin; never copy the Tor hidden-service private key into the API service.
5. Configure the API's `IAO_TOR_SOCKS_HOST`, `IAO_TOR_SOCKS_PORT`, `IAO_FEDERATION_PUBLIC_ORIGIN`, and discovery-config path. Store all secrets as Railway variables, not in Git.
6. Mount a persistent volume at `/var/lib/iao` so the Ed25519 identity and federation audit state survive deployments. Mount separate persistent volumes for Tor hidden-service state and Kubo repository state.
7. Add startup/readiness checks that distinguish API liveness from Tor bootstrap, Kubo readiness, and actual federation reachability. Railway's deployment healthcheck is not continuous monitoring.
8. Add a deployment acceptance job that runs `python scripts/iao_network_acceptance.py` inside the API service after all three services are healthy.
9. Keep private operator/chat endpoints blocked until OIDC is implemented and independently accepted.

## Required Railway variables

Set these in the relevant service only. Values containing secrets must be generated/stored in Railway, never committed to Git or pasted into ChatGPT.

API service:
- `APP_ENV=production`
- `IAO_STATE_DIR=/var/lib/iao`
- `IAO_NETWORK_DISCOVERY_CONFIG=/app/config/network-discovery.railway.json`
- `IAO_TOR_SOCKS_HOST=<private DNS name of Tor service>`
- `IAO_TOR_SOCKS_PORT=9050`
- `IAO_FEDERATION_PUBLIC_PEERING=true`
- `IAO_FEDERATION_PUBLIC_ORIGIN=http://<verified Tor v3 hostname>.onion`
- `AUDIT_HMAC_KEY=<secret generated in Railway>`
- `IAO_CORS_ORIGINS=<exact public IAO web origin, if needed by this service>`

Do not set `IAO_FEDERATION_PUBLIC_ORIGIN` until the Tor service has generated a valid v3 hostname and the onion service is actually reachable. Do not enable any private operator/chat route through a local HMAC substitute.

## Rollout and live acceptance

1. Create the three services in a new Railway environment and configure their private DNS, variables, and volumes.
2. Deploy Tor and Kubo, then verify Tor bootstrap and Kubo RPC/swarm independently.
3. Deploy the API and verify `/health/live`, `/.well-known/iao-federation.json`, `/fed/v1/identity`, and `/fed/v1/status`.
4. Confirm that the Ed25519 node ID remains unchanged after a controlled redeploy with volumes attached.
5. Add an independently operated IAO onion peer only after its operator publishes a signed, consented publication and provides the exact feed URL through an authenticated channel.
6. Run `python scripts/iao_network_acceptance.py`. Require `INDEPENDENT_P2P_CONFIRMED` and a nonzero `independent_iao_peers_verified`.
7. Record deployment IDs, health results, node ID, onion hostname, Kubo peer count, challenge timestamp, and audit evidence. Do not publish private keys, secret values, or internal addresses.

## Current external prerequisites / blockers

- A Railway project and an authorized Railway connection with service-creation/deployment capability are required. GitHub access alone does not grant Railway control-plane access.
- This ChatGPT session currently has no live Railway operation tool, so it cannot create Railway services, attach volumes, configure variables, or deploy.
- No independently operated IAO onion seed address is currently verified. Without one, this node can publish its identity but cannot prove multi-node IAO federation.
- Production OIDC remains unimplemented; private chat and privileged control must remain closed.
- Railway TCP/UDP support for the IPFS swarm ports must be confirmed in the target plan/environment before claiming open libp2p swarm reachability.

## No-success-claim rule

Do not describe this node as created, running, connected, enrolled, or part of the IAO network until Railway deployment records and the live acceptance output prove those exact states. A generated onion hostname, a green deployment badge, or IPFS peers alone are insufficient.
