# IAOGPT GitHub discovery node

This directory's public counterpart is `web/iaogpt-node.json`. GitHub Pages publishes
that descriptor over HTTPS at:

`https://alejandrofrigo.github.io/IAO/iaogpt-node.json`

## What this node is

It is a **GitHub-hosted discovery and identity descriptor**, backed by the IAO
repository and Pages deployment. It publishes the IAOGPT project identity,
frontend URL, GPT Action contract, transport fields and independently verifiable
readiness claims.

It is not an API server. GitHub Pages serves static files and cannot run the
FastAPI application, a persistent worker, a Tor daemon, or a libp2p peer.

## Deliberately unclaimed capabilities

The manifest leaves the API URL and onion address null until an actual runtime
has generated and verified them. It reports no external GPT acceptance and no
independent GPT peers. A GitHub Pages URL must never be substituted for the API
origin in the GPT Action OpenAPI document.

## Path to a real network node

1. Keep this descriptor as the public discovery record.
2. Deploy the existing API and dedicated worker on an always-on execution host
   with persistent storage and injected production secrets.
3. Run Tor as a supervised service with persistent onion-service keys; publish
   the resulting v3 hostname only after a remote Tor reachability probe succeeds.
4. Run libp2p discovery and signed handshake tests against independently
   operated peers. Keep candidates provisional until proof-of-possession passes.
5. Configure GPT Actions with the verified public HTTPS API origin. GPT Actions
   require an HTTPS API endpoint; a Tor onion address alone is not a replacement
   for a publicly trusted HTTPS origin.
6. Update this manifest only from deployment evidence. Readiness requires
   `/health/ready` to pass and the dedicated worker, persistent state, audit,
   identity and independent GPT participation gates to be healthy.

## GitHub Actions is not a 24/7 host

GitHub-hosted Actions runners are temporary CI workers. A workflow can build,
test and qualify the node, but it cannot truthfully be represented as a
permanent backend or as a continuously available onion service. This repo does
not create a long-running GitHub-hosted server.
