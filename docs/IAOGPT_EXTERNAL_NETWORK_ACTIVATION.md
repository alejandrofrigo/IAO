# IAOGPT external-network activation and deployment runbook

Status: preparation contract; this document does not claim that any external runtime is deployed.

## 1. Activation model

Deploy components in independently verifiable stages. A successful image build, GitHub Pages publication, workflow run, DNS record, or reachable HTTP endpoint is not proof of a live federated deployment.

1. **Artifact qualification** — build the API, worker, Tor, peer-Tor and P2P runtime images from one immutable Git commit. Record image digests; do not deploy `latest`.
2. **Single-runtime smoke test** — start one API/runtime with durable state, verify liveness and restart recovery, then verify the federation identity endpoint.
3. **Public ingress** — expose the API only through an explicitly configured TLS reverse proxy or equivalent ingress. The production Compose API binding is loopback-only by default; do not expose port 8080 directly to the Internet.
4. **Peer participation** — expose the configured libp2p transport port and/or Tor onion endpoint. A discovery result is not admission. Require a peer's own cryptographically valid, bounded, expiring consent and authenticated handshake.
5. **Replication qualification** — enable outbound storage offers only after an operator has explicitly configured a positive storage offer and quota. Verify signed remote receipts and recovery after source loss. A local write is not remote replication.
6. **Federated promotion** — promote high-risk changes only after verifiable federated quorum and the activation supervisor's health/rollback checks.

## 2. Component map

| Component | Purpose | Activation condition |
|---|---|---|
| API / FastAPI runtime | Public application and health endpoints | Durable state, production authentication, TLS ingress |
| Autonomous kernel | Task recovery, worker watchdog and evolution-loop supervision | Persistent state path; runtime starts the kernel |
| Worker / five-motor supervisor | Background tasks and operational subsystems | Enrolled identity and shared durable state |
| Tor sidecar | Outbound/onion transport | Persistent Tor state and healthy SOCKS endpoint |
| Independent peer-Tor | Separate Tor identity for P2P peer | Persistent peer-Tor state |
| libp2p P2P node | Discovery, signed handshakes and federation messages | Explicit peer consent; reachable transport |
| Self-evolution runtime | Observe, stage repair, qualify, request promotion | Isolated qualification; trusted peer keys; quorum for protected promotion |
| Activation supervisor | Verify release activation, health and rollback | Valid signed activation request and persistent runtime |

The API and peer are separate roles. The P2P peer must not become a permanent coordinator or authority. Every participating peer remains free to disconnect or decline resource sharing.

## 3. Required external-runtime prerequisites

Before starting a public runtime, confirm all of the following:

- [ ] Immutable image tag or digest corresponds to the exact qualified commit.
- [ ] Durable state volumes exist and survive container/process replacement.
- [ ] Persistent identity, audit, federation, Tor and recovery state are backed up and permission-restricted.
- [ ] Production authentication and strong secrets are provisioned out-of-band; no secret is committed to Git.
- [ ] TLS terminates at a trusted ingress; API port 8080 remains private/loopback unless a reviewed network policy explicitly changes it.
- [ ] Public peer transport and onion endpoint are reachable from an independent network.
- [ ] `/health/live` and `/fed/v1/identity` return expected responses.
- [ ] Public federation publication is opt-in and advertises only the configured public origin.
- [ ] Peer admission verifies signatures, nonce-bound identity and explicit consent.
- [ ] Storage sharing remains disabled unless a positive, bounded offer and lease are explicitly configured.
- [ ] Logs and evidence distinguish discovery, authenticated connection, consent, admission, remote receipt and recovery.
- [ ] Restart the process in a controlled test and verify state continuity before production exposure.

## 4. Existing Compose safety defaults

The current `compose.production.yaml` has deliberate gates:

- API binds to `127.0.0.1:8080`; place a TLS reverse proxy in front rather than publishing the raw API.
- P2P node publishes port `4001`; firewall and transport configuration must match the selected libp2p deployment.
- Persistent Docker volumes are declared external; deployment must create and verify them before Compose starts.
- Peer storage offer defaults to `0` bytes; discovery does not authorize storage consumption.
- Public peer publication is disabled unless `IAO_FEDERATION_PUBLIC_PEERING=true` and a valid HTTPS `IAO_FEDERATION_PUBLIC_ORIGIN` are explicitly set.
- Self-evolution promotion uses a peer quorum setting; quorum must represent independent, consented operators, not merely multiple peer IDs controlled by one operator.

Do not copy example secrets into production. Do not enable the optional local-model or edge-publisher profiles without separate resource, privacy and cost review.

## 5. Qualification and evidence

For each candidate release, retain:

- source commit SHA and workflow run URLs;
- container image digests and software/dependency manifests;
- Compose/configuration validation output;
- health checks before and after restart;
- peer IDs, operator-control attestations and consent signatures (without publishing private keys);
- authenticated bilateral handshake evidence;
- remote durable receipt hashes and source-loss recovery evidence;
- activation decision, runtime health observation and rollback result.

Use these distinct states; never collapse them into a single "connected" or "deployed" claim:

`DISCOVERED` → `AUTHENTICATED` → `CONSENTED` → `ADMITTED` → `REPLICATED` → `RECOVERY_VERIFIED`.

A missing state remains `NOT_ATTESTED` or `BLOCKED`, not PASS.

## 6. What this repository cannot activate by itself

A repository change cannot create an independently operated Internet host, assign a public IP/domain, open a third-party firewall, provision a persistent volume, create production credentials, or manufacture another operator's consent. These require the relevant infrastructure owner and explicit configuration. No paid service is created by this runbook.

GitHub Actions runners are temporary CI workers. Their successful execution does not establish a 24/7 runtime or a decentralized mesh independent of GitHub. Container deployment is one portable execution option, not a mandatory Linux-only architecture.

## 7. Release gate

A release is eligible for external activation only when:

1. the exact commit's required CI checks pass;
2. all production images build and are pinned by digest;
3. the persistent single-runtime restart test passes;
4. public ingress and P2P reachability are tested from outside the deployment network;
5. peer admission and independent-operator consent are cryptographically verified;
6. remote replication and source-loss recovery are proven before claiming federation durability;
7. the activation supervisor records successful health verification and rollback readiness.

Until these proofs exist, report the deployment as **prepared / not externally activated**.
