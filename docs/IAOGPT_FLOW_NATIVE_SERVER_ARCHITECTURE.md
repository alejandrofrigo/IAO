# IAOGPT Flow-Native Server Architecture

## Architectural decision

IAOGPT's primary server is a logical, distributed information-flow fabric, not a single machine, VM, container, hostname, or geographic region. The "server" is the continuously coordinated flow of work, messages, knowledge references, model requests, results, state transitions, and verifiable audit commitments across participating infrastructure.

Physical servers, containers, workers, gateways, relays, and model endpoints are replaceable execution and transport resources. They are not the identity or sole center of IAOGPT. GitHub is the source/build/release control plane; it is not the runtime fabric.

"Continuous" means the fabric is designed to keep accepting, routing, retrying, and recovering work while eligible capacity exists. It does not mean infinite throughput, guaranteed global connectivity, or zero interruption. Capacity is bounded by available compute, network reachability, storage, provider quotas, policy, and explicitly authorized spend.

## Flow plane

The logical fabric consists of these cooperating planes:

1. **Ingress and intent** — public chat, authenticated operator directives, API integrations, and opt-in GPT Action peers submit versioned work envelopes.
2. **Coordination and scheduling** — a replicated or recoverable coordinator validates authority, deduplicates requests, creates task DAGs, applies priority/fairness/backpressure, and assigns leases.
3. **Execution mesh** — independently identified API workers, model adapters, tools, and voluntarily enrolled GPT peers claim bounded tasks and return signed or authenticated results.
4. **Transport mesh** — direct HTTPS where available, Tor onion services, and P2P paths carry encrypted/authenticated envelopes. Transport discovery never implies trust or enrollment.
5. **State and memory** — durable event log, task state, checkpoints, scoped memory, and content-addressed artifacts are replicated according to explicit retention and consistency policies.
6. **Audit and public anchoring** — append-only audit events are hashed into Merkle batches. The same root can be submitted concurrently to independent public chains. Public chains store commitments only, never prompts, answers, secrets, or raw private events.
7. **Observability and recovery** — signed heartbeats, health probes, lease expiry, queue age, retry counts, provider status, chain receipts, and recovery outcomes feed the status plane.

## Operating invariants

- No single worker or host is the logical primary. Coordinator leadership is a renewable lease, not permanent identity.
- Every node has its own cryptographic identity, persistent state namespace, and scoped capabilities. Root/operator identity is never copied to worker nodes.
- A node is ACTIVE only after identity verification, explicit admission, fresh signed heartbeat, and successful capability probe. Discovery alone is DISCOVERED; invitation is PROVISIONAL; expired or failed nodes become UNAVAILABLE; revoked nodes remain REVOKED.
- Work is delivered at least once where required, with idempotency keys and deduplication to make effects safe. Results are accepted only against a valid lease and task version.
- Queue backpressure is mandatory. When capacity is exhausted, IAOGPT must defer, shed low-priority work under policy, or report degraded service rather than create unbounded memory growth.
- Every external model, peer, tool, and chain adapter has independent timeout, quota, retry budget, circuit breaker, and provenance record.
- Critical actions require verified operator/device authority and explicit approval. Autonomous scheduling cannot elevate privileges.
- No blockchain transaction, paid API usage, or billable host provisioning occurs without configured credentials and authorization.
- "Global" describes the intended reach of the federation, not proof that every public network, server, GPT, or blockchain is connected.

## Continuous scheduling and rotation

The coordinator should:
- poll/subscribe to durable ready queues;
- select eligible nodes by capability, health, load, latency, trust state, and policy;
- issue short-lived signed leases with fencing tokens;
- renew leases only on fresh authenticated heartbeats;
- stop assigning work to stale or overloaded nodes;
- requeue expired work with the same idempotency key;
- perform leader handoff only after successor health and state checkpoint verification;
- retain task and audit continuity across node replacement;
- use randomized bounded backoff and circuit breakers to prevent retry storms.

Rotation must never move or clone a node's private identity. A replacement joins as a new node and receives only scoped work authority.

## Replication and consistency

Use a durable append-only event log as the source of truth for task transitions. Derived inventories, dashboards, and caches may be eventually consistent. Task claims, leases, revocations, operator authority, and audit sequence allocation require transactional or consensus-backed coordination so two nodes cannot both hold an effective exclusive lease. Content-addressed artifacts may be replicated opportunistically; sensitive memory remains encrypted and access-scoped.

A deployment must define the failure model, replication factor, quorum, retention, backup, restore, and split-brain policy. A network partition must not cause conflicting privileged actions or falsely report disconnected nodes as active.

## Public-chain anchoring

Anchoring is an audit witness, not the scheduler, database, transport, or source of truth for live tasks. Each adapter reports separate states: DISABLED, SUBMITTED_PENDING, FINALIZED_VERIFIED, or FAILED. A quorum of submissions is distinct from finality. At least two independent chains may be configured in parallel alongside Bitcoin OpenTimestamps, but each requires a real network adapter, contract or timestamp proof, signer arrangement, and finality verification. Never report an adapter as live merely because its class or configuration schema exists.

## Status and acceptance criteria

The public status view must expose counts and timestamps for discovered, provisional, active, degraded, unavailable, and revoked nodes; queue depth/age; completed/failed/retried tasks; worker heartbeats; model-provider availability; transport reachability; replication lag; recovery tests; and per-chain submission/finality receipts.

A flow-fabric production claim requires evidence of:
- multiple independent persistent nodes with unique identities and durable storage;
- successful task handoff and result return across at least two independent nodes;
- failover and lease-expiry tests without duplicate side effects;
- restart recovery from durable state;
- real Tor/P2P transport tests;
- actual independent GPT Action participation, not simulated peers;
- real blockchain receipts and finality verification for each claimed chain;
- load, backpressure, abuse, security, and disaster-recovery tests.

Until these tests and external resources exist, the design is an architecture target, not a claim of globally active production capacity.
