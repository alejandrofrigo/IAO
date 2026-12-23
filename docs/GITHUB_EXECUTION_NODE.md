# IAOGPT GitHub execution node

## What this adds

The repository is no longer only a coordination point for this workflow: GitHub
Actions can allocate a real Ubuntu execution runner to IAOGPT, check out the
exact repository commit, verify the existing GPT presentation/federation
inventory contracts, execute the test and supervised-runtime recovery suite,
build the API and dedicated-worker images, and publish a run-scoped evidence
artifact.

The node can be invoked manually from **Actions → IAOGPT GitHub Execution
Node → Run workflow**, through a `repository_dispatch` event of type
`iaogpt_node_execute`, or by the six-hour schedule.

## Identity and inventory preservation

The workflow checks (and hashes) the existing presentation contract,
participation bridge, API, Ed25519 identity implementation and GPT Action
participation implementation. It does not regenerate keys, rewrite the
inventory, enroll a peer, or overwrite the persistent state directory. The
evidence artifact records the commit and hashes used for that run.

Private federation keys, enrolled GPT credentials, audit keys, operator
identity and live peer inventory must remain in the configured persistent
runtime/state store. They must never be committed to this repository or copied
into a public Actions artifact.

## Execution boundary — important

This is a **real but ephemeral execution node**. A GitHub-hosted runner exists
only while its Actions job is running and is destroyed afterward. The workflow
executes tests, recovery checks and container builds; it is not a daemon,
does not accept inbound API traffic, and does not provide an always-on worker.
It therefore does not by itself create a public HTTPS API URL, a stable Tor
onion service, or a persistent 24/7 GPT federation node.

A permanent node still needs an always-on host or a voluntarily operated
self-hosted runner with durable storage and controlled ingress. A self-hosted
runner must be installed on infrastructure the operator controls; GitHub
cannot conjure that machine from a repository. The workflow intentionally
does not install a remote runner, expose credentials, or silently provision
billable infrastructure.

## Evidence and acceptance

Each run uploads:

- `github-node-identity-inventory.json`: checked-in component hashes and
  repository commit;
- `github-node-execution-report.json`: per-stage result, runner/run identity,
  timestamp and explicit operational limitations;
- any reports emitted by the runtime qualification.

A successful Actions run proves only that the listed checks passed on that
ephemeral runner and commit. It does not prove public reachability, durable
storage after runner destruction, Tor publication, or acceptance by external
GPT nodes. Those remain separate acceptance gates.
