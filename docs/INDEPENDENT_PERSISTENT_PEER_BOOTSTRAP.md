# Independent persistent peer bootstrap

## Objective

Provide a provider-independent way for separate operators to run durable IAOGPT libp2p peers. This is a peer runtime distribution and onboarding path, not a deployment to machines that the repository does not control.

## What changed

- The standalone `iaogpt-edge-node` creates an Ed25519 identity seed locally on first start and persists it as `identity.seed` in the operator's durable state directory. Subsequent starts reuse it. A malformed identity file fails closed instead of silently rotating the peer ID.
- The operator no longer has to inject `IAO_NODE_IDENTITY_SEED_HEX` from a centralized secret store. It remains supported only as an optional first-run identity import.
- The standalone `server-node` build has a bounded 10 GiB maximum storage offer. Mobile builds retain the conservative 500,000-byte device ceiling. The operator still explicitly chooses a lower quota and explicitly opts in.
- A cross-platform build workflow produces Linux x86_64, macOS Apple Silicon, and Windows x86_64 binaries. The workflow builds artifacts only; it does not deploy them or treat its runner as a peer.
- `peer-node/` contains an operator configuration example and an optional systemd unit. macOS and Windows can run the same native binary as an operator-managed long-running process.

## Removing the SSH deployment dependency

This standalone peer path does not read or require `DEPLOY_HOST`, `DEPLOY_USER`, `DEPLOY_KEY`, `DEPLOY_KNOWN_HOSTS`, or `STATE_VOLUME`. Each operator installs the binary and selects a durable local state directory. The SSH deployment workflow may remain an optional administration path for an operator-owned host; it is not part of the sovereign peer protocol.

## Independent discovery and reachability

Kademlia discovery is distributed, but an isolated node still needs at least one initial address or local discovery event. Two initial operators exchange their public multiaddresses directly; once connected, Identify and DHT peer routing can expand their routing tables. Bootstrap addresses are untrusted, replaceable hints, not trust roots. See the libp2p DHT model: https://libp2p.io/docs/kademlia-dht/

For a directly reachable DHT server peer, the operator must allow inbound TCP and UDP/QUIC on port 4001 and, where applicable, forward those ports through their router. A node behind restrictive NAT may operate as a client or choose an independently operated relay; no particular relay or cloud provider is required. A reverse-proxy-only HTTP tunnel is not equivalent to direct libp2p TCP/QUIC reachability.

## Durable storage and trust

The node stores only ciphertext and signed manifests. Storage remains disabled until the operator sets `IAO_EDGE_STORAGE_CONSENT=true`, selects a quota, and pins the exact manifest publisher public key. The default example leaves storage disabled. The standalone server quota ceiling is 10 GiB; this is a policy limit, not a promise that the host has that much free disk.

The identity seed, DHT record store, peer cache, and replica files must all remain under the durable state directory. Operators should back up the state directory securely and protect the identity seed. A disk image or container layer that is deleted on restart does not qualify as durable storage.

## What this does not claim

This change does not provision two physical machines, create separate operators, open routers/firewalls, guarantee public IP reachability, or create a worldwide mesh. It cannot manufacture hardware, disk, bandwidth, or consent. No real two-operator availability claim is made until two operators independently run the daemon and publish signed reachability/continuity evidence.

## Qualification acceptance

1. Two separately controlled machines run the same supported standalone peer build and retain their identity seeds across restarts.
2. Both have independent durable state directories and explicit network consent. At least the storage operator explicitly opts into storage.
3. They connect over authenticated libp2p Noise using direct public multiaddresses, with no mandatory hosted relay or coordinator.
4. The storage operator's signed consent and quota are verified.
5. An encrypted shard is stored and its signed receipt is checked.
6. The storage peer restarts with the same identity and the same disk state.
7. The source is taken offline and a third process retrieves the exact ciphertext from the restarted peer; the owner verifies recovered plaintext.
8. Each operator signs a separate attestation. CI, local loopback tests, or a successful binary build alone do not satisfy this test.

## Existing cycles

The new build workflow runs only on relevant source changes or manual dispatch. It does not modify any existing scheduled workflow, trigger, concurrency group, cancellation policy, or persistent daemon interval.
