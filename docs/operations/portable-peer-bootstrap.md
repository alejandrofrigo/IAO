# Portable first-peer bootstrap

IAOGPT's persistent peer is an independently operated process, not a GitHub
Actions job. This bootstrap helper makes the local prerequisites explicit and
can launch the existing libp2p federation daemon on a compatible Python 3.12+
environment. It does not require Docker, Linux, a hosted API, Cloudflare,
Render, or a central federation registry.

## 1. Prepare the runtime

Install the repository's pinned P2P dependencies in the operator's chosen
Python environment (the project extra is `.[p2p]`). Keep the environment and
the state directory under the operator's control. Each independent operator
must retain a unique private identity and must not copy another peer's state.

## 2. Check local readiness

```sh
python tools/iao_peer_runtime.py --state-dir ~/.local/share/iaogpt --port 4001
```

The preflight checks Python version, required modules, persistent state
write/read, and local port availability. A READY result means only that local
prerequisites passed. It does not prove inbound Internet reachability, DHT
membership, a bilateral admission, or permanent uptime.

## 3. Start an independent peer

```sh
python tools/iao_peer_runtime.py --run --consent --state-dir ~/.local/share/iaogpt --port 4001
```

The explicit `--consent` is the local operator's opt-in to base IAOGPT
federation admission. The daemon then continuously performs bounded DHT
discovery, signed interoperability preflight, bilateral Ed25519 admission,
application messaging, and consent-scoped replication/recovery where both
peers support and enable those capabilities. Storage contribution remains
zero bytes unless the operator separately configures a positive offer.

The process must remain running and its state directory must remain persistent
for this peer identity to be available across cycles and restarts. Configure
the operator's own router/firewall if inbound TCP 4001 is needed; the preflight
does not attempt to alter network security settings.

## Evidence boundary

A running local daemon, successful preflight, public DHT observation, or
transport connection is not proof of federation membership. Count a member
only after both independent peers complete and persist the signed bilateral
admission receipt. Count replication only after a remote durable receipt and
source-loss recovery proof. GitHub Actions remains useful for tests and
evidence, but its ephemeral runners are not the permanent mesh.
