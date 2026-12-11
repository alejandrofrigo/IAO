# IAOGPT persistent Dark-P2P runner

This package defines a self-hosted GitHub Actions runner for an operator-controlled,
always-on Linux node. It is deployment scaffolding, not an already running machine.

## Network architecture

- Tor client plus Privoxy bridge at 127.0.0.1:8118.
- Runner initiates outbound HTTPS connections through that proxy.
- Tor v3 onion service exposes a read-only health endpoint only.
- GitHub has no official .onion endpoint. GitHub control traffic reaches ordinary
  GitHub HTTPS domains through Tor exits; the onion address is the runner's
  status endpoint, not a decentralized GitHub replacement.
- Dedicated label: iaogpt-dark-p2p.

## Security

Never attach this runner to a public repository or run untrusted fork PR code.
A self-hosted runner can expose host credentials to workflow code. Keep it on a
dedicated unprivileged host, restrict who can dispatch workflows, isolate its
work directory, and rotate registration credentials. Do not store PATs, runner
tokens, onion keys, or signing keys in Git.

The runner only executes workflows explicitly assigned to its label. It does not
execute code from discovered peers.

## Host prerequisites and provisioning

Requires an always-on Linux host with systemd, Tor, Privoxy, Python 3, curl, tar,
and outbound networking. Configure Privoxy to forward through Tor SOCKS, e.g.:

    forward-socks5t / 127.0.0.1:9050 .

Install the GitHub Actions runner under /opt/iaogpt-runner, configure it with the
repository URL and a short-lived registration token from GitHub Settings >
Actions > Runners, and assign labels iaogpt-dark-p2p,tor,onion,p2p. Store secrets
in a root-owned host environment file, never in this repository.

Merge torrc.snippet into the host Tor configuration, install the health endpoint
and systemd units, then enable them. Tor creates the v3 hostname in
/var/lib/tor/iaogpt-runner-health/hostname. Verify that endpoint from a separate
Tor client.

## Acceptance evidence

Do not mark the runner active until all checks are observed:
1. Tor, Privoxy, health endpoint, and runner services active under systemd.
2. GitHub shows the runner online with the expected labels.
3. Onion health endpoint responds from an independent Tor client.
4. Manual qualification workflow runs on this self-hosted runner.
5. After a host restart, it reconnects without re-registration.

GitHub-hosted Actions remain centralized. This runner is only truly self-hosted
after an actual host is provisioned and the acceptance checks pass.
