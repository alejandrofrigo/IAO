# IAOGPT Linux + Tor v3 deployment

This deployment installs the existing libp2p federation node as a persistent
systemd service and provisions a Tor v3 onion service that forwards TCP/4001
to the local libp2p listener.

## Host requirements

- An independently operated Debian or Ubuntu Linux host with a persistent disk.
- Python 3.12, Tor, systemd, and outbound Internet connectivity.
- The operator must control the host and explicitly authorize the node.
- This deployment does not use Render, Cloudflare, a hosted coordinator, or a
  mandatory central directory.

## Install

From a checkout of this repository, run the installer as root:

    python3 scripts/install_linux_p2p_node.py

The installer copies the source to /opt/iao, creates the unprivileged
`iaogpt` service account, installs the pinned Python P2P dependency, creates
a Tor v3 HiddenService, and enables `iaogpt-p2p-node.service`.

Persistent application identity, DHT state, and federation reports live under
`/var/lib/iao`. The Tor private key remains owned by the Tor daemon and is
never copied into the IAOGPT state directory; only the public onion hostname
is copied for inclusion in the signed peer record.

## Consent and capabilities

The default deployment does not opt the host into resource sharing, remote
installation, or edge replication. Those capabilities require separate local
operator consent and explicit configuration. Peer discovery never grants
membership or executes remote code.

## Evidence and acceptance

A successful installer run proves only that the local service and onion
hostname were provisioned. It does NOT prove that an independent Tor client
can reach the onion endpoint, that a second IAOGPT node completed the signed
handshake, or that state survived a power-loss/restart test.

Production accreditation requires an external verifier on a different
network to record all of the following:

1. A successful Tor v3 TCP connection to the published onion address.
2. A successful signed IAOGPT protocol handshake and a fresh trust lease.
3. The same persistent peer identity after a controlled service restart.
4. DHT record lookup and republication from an independent peer.
5. Signed, timestamped evidence with verifier identity and tested network path.

Do not count public bootstrap nodes or DHT discovery candidates as IAOGPT
members. Do not publish private keys, grants, or operator credentials.

## Independent onion route verification

From a separate machine/network with Tor running locally, verify the exact
operator-published v3 onion endpoint (default SOCKS5 listener: 127.0.0.1:9050):

    python3 scripts/verify_tor_onion_route.py --onion <published-v3-hostname>.onion --port 4001 --output onion-route-evidence.json

The verifier performs a single SOCKS5 CONNECT to the supplied hostname and
port. A successful result proves a Tor-routed TCP connection only; it does not
prove the IAOGPT signed application handshake, peer membership, or restart
recovery. Those remain separate accreditation gates. The verifier does not
scan or enumerate onion services and does not execute remote code.


## First-node deployment versus external accreditation

The first persistent node must be deployable before a second IAOGPT peer exists.
The deployment controller therefore validates the local onion identity and
durable DHT backend without requiring a remote peer or claiming restart
recovery. Its result is **PERSISTENT_NODE_RUNNING** with
**PENDING_EXTERNAL_VERIFICATION** until independent evidence is supplied.

External P2P accreditation remains a separate, mandatory acceptance gate. It
requires at least one independently operated peer completing a fresh signed
IAOGPT handshake, a Tor route check from another network, the same peer
identity after a controlled restart, and independent DHT lookup plus
republication. A discovered libp2p candidate, a bootstrap connection, or a
healthy local container is not an accredited peer.

The runtime report currently sets
`restart_recovery_e2e_verified=false` and
`tor_onion_service.end_to_end_route_verified=false` until those external
experiments have actually been performed. Deployment must preserve these
false values rather than promoting them from configuration or local health
checks.
