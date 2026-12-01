# IAO open P2P and Tor v3 federation runtime

## What the production stack starts

The production Compose stack now includes three cooperating processes:

- **IAO API**: exposes the read-only federation protocol and the local public chat API.
- **Tor v3 onion service**: runs in the API network namespace. Its SOCKS5 listener is bound only to `127.0.0.1:9050`; its v3 onion service forwards port 80 to the API on `127.0.0.1:8080`.
- **Kubo/IPFS**: runs in the same private network namespace. Its API is available only on the local namespace at `127.0.0.1:5001`; its gateway is not published. The IPFS swarm uses TCP and UDP port 4001.

Tor's private hidden-service key remains in the persistent `tor-state` volume. A separate `onion-published` volume contains only the public hostname copied with mode 0444; the API never receives the hidden-service private key. Kubo's repository and peer identity persist in `ipfs-data`.

The Python package in the API image installs both the libp2p and PySocks extras. The production discovery configuration activates the local IPFS swarm inventory and outbound libp2p Kademlia discovery. Discovered IPFS/libp2p peers remain inventory records; they are not automatically treated as IAO federation nodes.

## Start and inspect

Run on the Linux production host with Docker Engine and Compose v2:

```sh
docker compose -f compose.production.yaml config --quiet
docker compose -f compose.production.yaml up -d --build
docker compose -f compose.production.yaml ps
docker compose -f compose.production.yaml logs --tail=100 tor ipfs iao
```

Read the public onion hostname (this is not a secret):

```sh
docker compose -f compose.production.yaml exec iao cat /run/iao-onion/hostname
```

Check that the Tor SOCKS listener is local and that Kubo has peers:

```sh
docker compose -f compose.production.yaml exec tor python3 -c "import socket; s=socket.create_connection(('127.0.0.1',9050),timeout=5); s.close(); print('Tor SOCKS reachable')"
docker compose -f compose.production.yaml exec ipfs ipfs swarm peers
```

Check the signed IAO publication through the local API:

```sh
curl --fail http://127.0.0.1:8080/.well-known/iao-federation.json
curl --fail http://127.0.0.1:8080/fed/v1/status
```

The aggregate `/fed/v1/status` endpoint reports only counts, worker liveness,
onion publication state, and the separation between verified identity and
operator-approved trust. It does not reveal peer addresses or secrets.

The onion service serves the same publication path at:

```text
http://<the-56-character-v3-hostname>.onion/.well-known/iao-federation.json
```

Do not publish the SOCKS port 9050, IPFS API port 5001, or gateway port 8181. The Compose stack deliberately does not map them to the host.

## Run the live acceptance probe

After the containers are running, execute the probe inside the API container:

```sh
docker compose -f compose.production.yaml exec iao python scripts/iao_network_acceptance.py
```

It checks the live SOCKS listener, local signed onion publication, private Kubo API and swarm peer count, and every configured remote onion feed. For each independent feed it fetches the signed publication through Tor, sends a fresh nonce challenge, and verifies the remote Ed25519 signature. Exit code 0 means at least one independent IAO onion peer passed; exit code 2 means the network is still only partially demonstrated. The report deliberately distinguishes IPFS transport peers from IAO federation peers.

## Discover other IAO onion nodes

Add known, independently operated IAO v3 onion publication URLs to
`config/network-discovery.production.json` under `tor_onion_feeds`. For example:

```json
{
  "tor_onion_feeds": [
    "http://<56-character-v3-hostname>.onion/.well-known/iao-federation.json"
  ]
}
```

The file is mounted read-only into the API container. Edit it on the host, then recreate the API container so the discovery worker reloads its configuration:

```sh
docker compose -f compose.production.yaml up -d --force-recreate iao tor ipfs
```

A direct onion publication is accepted only if its Ed25519 signature is valid, it binds the advertised node ID to its public key and endpoint, it explicitly sets `consent: true`, and its lease is current. IAO then sends a fresh nonce-bound challenge over Tor and verifies the response signature against that published key.

Successful challenge verification records **IDENTITY_VERIFIED_UNENROLLED**. The discovery worker runs every five minutes and a reachability proof expires after ten minutes, so connectivity is periodically re-challenged rather than remembered forever. This confirms that an independent onion service is reachable and controls the advertised IAO key. It does **not** enroll that peer, grant inbound capabilities, expose private data, or authorize remote code execution. Those actions remain separately governed by local approval and the federation trust policy. Public HTTPS candidates remain blocked until connection-bound mTLS attestation is available.

## How to interpret the network

- **IPFS swarm peer count** means Kubo has transport peers. It does not mean those peers run IAO.
- **libp2p DHT discoveries** mean public libp2p peer records were found. They are not IAO identities.
- **Onion publication discovered** means a signed IAO publication was fetched through Tor.
- **Onion identity verified** means the fresh Ed25519 challenge succeeded over the v3 onion service.
- **Enrolled/trusted peer** is a separate state and is not granted automatically by discovery or challenge verification.

The production configuration starts with an empty `tor_onion_feeds` list because no independent IAO onion seed addresses have been verified or supplied. The local onion service can publish itself, but that alone cannot manufacture remote IAO nodes. To establish a real multi-node federation, at least one independently operated IAO node must publish its v3 onion address and be added as a seed on the other node.

## Authentication and availability boundary

The public read-only federation plane is started independently of operator chat authentication. The production API still keeps private chat/operator routes fail-closed until its OIDC production-authentication gate is configured and accepted. Making the onion service reachable does not bypass that gate.

This is a deployable P2P/Tor topology and an implemented onion identity-verification path, not proof that a production host has been provisioned or that an external peer is currently connected. A live acceptance requires the Tor daemon to bootstrap, Kubo to join the swarm, and a second independently operated IAO node to complete the onion challenge. Keep the host, persistent volumes, backups, and supervisor under continuous operational monitoring; Compose restart policies alone do not prove 24/7 availability.
