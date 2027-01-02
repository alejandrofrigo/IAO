# IAOGPT native P2P + Tor deployment (Render-independent)

This topology runs on an operator-controlled Linux host. It does not require
Render, Cloudflare, or a hosted application platform.

## Network layout

- Tor v3 onion service maps HTTP 80 to the loopback API at 127.0.0.1:8080.
- The onion service maps TCP 4001 to the libp2p TCP listener at
  127.0.0.1:4001 and onion port 8081 to the node health listener at
  127.0.0.1:8081. The API and node health listeners therefore never compete
  for the same local port. QUIC/UDP is deliberately loopback-only because Tor onion
  services carry TCP, not UDP.
- Outbound onion peers are reached through Tor SOCKS5. The bundled
  `tor_peer_tunnel.py` opens a loopback TCP port per pinned onion/PeerID pair,
  performs SOCKS5 CONNECT using the onion hostname as ATYP=DOMAINNAME (Tor does
  remote resolution), and forwards the byte stream to libp2p. The Rust peer
  still authenticates the remote libp2p PeerID; an onion address alone is not
  an identity credential.
- The API, worker, and P2P node are independent systemd services. API and
  worker share `/var/lib/iao`; the P2P node uses `/var/lib/iao-edge`.
- Legacy direct-HTTPS discovery and automatic federation admission are disabled
  in this Tor-only profile. The API's external discovery worker remains disabled
  until an operator pins at least one independently verified onion directory;
  the P2P node dials only the explicit onion/PeerID bootstrap list. The operator
  can add verified onion directory URLs to `/etc/iaogpt/network-discovery.json`
  and separately set `IAO_EXTERNAL_NETWORK_ENABLED=true` in the API unit only
  after validating the directory signing keys and Tor SOCKS connectivity.
- Tor publishes an onion hostname in
  `/var/lib/tor/iaogpt/hostname`. A root-owned oneshot unit copies only this
  public hostname to `/etc/iaogpt/onion-hostname`; the Rust node includes a
  `tor://<onion>/<PeerID>` value in `/fed/v1/identity` after validating the
  v3 hostname. Android owners can dial that value through Orbot SOCKS5. The
  identity endpoint is informational; peer identity is still authenticated
  by libp2p Noise.

## Bootstrap peer format

Set `IAO_TOR_BOOTSTRAP_PEERS` to a single-line JSON array in
`/etc/iaogpt/edge-node.env` (EnvironmentFile does not support multiline JSON),
for example:

```ini
IAO_TOR_BOOTSTRAP_PEERS='[{"onion":"<56-character-v3-onion-hostname>.onion","peer_id":"<verified-libp2p-peer-id>","local_port":4101,"remote_port":4001}]'
```

The example is a schema only; it is not a real peer address. Each local port
must be unique and in 1024..65535. The bridge sets
`IAO_BOOTSTRAP_PEERS=/ip4/127.0.0.1/tcp/4101/p2p/<peer-id>` before starting
the Rust daemon. No peer is dialed if the list is empty.

## Host preparation

The operator-controlled host must provide Debian/Ubuntu, systemd, Tor with
`tor@default.service`, Python 3.12 with `venv`/pip, Rust 1.83+ with Cargo,
a C build toolchain for Python dependencies, a persistent filesystem, and
outbound Tor connectivity. No public inbound TCP/UDP port is required for the
onion service. The API and health listeners remain loopback-only. Do not expose
ports 8080, 8081, or 4001 directly to the public Internet for this Tor-only profile.

1. Install the repository at `/opt/iaogpt` and build the server node:
   `cargo build --manifest-path mobile/rust/edge-core/Cargo.toml --release --features server-node --bin iaogpt-edge-node`.
2. Install Python dependencies into `/opt/iaogpt/.venv` using the project's
   pinned `.[p2p,tor]` dependencies.
3. Copy `runtime.env.example` and `edge-node.env.example` to
   `/etc/iaogpt/runtime.env` and `/etc/iaogpt/edge-node.env`. Set secrets and
   the 32-byte identity seed out-of-band; set file mode 0600. Keep network and
   storage consent false until an operator has granted them separately.
4. Install `deploy/tor/torrc.d/iaogpt.conf` into
   `/etc/tor/torrc.d/iaogpt.conf`, add
   `%include /etc/tor/torrc.d/iaogpt.conf` to `/etc/tor/torrc`, make the hidden
   service directory owned by debian-tor with mode 0700, and validate using
   `tor --verify-config -f /etc/tor/torrc`.
5. Install the four unit files from `deploy/systemd/` into
   `/etc/systemd/system/` and run `systemctl daemon-reload`. The installer
   deliberately leaves all services disabled and stopped. Only after secrets,
   network consent, storage consent, Tor configuration and verified bootstrap
   peers are reviewed should the operator enable/start the four services.
   The repository does not provision a host or generate credentials.

## IAOGPT DHT isolation and server-node role

The Rust edge core uses the application-specific Kademlia protocol
`/iaogpt/kad/1.0.0`; it does not join the public IPFS Kademlia DHT or mix
unrelated provider records. The standalone `server-node` binary explicitly
runs Kademlia in server mode. Android clients retain libp2p's automatic/client
mode so phones behind NAT are not forced to advertise themselves as public DHT
routers. This does not create seed peers or prove reachability: operators must
provision multiple independently controlled, externally reachable IAOGPT seed
nodes and verify their PeerIDs out of band. Keep the bootstrap list empty until
those identities and addresses have been independently checked.

The standalone `server-node` binary also includes a Circuit Relay v2 server
behaviour with libp2p's default resource limits. Android builds include only
the relay client. A relay is an optional transit path for peers behind NAT,
not a trusted authority or a content store; libp2p relay circuits preserve
end-to-end encryption between the participating peers. The relay server must
have a reachable address and advertise it through libp2p before reservations
can be used. The Tor-only loopback profile does not by itself prove a public
relay endpoint or relay reservation.

Each node uses its own crash-safe, bounded Kademlia RecordStore
(`DurableRecordStore`) persisted below its configured state directory. The
store persists regular records and provider leases, validates recovered keys,
values, publisher PeerIDs and provider addresses, expires stale records, and
enforces per-record, entry-count, fan-out and total-snapshot limits. Writes use
a temporary file, fsync and atomic rename. The DHT is still federated rather
than global-centralized: every peer owns its local durable store and Kademlia
replicates records between connected peers. After restart, the local records
survive, while routing state must be rebuilt from authenticated bootstrap hints
and peer discovery. This is not evidence that public peers are currently
connected or that a worldwide mesh exists. The encrypted shard bytes remain in
the node's persistent local store; provider records are discovery hints, not
proof that a replica is still available. Fetch the shard and verify its signed
receipt and ciphertext digest before treating it as a confirmed replica.

## Qualification boundaries

CI can validate the SOCKS5 protocol, config validation, Rust swarm and
container build. It cannot prove a real onion hostname, public TCP reachability,
two independent Tor clients, persistent disk survival, or a real Android
phone-to-phone transfer. Android Genesis Solo now requests Orbot startup automatically (when the app is already installed), probes its local SOCKS5 listener, validates signed v3 onion addresses, and bridges libp2p TCP streams through SOCKS5 with remote onion-name resolution. It retries discovered onion peers while Tor becomes available. Orbot remains a replaceable local Tor client: IAOGPT does not silently install it, grant Android VPN consent, or claim Tor bootstrap completion merely because the SOCKS socket accepts connections. The owner must install Orbot once and complete any Android/Orbot setup it requires. Physical Tor bootstrap, public onion reachability, persistent host survival, and a real Android-to-peer transfer still require device/network evidence. The storage node remains not-ready until its local signed
storage opt-in and trusted manifest key are configured.
