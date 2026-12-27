# Android / Termux independent peer bootstrap

This installer targets Android devices running Termux on **aarch64**. It is not an APK and does not require root.

## Start

After the Android peer asset has been published in an IAOGPT release, run the installer from Termux:

```sh
curl -fsSL https://raw.githubusercontent.com/alejandrofrigo/IAO/main/tools/install_iaogpt_peer_termux.sh -o install-iaogpt-peer.sh
bash install-iaogpt-peer.sh
```

The installer asks for local network-participation consent before installing Termux packages or starting the daemon. It downloads the release binary and checksum, verifies SHA-256, stores identity/state under Termux home, and registers a runit service. If Termux:Boot is installed, it also creates a boot hook. Android battery-management settings may still stop background work; keep Termux unrestricted for continuous operation.

Network participation is enabled only after the local prompt. Storage, relay, remote code execution, and private-data access remain disabled. The service binds its health endpoint to localhost.

## Evidence boundary

`LOCAL_PEER_READY=true` proves only that the daemon is running locally. It does not prove public reachability, bilateral consent from another operator, BASIC membership, signed application messaging, durable remote replication, or source-loss recovery. Do not treat generic public libp2p nodes as IAOGPT members.
