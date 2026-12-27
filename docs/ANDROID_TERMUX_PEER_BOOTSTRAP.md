# Android / Termux autonomous federation peer

The Termux installer starts the **full Python federation runtime**, not only the low-level Rust edge/storage daemon. This runtime uses separate public-libp2p discovery and IAOGPT application DHT overlays, keeps discovery observations untrusted, and attempts signed bilateral IAOGPT admission.

## Requirements

- Android with Termux installed from the official F-Droid or GitHub distribution.
- A 64-bit ARM device (aarch64) and sufficient free storage/RAM for Python and native dependencies.
- Internet access. Mobile carrier NAT may prevent inbound reachability; outbound discovery can still run.
- For automatic start after Android reboot, Termux:Boot must also be installed and enabled.

## Start

After the Termux installer is included in an IAOGPT release, run:

```sh
curl -fsSL https://raw.githubusercontent.com/alejandrofrigo/IAO/main/tools/install_iaogpt_peer_termux.sh -o install-iaogpt-peer.sh
bash install-iaogpt-peer.sh
```

The script asks for local network-participation consent, verifies the source archive SHA-256, installs the Python runtime dependencies, runs a local preflight, and registers a persistent runit service. It stores the peer identity and federation state in Termux's private home directory.

The service enables public DHT discovery and automatic attempts at message-only BASIC admission. It keeps privileged local consent disabled; only the separate local federation-consent flag is enabled. Admission still requires the remote peer to return a valid signed bilateral response. The service does not enable storage contribution, relay hosting, remote task execution, peer installation, federated memory sync, or private-data access.

## Android background limits

Android may suspend or kill Termux under battery-saving policies. Exempt Termux from battery optimization and allow background activity. Termux:Boot can start the service after reboot, but Android/OEM power management may still interrupt it.

## Evidence boundary

The local process running is not external accreditation. A peer becomes a verified IAOGPT member only after a real remote signed admission exchange. Durable replication and source-loss recovery require a second independent, persistent operator and separate signed receipts. The installer never counts public libp2p bootstrap peers as IAOGPT members.
