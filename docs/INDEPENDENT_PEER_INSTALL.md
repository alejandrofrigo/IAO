# IAOGPT independent peer installation

Install IAOGPT on an operator-owned digital endpoint. The device remains locally controlled; installation alone does not enroll remote devices or grant them access to its resources.

## Obtain the package without a central service

The sovereign distribution path is an authenticated IAOGPT peer-to-peer release stream. An existing peer announces a signed package digest through the IAOGPT application DHT and GossipSub. The receiving device verifies the publisher identity and obtains the package directly from that peer over libp2p.

A new participant receives first contact through a signed peer invitation (for example, a peer multiaddress/QR transferred directly by an existing participant), or through automatic libp2p mDNS discovery on the same local link. mDNS advertises only local/private addresses and does not grant membership. There is no public central package registry, GitHub Releases dependency, hosted artifact store, or HTTPS download fallback.

If the peer-to-peer package transfer is not yet available on a device, a package may be transferred directly by its operator from another trusted device. Verify its signed release manifest and SHA-256 digest before extraction. Do not treat a file hash alone as proof of publisher identity.

## Requirements

- Python 3.12 or 3.13 for the Python peer implementation.
- A supported OS/CPU environment for the selected native/Python transport adapters.
- Persistent local storage controlled by the operator.
- Network connectivity for peer-to-peer transports; TCP/UDP and WebSocket listeners are configurable, not mandatory across every transport.

## Install

Extract the complete peer-supplied offline bundle and run from its root. It must contain a `wheelhouse/` directory with all pinned direct and transitive wheels, including `setuptools==75.8.0` and `wheel==0.45.1`. The installers use only that local directory with `pip --no-index --find-links`; they never contact PyPI or another package registry. If the wheelhouse is incomplete, the installer refuses to proceed rather than using a central fallback.

### macOS / Linux / Unix-like

\`\`\`sh
sh tools/install_peer.sh
\`\`\`

### Windows PowerShell

\`\`\`powershell
powershell -ExecutionPolicy Bypass -File .\\tools\\install_peer.ps1
\`\`\`

The installers prepare a user-local environment and perform local preflight. They do not require a central API, hosted coordinator, or remote deployment controller.

## Manual operation

\`\`\`sh
python tools/iao_peer_runtime.py --state-dir ~/.local/share/iaogpt --port 4001 --websocket-port 4002
python tools/iao_peer_runtime.py --state-dir ~/.local/share/iaogpt --port 4001 --websocket-port 4002 --run --consent
\`\`\`

Stop with Ctrl+C. State and private identity material remain in the local state directory; protect and back it up securely. Do not copy the same identity directory to another operator/device.

## Peer discovery and admission

- A signed peer invitation supplies a first-contact route only; it does not grant membership or capabilities.
- After first contact, the IAOGPT application DHT and signed GossipSub peer exchange discover additional participants without a vendor bootstrap service.
- Local startup consent permits only the explicitly stated BASIC scope. Each remote peer independently completes authenticated bilateral Ed25519 admission.
- Discovery, a successful transport dial, a signed peer record, or a package announcement is not proof of membership.
- Default storage offer is zero bytes. Compute, remote tasks, private data, relay service and additional storage require separate opt-ins/policies.
- The installer does not install or execute remote code. Release activation requires a locally verified grant and a local health check.

## Security and evidence

- Do not publish private identity keys, operator-control private keys, recovery keys, tokens, or private local paths.
- Share only public PeerIDs, signed peer invitations, public multiaddresses and public key fingerprints.
- Reachability, NAT traversal, peer admission and replication are reported only when observed. Local preflight proves local prerequisites only.
- CI jobs may compile and test peer packages; temporary CI runners are not permanent peers, package authorities, or federation coordinators.
- Never disable security controls merely to pass preflight.
