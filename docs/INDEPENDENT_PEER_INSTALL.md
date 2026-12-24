# IAOGPT independent peer package

Install on an operator-owned device. This does not enroll remote devices or make a device publicly reachable by itself.

## Requirements

- Python 3.12 or 3.13.
- OS/CPU environment supported by the Python `libp2p` dependency.
- Persistent local storage; TCP/UDP 4001 and WebSocket TCP 4002 (customizable).
- Internet access for package installation and P2P traffic.

## Obtain

Open **Actions → Build portable peer package**, choose a successful run on `main`, and download `iaogpt-peer-portable`. Extract the ZIP and optionally verify its SHA-256 file.

## macOS / Linux / Unix-like

From the extracted package root:

```sh
sh tools/install_peer.sh
```

The script creates a user-local virtual environment, installs the P2P extra, runs local preflight, and asks before starting the daemon. It does not require root.

## Windows PowerShell

```powershell
powershell -ExecutionPolicy Bypass -File .\tools\install_peer.ps1
```

## Manual operation

```sh
python tools/iao_peer_runtime.py --state-dir ~/.local/share/iaogpt --port 4001 --websocket-port 4002
python tools/iao_peer_runtime.py --state-dir ~/.local/share/iaogpt --port 4001 --websocket-port 4002 --run --consent
```

Stop with Ctrl+C. State and private identity material remain in the state directory; protect and back it up securely. Do not copy the same identity directory to another operator/device.

## Security and admission

- Local startup consent is not remote membership. Each remote peer must independently participate and complete authenticated bilateral Ed25519 admission.
- Discovery, a successful transport dial, or signed gossip is not proof of membership.
- Default storage offer is zero bytes. Compute, remote tasks, private data, relay service and additional storage require separate opt-ins/policies.
- The installer does not install or execute remote code.
- Reachability, NAT traversal, relay availability and admission are reported only when observed. Local preflight proves only local prerequisites.
- GitHub Actions builds the package; temporary runners are not permanent peers or a federation coordinator.

If dependency installation fails, verify Python and libp2p support for the OS/CPU. If preflight fails, inspect the JSON checks for dependencies, storage and ports. Never disable security controls just to pass preflight.
