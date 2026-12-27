# Windows autonomous first-peer bootstrap

The repository builds the native \`iaogpt-edge-node.exe\` for Windows x86_64.
This bootstrap closes the distribution/installation gap for a computer whose
owner chooses to participate.

## What the bootstrap does

1. Retrieves the latest IAOGPT peer release and its Windows executable/checksum.
2. Verifies the downloaded executable's SHA-256 against the release checksum.
3. Asks the local operator for explicit network-participation consent.
4. Stores the peer binary and state under the current user's LocalAppData directory.
5. Registers a per-user logon task and starts the peer.
6. Checks the local health endpoint before reporting local readiness.

Storage contribution is deliberately disabled. The installer does not add firewall
rules, open ports, enable relay service, grant remote execution, access private data,
or enroll any remote peer. Those are separate capabilities and require independent
authorization and evidence.

## Run

Download \`tools/install_iaogpt_peer_windows.ps1\` from the IAOGPT repository and run
it in PowerShell. The first run requires network access to GitHub and explicit
local consent. No administrator privilege is required for the per-user task.

## Evidence boundary

\`LOCAL_PEER_READY=true\` proves only that the local daemon started and its local
health endpoint responded. It does not prove public reachability, external peer
admission, bilateral consent, signed application messaging, remote durable
replication, or source-loss recovery. A checksum protects download integrity
relative to the published checksum; it is not a substitute for independently
verified release provenance.

The bootstrap runs on the local computer only. It cannot install software on
unrelated networks, platforms, servers, phones, or computers without their owners'
consent and a supported installation mechanism.
