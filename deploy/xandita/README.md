# Xandita two-runtime host deployment

This deployment starts **Runtime 1** and **Runtime 2** as separate operating-system
processes under one small supervisor. It is designed to run inside Xandita's
host environment; ChatGPT remains a Xandita component and may coordinate the
work, but a conversational session is not the process supervisor.

## Runtime isolation

The supervisor starts two copies of `python -m omega.xandita_runtime` with
separate environment and storage roots:

- Runtime 1: `<supervisor-state>/runtime-1`, TCP/QUIC port 41000 and WebSocket 41001.
- Runtime 2: `<supervisor-state>/runtime-2`, TCP/QUIC port 41002 and WebSocket 41003.

Each root contains its own Xandita signing key, libp2p transport identity,
admission ledger and runtime status. The supervisor rejects overlapping port
assignments and writes `supervisor-status.json` with process IDs, restart counts,
exit codes and next restart delays. A live OS process is reported as
`PROCESS_ALIVE`; that is not the same as a healthy runtime or an admitted peer.

The supervisor always forces both BASIC admission opt-in flags to false. It
does not infer consent from host membership, ChatGPT usage, process startup or
network connectivity. No capabilities are granted by this deployment.

## Requirements

- Python 3.12 or 3.13.
- Install the repository's pinned P2P extra: `pip install -e ".[p2p]"`.
- An Xandita host that permits two long-running child processes and persistent
  writable storage.
- Network access is optional for process-isolation tests; actual peer
  connectivity additionally requires a reachable, independently authorized
  peer and valid bilateral consent.

## Run interactively (diagnostic only)

From the repository root, after installing the P2P extra:

```sh
python -m omega.xandita_supervisor
```

This starts both processes and restarts a failed child with bounded exponential
backoff. Closing the terminal stops the supervisor; this command alone is not
a permanent installation.

## Start at boot

Use the native service manager for the host OS so the supervisor itself is
started at boot and restarted if it fails:

- **Linux/systemd:** adapt `systemd/iao-xandita-supervisor.service` to the
  actual install path and dedicated service account. The template uses
  `Restart=on-failure`, a protected state directory and least-privilege
  filesystem access.
- **macOS/launchd:** adapt
  `launchd/com.iao.xandita-supervisor.plist` to the actual Python and
  repository paths, then install it as a LaunchAgent for the account that owns
  the runtime state. `KeepAlive` requests relaunch after exit.
- **Windows/Task Scheduler:** adapt
  `windows/IAOGPT-Xandita-Supervisor.xml` to the actual Python and repository
  paths, and register it at startup under a dedicated least-privilege service
  account. The task includes restart-on-failure settings.

Do not install multiple host-manager entries for the same supervisor. Do not
run the supervisor under a temporary CI runner or ephemeral browser session.

## Configuration

- `IAO_XANDITA_SUPERVISOR_STATE_DIR`: supervisor root; defaults to
  `~/.iao/xandita-supervisor`.
- `IAO_XANDITA_RUNTIME1_PORT`: first runtime base port; defaults to 41000.
- `IAO_XANDITA_RUNTIME2_PORT`: second runtime base port; defaults to 41002.

Each runtime also uses the next port for WebSocket. The supervisor validates
that both port pairs do not overlap. Keep the two state roots on durable storage
and back them up independently; never copy private keys between runtimes.

## Evidence and acceptance boundary

The supervisor status file proves only what the supervisor observed locally.
The child PIDs demonstrate separate processes while running. The per-runtime
signed status documents prove each runtime's own reported identity/status when
their signatures are independently verified. Restart continuity must be
checked by comparing each runtime's own PeerID before and after its restart.

A local Runtime 1 ↔ Runtime 2 connection is a local integration test, not proof
of two externally operated peers. External federation accreditation still
requires independent verification of both identities, live mutual
authentication, explicit bilateral BASIC consent, signed message receipts,
durable replication and source-loss recovery.

A host restart/recovery claim is not made until the selected host service
manager has actually started the supervisor and evidence has been captured
from that Xandita host.
