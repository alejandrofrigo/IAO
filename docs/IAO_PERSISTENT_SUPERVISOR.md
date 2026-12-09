# IAO persistent supervisor

This component supervises the already-authorized `omega.task_worker`. It is not GitHub Actions and does not imply 24/7 execution without a persistent host.

## Guarantees

- durable queue state remains in the configured `IAO_STATE_DIR` SQLite volume;
- worker leases and heartbeat remain fail-closed;
- startup recovery is performed by `omega.task_worker`;
- supervisor restarts are bounded by `IAO_SUPERVISOR_MAX_RESTARTS` within `IAO_SUPERVISOR_RESTART_WINDOW_SECONDS`;
- checkpoints and heartbeat files are written mode `0600` with atomic rename;
- child stdout/stderr are not persisted by the supervisor;
- only the fixed allowlisted module `omega.task_worker` is started;
- SIGTERM/SIGINT stop the child and write a terminal checkpoint.

A restart limit exits with code `78` instead of creating an unbounded crash loop.

## Dedicated-host deployment

1. Build the image from the repository and mount a private persistent volume at `/var/lib/iao`.
2. Configure the existing production secrets and operator/device authority in `/etc/iaogpt/runtime.env`; never put secrets in Git or logs.
3. Install `deploy/systemd/iaogpt-supervisor.service` on an authorized host, then enable/start the unit.
4. Verify `/var/lib/iao/supervisor-heartbeat.json` and the API worker heartbeat.
5. Verify recovery by stopping the worker, restarting the unit, and checking the audit chain and task states.

This change does not deploy a host, create paid infrastructure, or claim external P2P/Tor connectivity. Without an authorized persistent host, deployment status remains `BLOCKED_HOST_REQUIRED`.
