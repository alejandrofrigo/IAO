# Persistent IAO build worker

Status: BLOCKED_HOST_REQUIRED until an operator authorizes a dedicated persistent host.

Implemented in omega/persistent_build_worker.py:
- durable SQLite queue with WAL and synchronous FULL
- leases, expiry-based recovery, heartbeats, checkpoints
- bounded concurrency and idempotent deduplication
- allowlisted actions only
- signed task envelope and sanitized audit events
- SIGTERM/SIGINT safe stop; unfinished work is recoverable after restart

Deployment requirements:
1. dedicated host owned or explicitly authorized by the operator
2. persistent volume mounted at /var/lib/iao
3. secrets injected by the host secret manager or environment, never Git
4. service manager restart policy (systemd/supervisord/etc.)
5. backups and tested restore
6. human approval before privileged actions or external node enrollment

GitHub Actions may validate code, but hosted runners are ephemeral and are not a 24/7 daemon. No infinite Actions loop is used.
