from __future__ import annotations

import logging
import os
from pathlib import Path

from .supervisor import Authorizer, Queue, Supervisor

LOG = logging.getLogger("iao.build")


def _env_bytes(name: str) -> bytes:
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(f"missing_required_environment:{name}")
    return value.encode("utf-8")


def main() -> None:
    logging.basicConfig(
        level=os.environ.get("IAO_LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    queue_path = Path(os.environ.get("IAO_QUEUE_PATH", "/var/lib/iao/queue.db"))
    lease_seconds = int(os.environ.get("IAO_LEASE_SECONDS", "120"))
    max_concurrency = int(os.environ.get("IAO_MAX_CONCURRENCY", "1"))
    poll_seconds = float(os.environ.get("IAO_POLL_SECONDS", "1.0"))
    key = _env_bytes("IAO_AUTH_HMAC_KEY")

    queue = Queue(queue_path, lease_seconds=lease_seconds)
    authorizer = Authorizer(key)

    # No network listener and no shell/model execution are enabled by default.
    # Integrations must register explicit, reviewed handlers in the host process.
    handlers = {}
    Supervisor(
        queue,
        authorizer,
        handlers,
        max_concurrency=max_concurrency,
        poll_seconds=poll_seconds,
    ).run()


if __name__ == "__main__":
    main()
