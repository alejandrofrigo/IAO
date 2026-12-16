"""Load persistent runtime keys before starting a production worker command."""
from __future__ import annotations

import os
import sys
from pathlib import Path

from omega.runtime_secrets import ensure_runtime_secrets


def main() -> int:
    state_dir = Path(os.environ.get("IAO_STATE_DIR", os.environ.get("OMEGA_STATE_DIR", "/var/lib/iao")))
    ensure_runtime_secrets(state_dir)
    if len(sys.argv) < 2:
        raise SystemExit("WORKER_COMMAND_REQUIRED")
    os.execvp(sys.argv[1], sys.argv[1:])
    return 127


if __name__ == "__main__":
    raise SystemExit(main())
