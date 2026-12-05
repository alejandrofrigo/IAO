from __future__ import annotations

import os
import sqlite3
from pathlib import Path


def main() -> int:
    path = Path(os.environ.get("IAO_QUEUE_PATH", "/var/lib/iao/queue.db"))
    if not path.exists():
        return 1
    try:
        with sqlite3.connect(path, timeout=2) as db:
            db.execute("PRAGMA quick_check")
            db.execute("SELECT 1 FROM tasks LIMIT 1")
    except sqlite3.Error:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
