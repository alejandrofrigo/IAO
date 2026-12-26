#!/usr/bin/env python3
"""Create or inspect the local IAOGPT operator-control public identity."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from omega.operator_control_identity import (  # noqa: E402
    OPERATOR_CONTROL_KEY_FILENAME,
    load_or_create_operator_control_key,
    operator_control_identity,
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--state-dir", required=True,
        help="operator-owned persistent peer state directory",
    )
    args = parser.parse_args()
    state_dir = Path(args.state_dir)
    key = load_or_create_operator_control_key(state_dir)
    identity = operator_control_identity(key)
    print(json.dumps({
        "schema": "IAOGPT_OPERATOR_CONTROL_IDENTITY_V1",
        **identity,
        "private_key_file": OPERATOR_CONTROL_KEY_FILENAME,
        "private_key_exported": False,
        "human_uniqueness_proven": False,
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
