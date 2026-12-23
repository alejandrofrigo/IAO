#!/usr/bin/env python3
"""CLI for the packaged two-operator source-loss proof verifier."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from omega.independent_source_loss_proof import verify_document


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("proof", type=Path, help="offline JSON proof document")
    args = parser.parse_args()
    try:
        result = verify_document(json.loads(args.proof.read_text(encoding="utf-8")))
    except (OSError, json.JSONDecodeError, TypeError, ValueError) as exc:
        code = str(exc) or "PROOF_INVALID"
        print(json.dumps({"result": "BLOCKED", "reason": code}, sort_keys=True))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
