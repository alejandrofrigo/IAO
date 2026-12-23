#!/usr/bin/env python3
"""Probe a small, diverse set of public HTTPS services and emit public evidence.

This is an availability pulse, not a crawler: it performs one bounded GET per
service, stores only status/latency/response metadata, and never submits data.
"""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

TARGETS = (
    ("GitHub API", "https://api.github.com/zen"),
    ("Wikipedia", "https://www.wikipedia.org/"),
    ("IANA", "https://www.iana.org/"),
    ("Mozilla", "https://www.mozilla.org/"),
    ("Kernel.org", "https://www.kernel.org/"),
)
TIMEOUT_SECONDS = 12


def probe(name: str, url: str) -> dict:
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "IAOGPT-Network-Pulse/1.0", "Accept": "*/*"},
        method="GET",
    )
    started = time.monotonic()
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
            body = response.read(4096)
            return {
                "service": name,
                "url": url,
                "ok": 200 <= response.status < 400,
                "http_status": response.status,
                "latency_ms": round((time.monotonic() - started) * 1000),
                "bytes_sampled": len(body),
                "content_type": response.headers.get("Content-Type", ""),
                "error": None,
            }
    except urllib.error.HTTPError as error:
        return {
            "service": name,
            "url": url,
            "ok": False,
            "http_status": error.code,
            "latency_ms": round((time.monotonic() - started) * 1000),
            "bytes_sampled": 0,
            "content_type": error.headers.get("Content-Type", ""),
            "error": "http_error",
        }
    except Exception as error:  # network failures must be recorded, not hidden
        return {
            "service": name,
            "url": url,
            "ok": False,
            "http_status": None,
            "latency_ms": round((time.monotonic() - started) * 1000),
            "bytes_sampled": 0,
            "content_type": "",
            "error": type(error).__name__,
        }


def main() -> None:
    checks = [probe(name, url) for name, url in TARGETS]
    passed = sum(item["ok"] for item in checks)
    report = {
        "service": "IAOGPT public Internet pulse",
        "schema_version": 1,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "runner": "GitHub-hosted ephemeral runner",
        "workflow_run_id": os.environ.get("GITHUB_RUN_ID"),
        "repository_commit": os.environ.get("GITHUB_SHA"),
        "cycle": {"checks": len(checks), "reachable": passed, "failed": len(checks) - passed},
        "checks": checks,
        "limitations": [
            "One scheduled probe cycle; this is not a continuously running process.",
            "The runner is ephemeral and GitHub may delay or skip scheduled runs.",
            "Reachability from this runner does not prove reachability from every country or network.",
            "This monitor does not crawl, modify, or submit data to the checked services.",
        ],
    }
    output = Path(os.environ.get("IAO_PULSE_OUTPUT", "_site/network-pulse.json"))
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2, ensure_ascii=False))
    # A completed cycle is publishable even if one or more targets are unavailable.
    if passed == 0:
        raise SystemExit("All external HTTPS probes failed; refusing to publish a misleading healthy cycle.")


if __name__ == "__main__":
    main()
