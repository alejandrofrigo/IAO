#!/usr/bin/env python3
"""Public synthetic availability check for the IAOGPT web chat.

Uses only Python's standard library. It checks the published page, its local
runtime assets, and the external resources needed to initialize the browser
model. It does not claim geographic coverage or prove a full inference run.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import json
import os
import sys
import time
from html.parser import HTMLParser
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlparse
from urllib.request import Request, urlopen

DEFAULT_URL = "https://alejandrofrigo.github.io/IAO/iaogpt-gpt.html"
CDN_URLS = (
    "https://cdn.jsdelivr.net/npm/@huggingface/transformers@3.8.1",
    "https://esm.sh/@huggingface/transformers@3.8.1",
)
NOSTR_MODULE_URLS = (
    "https://esm.sh/jsr/@nostr/tools@2.27.0/pool",
    "https://esm.sh/jsr/@nostr/tools@2.27.0/pure",
    "https://esm.sh/jsr/@nostr/tools@2.27.0/nip44",
)
MODEL_CONFIG_URL = (
    "https://huggingface.co/onnx-community/Qwen2.5-0.5B-Instruct/resolve/main/config.json"
)
REQUIRED_MARKERS = (
    '<link rel="manifest"',
    'id="composer"',
    'id="prompt"',
    'id="send"',
    'id="status"',
    'id="retry-model"',
    "¿En qué puedo ayudarte?",
    "iaogpt-gpt.js",
)


class AssetParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.assets: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(attrs)
        candidate = values.get("src") if tag == "script" else None
        if tag == "link":
            rel = (values.get("rel") or "").lower().split()
            if "manifest" in rel or "stylesheet" in rel:
                candidate = values.get("href")
        if candidate:
            parsed = urlparse(candidate)
            if not parsed.scheme and not parsed.netloc and not candidate.startswith("#"):
                self.assets.append(candidate)


def fetch(url: str, timeout: float = 20.0, attempts: int = 2) -> dict:
    last_error = None
    for attempt in range(attempts):
        started = time.monotonic()
        try:
            request = Request(
                url,
                headers={
                    "User-Agent": "IAOGPT-Public-Availability-Probe/1.0",
                    "Cache-Control": "no-cache",
                    "Accept": "text/html,application/javascript,application/json,*/*",
                },
            )
            with urlopen(request, timeout=timeout) as response:
                body = response.read(2_000_000)
                return {
                    "url": url,
                    "ok": 200 <= response.status < 400,
                    "status": response.status,
                    "elapsed_ms": round((time.monotonic() - started) * 1000),
                    "bytes_read": len(body),
                    "body": body,
                    "error": None,
                }
        except (HTTPError, URLError, TimeoutError, OSError) as exc:
            last_error = str(exc)
            if attempt + 1 < attempts:
                time.sleep(2)
    return {
        "url": url,
        "ok": False,
        "status": None,
        "elapsed_ms": None,
        "bytes_read": 0,
        "body": b"",
        "error": last_error or "unknown network error",
    }


def public_result(probe: dict) -> dict:
    return {key: value for key, value in probe.items() if key != "body"}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", default=os.environ.get("IAOGPT_CHAT_URL", DEFAULT_URL))
    parser.add_argument("--json-output", default="iaogpt-availability.json")
    args = parser.parse_args()

    started_at = dt.datetime.now(dt.timezone.utc).isoformat()
    page = fetch(args.url)
    results: list[dict] = [public_result(page)]
    failures: list[str] = []

    if not page["ok"]:
        failures.append("public_chat_page_unreachable")
        html = ""
    else:
        html = page["body"].decode("utf-8", errors="replace")
        for marker in REQUIRED_MARKERS:
            if marker not in html:
                failures.append("missing_html_marker:" + marker)

    parser_html = AssetParser()
    parser_html.feed(html)
    local_urls = list(dict.fromkeys(urljoin(args.url, item) for item in parser_html.assets))
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        local_probes = list(pool.map(fetch, local_urls))
    results.extend(public_result(item) for item in local_probes)
    for item in local_probes:
        if not item["ok"]:
            failures.append("local_asset_unreachable:" + item["url"])

    bundle_probe = fetch(urljoin(args.url, "./nostr-tools.bundle.js"))
    if bundle_probe["ok"]:
        results.append(public_result(bundle_probe))
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        cdn_probes = list(pool.map(fetch, CDN_URLS))
        nostr_probes = [] if bundle_probe["ok"] else list(pool.map(fetch, NOSTR_MODULE_URLS))
        model_probe = pool.submit(fetch, MODEL_CONFIG_URL).result()
    results.extend(public_result(item) for item in cdn_probes)
    results.extend(public_result(item) for item in nostr_probes)
    results.append(public_result(model_probe))

    if not any(item["ok"] for item in cdn_probes):
        failures.append("all_transformers_cdns_unreachable")
    if not model_probe["ok"]:
        failures.append("huggingface_model_config_unreachable")
    if bundle_probe["ok"] and b"IAOGPT_NOSTR_TOOLS" not in bundle_probe["body"]:
        failures.append("nostr_signaling_bundle_invalid")
    for item in nostr_probes:
        if not item["ok"]:
            failures.append("nostr_signaling_module_unreachable:" + item["url"])

    marker_checks_passed = sum(1 for marker in REQUIRED_MARKERS if marker in html)
    checks_total = len(results) + len(REQUIRED_MARKERS)
    checks_passed = sum(1 for item in results if item["ok"]) + marker_checks_passed

    report = {
        "schema": "IAOGPT_PUBLIC_CHAT_AVAILABILITY_V1",
        "checked_at": started_at,
        "target": args.url,
        "runner_os": sys.platform,
        "commit": os.environ.get("GITHUB_SHA"),
        "workflow_run": os.environ.get("GITHUB_RUN_ID"),
        "status": "UP" if not failures else "DEGRADED",
        "checks_passed": checks_passed,
        "checks_total": checks_total,
        "failures": failures,
        "probes": results,
        "limitations": [
            "One GitHub-hosted runner is one observation point, not global multi-region proof.",
            "The check verifies HTTP delivery and required assets/CDN/model metadata, not a full user-device inference.",
            "Scheduled GitHub Actions may be delayed or skipped; a missing fresh report is not a healthy result.",
            "This report is evidence for this timestamp only and cannot guarantee future availability.",
        ],
    }
    with open(args.json_output, "w", encoding="utf-8") as output:
        json.dump(report, output, ensure_ascii=False, indent=2)
        output.write("\n")

    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    summary = [
        "# IAOGPT public chat availability",
        "",
        f"- **Status:** {report['status']}",
        f"- **Checked:** {started_at}",
        f"- **Target:** {args.url}",
        f"- **Checks:** {checks_passed}/{checks_total} passed",
        f"- **Runner:** {sys.platform}",
        "",
        "## Probe results",
    ]
    summary.extend(
        f"- {'PASS' if item['ok'] else 'FAIL'} · {item['url']} · "
        f"HTTP {item['status'] if item['status'] is not None else 'no response'} · "
        f"{item['elapsed_ms'] if item['elapsed_ms'] is not None else 'n/a'} ms"
        for item in results
    )
    if failures:
        summary.extend(["", "## Failures", *[f"- {item}" for item in failures]])
    summary.extend(["", "## Evidence limits", *[f"- {item}" for item in report["limitations"]]])
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as output:
            output.write("\n".join(summary) + "\n")

    print(json.dumps({key: value for key, value in report.items() if key != "probes"}, ensure_ascii=False))
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
