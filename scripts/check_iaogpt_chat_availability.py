#!/usr/bin/env python3
"""Public synthetic availability check for IAOGPT's self-hosted browser chat.

Checks the published chat shell, local inference bundle, WASM assets, pinned
model manifest, federation bootstrap and pinned model metadata. A separate
Chromium smoke workflow verifies actual local inference.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import json
import os
import re
import sys
import time
from html.parser import HTMLParser
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlparse
from urllib.request import Request, urlopen

DEFAULT_URL = "https://alejandrofrigo.github.io/IAO/iaogpt-gpt.html"
REQUIRED_MARKERS = (
    '<link rel="manifest"',
    'id="composer"',
    'id="prompt"',
    'id="send"',
    'id="status"',
    'id="retry-model"',
    "¿En qué puedo ayudarte?",
    "iaogpt-gpt.js",
    "iao-transformers.bundle.js",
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


def fetch(url: str, timeout: float = 25.0, attempts: int = 2, max_bytes: int = 5_000_000) -> dict:
    last_error = None
    for attempt in range(attempts):
        started = time.monotonic()
        try:
            request = Request(
                url,
                headers={
                    "User-Agent": "IAOGPT-Public-Availability-Probe/2.0",
                    "Cache-Control": "no-cache",
                    "Accept": "text/html,application/javascript,application/json,*/*",
                },
            )
            with urlopen(request, timeout=timeout) as response:
                body = response.read(max_bytes)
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
    html = page["body"].decode("utf-8", errors="replace") if page["ok"] else ""
    if not page["ok"]:
        failures.append("public_chat_page_unreachable")
    else:
        for marker in REQUIRED_MARKERS:
            if marker not in html:
                failures.append("missing_html_marker:" + marker)

    html_parser = AssetParser()
    html_parser.feed(html)
    pages_base = args.url.rsplit("/", 1)[0] + "/"
    local_urls = list(dict.fromkeys(urljoin(args.url, item) for item in html_parser.assets))
    explicit_urls = [
        urljoin(pages_base, "./iaogpt-model-manifest.json"),
        urljoin(pages_base, "./onnxruntime/manifest.json"),
        urljoin(pages_base, "./federation-bootstrap.json"),
        urljoin(pages_base, "./nostr-tools.bundle.js"),
    ]
    all_urls = list(dict.fromkeys(local_urls + explicit_urls))
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
        local_probes = list(pool.map(fetch, all_urls))
    results.extend(public_result(item) for item in local_probes)
    by_url = {item["url"]: item for item in local_probes}
    for item in local_probes:
        if not item["ok"]:
            failures.append("local_asset_unreachable:" + item["url"])

    def body_for(url: str) -> bytes:
        return by_url.get(url, {}).get("body", b"")

    model_manifest_url = explicit_urls[0]
    runtime_manifest_url = explicit_urls[1]
    bootstrap_url = explicit_urls[2]
    nostr_bundle_url = explicit_urls[3]
    model_manifest = {}
    runtime_manifest = {}
    bootstrap = {}

    try:
        model_manifest = json.loads(body_for(model_manifest_url).decode("utf-8"))
        model = model_manifest["model"]
        artifact = next(item for item in model_manifest["artifacts"] if item["path"] == "onnx/model_quantized.onnx")
        if model_manifest.get("schema") != "IAOGPT_MODEL_ARTIFACT_MANIFEST_V1":
            raise ValueError("invalid model manifest schema")
        if model.get("id") != "onnx-community/Qwen2.5-0.5B-Instruct":
            raise ValueError("unexpected model id")
        if not re.fullmatch(r"[0-9a-f]{40}", model.get("revision", "")):
            raise ValueError("model revision is not pinned")
        if not re.fullmatch(r"[0-9a-f]{64}", artifact.get("sha256", "")):
            raise ValueError("model artifact SHA-256 is invalid")
        if model_manifest.get("distribution", {}).get("integrity_enforcement") != "RUNTIME_STREAMING_SHA256_VERIFICATION":
            raise ValueError("runtime model integrity verification is not declared")
        if model_manifest.get("distribution", {}).get("status") != "NOT_YET_IMPLEMENTED":
            raise ValueError("P2P model distribution status is not explicit")
    except Exception as exc:
        failures.append("model_manifest_invalid:" + str(exc))

    try:
        runtime_manifest = json.loads(body_for(runtime_manifest_url).decode("utf-8"))
        if runtime_manifest.get("schema") != "IAOGPT_ONNX_RUNTIME_ASSETS_V1":
            raise ValueError("invalid ONNX runtime manifest schema")
        wasm_files = runtime_manifest.get("files")
        if not isinstance(wasm_files, list) or not wasm_files:
            raise ValueError("ONNX runtime asset list is empty")
    except Exception as exc:
        wasm_files = []
        failures.append("onnx_runtime_manifest_invalid:" + str(exc))

    try:
        bootstrap = json.loads(body_for(bootstrap_url).decode("utf-8"))
        relays = bootstrap.get("nostr_relays")
        if not isinstance(relays, list) or not relays or not all(isinstance(item, str) and item.startswith("wss://") for item in relays):
            raise ValueError("public Nostr relay bootstrap is missing or invalid")
        if not isinstance(bootstrap.get("room_id"), str) or not bootstrap["room_id"]:
            raise ValueError("federation room id is missing")
    except Exception as exc:
        failures.append("federation_bootstrap_invalid:" + str(exc))

    bundle = body_for(nostr_bundle_url)
    if by_url.get(nostr_bundle_url, {}).get("ok") and b"IAOGPT_NOSTR_TOOLS" not in bundle:
        failures.append("nostr_signaling_bundle_invalid")

    wasm_urls = [urljoin(pages_base, item) for item in wasm_files]
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        wasm_probes = list(pool.map(fetch, wasm_urls))
    results.extend(public_result(item) for item in wasm_probes)
    for item in wasm_probes:
        if not item["ok"]:
            failures.append("onnx_runtime_asset_unreachable:" + item["url"])

    if model_manifest:
        model = model_manifest["model"]
        model_config_url = f"https://huggingface.co/{model['id']}/resolve/{model['revision']}/config.json"
        model_probe = fetch(model_config_url)
        results.append(public_result(model_probe))
        if not model_probe["ok"]:
            failures.append("pinned_model_config_unreachable")
    else:
        model_probe = None

    marker_checks_passed = sum(1 for marker in REQUIRED_MARKERS if marker in html)
    checks_total = len(results) + len(REQUIRED_MARKERS)
    checks_passed = sum(1 for item in results if item["ok"]) + marker_checks_passed
    report = {
        "schema": "IAOGPT_PUBLIC_CHAT_AVAILABILITY_V2",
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
        "model": {
            "id": model_manifest.get("model", {}).get("id"),
            "revision": model_manifest.get("model", {}).get("revision"),
            "artifact_sha256": next((item.get("sha256") for item in model_manifest.get("artifacts", []) if item.get("path") == "onnx/model_quantized.onnx"), None),
            "integrity": model_manifest.get("distribution", {}).get("integrity_enforcement"),
            "p2p_distribution": model_manifest.get("distribution", {}).get("status"),
        },
        "federation": {
            "room_id": bootstrap.get("room_id"),
            "nostr_relay_count": len(bootstrap.get("nostr_relays", [])),
        },
        "limitations": [
            "One GitHub-hosted runner is one observation point, not global multi-region proof.",
            "This probe checks self-hosted assets and pinned model metadata; a separate Chromium smoke test verifies actual local inference.",
            "P2P model-weight distribution remains explicitly unimplemented; the pinned origin is a bootstrap fallback, not proof of decentralized distribution.",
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
        f"- **Model:** {report['model']['id']} @ {report['model']['revision']}",
        f"- **Federation relays:** {report['federation']['nostr_relay_count']}",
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
