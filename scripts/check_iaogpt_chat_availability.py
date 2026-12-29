#!/usr/bin/env python3
"""Local-only integrity check for the peer-hosted IAOGPT browser bundle.

This checker never contacts GitHub Pages, a CDN, a model provider, or any
remote URL. Each peer can run it against its own local copy of the web client.
"""
from __future__ import annotations

import argparse
import json
from html.parser import HTMLParser
from pathlib import Path

REQUIRED_MARKERS = (
    'id="composer"', 'id="prompt"', 'id="send"', 'id="status"',
    'id="retry-model"', "iaogpt-gpt.js",
)
FORBIDDEN_MARKERS = (
    "cdn.jsdelivr.net", "esm.sh", "huggingface.co", "onnx-community",
    "invitation-feed.json", "api-config.js", "github.io", "vercel.app",
    "onrender.com", "pages.dev", "workers.dev", "netlify.app",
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
        if candidate and not candidate.startswith(("https://", "http://", "//", "#", "/")):
            self.assets.append(candidate)


def check_local_bundle(root: Path) -> dict:
    web = root / "web"
    html_path = web / "iaogpt-gpt.html"
    if not html_path.is_file():
        return {"status": "INVALID_LOCAL_BUNDLE", "failures": ["chat_html_missing"], "assets": []}
    html = html_path.read_text(encoding="utf-8")
    parser = AssetParser()
    parser.feed(html)
    assets = list(dict.fromkeys(parser.assets))
    failures = [f"missing_html_marker:{marker}" for marker in REQUIRED_MARKERS if marker not in html]
    for asset in assets:
        if not (web / asset).is_file():
            failures.append(f"local_asset_missing:{asset}")
    inspected = [html]
    for name in ("iaogpt-gpt.js", "hostless-federation.js", "iao-sw.js"):
        path = web / name
        if not path.is_file():
            failures.append(f"required_asset_missing:{name}")
        else:
            inspected.append(path.read_text(encoding="utf-8"))
    combined = "\n".join(inspected)
    for marker in FORBIDDEN_MARKERS:
        if marker in combined:
            failures.append(f"central_or_hosted_dependency:{marker}")
    return {
        "schema": "IAOGPT_LOCAL_CHAT_BUNDLE_CHECK_V2",
        "status": "LOCAL_BUNDLE_VALID" if not failures else "INVALID_LOCAL_BUNDLE",
        "failures": failures,
        "assets": assets,
        "network_requests": 0,
        "remote_dependencies": 0,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--json-output", type=Path)
    args = parser.parse_args()
    report = check_local_bundle(args.root)
    if args.json_output:
        args.json_output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False))
    return 0 if report["status"] == "LOCAL_BUNDLE_VALID" else 1


if __name__ == "__main__":
    raise SystemExit(main())
