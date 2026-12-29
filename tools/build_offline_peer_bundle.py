#!/usr/bin/env python3
"""Build a reproducible, offline IAOGPT peer bundle from a peer-supplied wheelhouse.

This tool never contacts a package index, CDN, source forge, or remote service.
All Python wheels must already be present in the supplied local wheelhouse.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import zipfile

SCHEMA = "IAOGPT_OFFLINE_PEER_BUNDLE_V1"
SOURCE_DIRS = ("apps", "omega", "tools", "web", "mobile", "deploy", "scripts", "config", "docs")
ROOT_FILES = (
    "pyproject.toml", "requirements.txt", "README.md", "Cargo.toml", "Cargo.lock",
    "package.json", "package-lock.json",
)
EXCLUDED_DIRS = {
    ".git", ".venv", "venv", "__pycache__", ".pytest_cache", ".mypy_cache",
    ".ruff_cache", "node_modules", "target", "dist", "artifacts", ".state",
    "wheelhouse",
}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def collect_source_files(root: Path) -> list[Path]:
    files: set[Path] = set()
    for name in ROOT_FILES:
        path = root / name
        if path.is_file():
            files.add(path)
    for directory in SOURCE_DIRS:
        base = root / directory
        if not base.is_dir():
            continue
        for current, dirs, names in os.walk(base):
            dirs[:] = sorted(name for name in dirs if name not in EXCLUDED_DIRS)
            for name in sorted(names):
                path = Path(current) / name
                if name.endswith((".pyc", ".pyo", ".bak", ".tmp")):
                    continue
                files.add(path)
    return sorted(files, key=lambda path: path.relative_to(root).as_posix())


def build_bundle(root: Path, wheelhouse: Path, output: Path) -> dict:
    root = root.resolve()
    wheelhouse = wheelhouse.resolve()
    output = output.resolve()
    if not wheelhouse.is_dir():
        raise ValueError("PEER_SUPPLIED_OFFLINE_WHEELHOUSE_REQUIRED")
    wheels = sorted(wheelhouse.glob("*.whl"))
    if not wheels:
        raise ValueError("OFFLINE_WHEELHOUSE_HAS_NO_WHEELS")
    if not any(path.name.lower().startswith("setuptools-75.8.0") for path in wheels):
        raise ValueError("OFFLINE_WHEELHOUSE_MISSING_PINNED_SETUPTOOLS_75_8_0")
    if not any(path.name.lower().startswith("wheel-0.45.1") for path in wheels):
        raise ValueError("OFFLINE_WHEELHOUSE_MISSING_PINNED_WHEEL_0_45_1")
    source_files = collect_source_files(root)
    if not source_files:
        raise ValueError("PEER_SOURCE_TREE_EMPTY")
    output.parent.mkdir(parents=True, exist_ok=True)
    entries: dict[str, str] = {}
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for path in source_files:
            name = path.relative_to(root).as_posix()
            entries[name] = sha256_file(path)
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = (path.stat().st_mode & 0xFFFF) << 16
            archive.writestr(info, path.read_bytes())
        for path in wheels:
            name = f"wheelhouse/{path.name}"
            entries[name] = sha256_file(path)
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o100644 << 16
            archive.writestr(info, path.read_bytes())
        manifest = {
            "schema": SCHEMA,
            "network_access_during_build": "NONE",
            "source_file_count": len(source_files),
            "wheel_count": len(wheels),
            "files": dict(sorted(entries.items())),
        }
        archive.writestr(
            "bundle-manifest.json",
            json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n",
        )
    digest = sha256_file(output)
    output.with_suffix(output.suffix + ".sha256").write_text(
        f"{digest}  {output.name}\n", encoding="ascii"
    )
    return {**manifest, "bundle_sha256": digest, "bundle_path": str(output)}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--wheelhouse", type=Path)
    parser.add_argument("--output", type=Path, default=Path("dist/iaogpt-offline-peer.zip"))
    args = parser.parse_args()
    wheelhouse = args.wheelhouse or (args.root / "wheelhouse")
    try:
        report = build_bundle(args.root, wheelhouse, args.output)
    except (OSError, ValueError) as exc:
        print(json.dumps({"schema": SCHEMA, "status": "BLOCKED_NO_CENTRAL_FALLBACK",
                          "reason": str(exc)}, sort_keys=True))
        return 2
    print(json.dumps({"schema": SCHEMA, "status": "OFFLINE_PEER_BUNDLE_BUILT",
                      "bundle_sha256": report["bundle_sha256"],
                      "source_file_count": report["source_file_count"],
                      "wheel_count": report["wheel_count"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
