from __future__ import annotations

import hashlib
import json
from pathlib import Path
import zipfile

import pytest

from tools.build_offline_peer_bundle import build_bundle


def test_offline_bundle_requires_peer_supplied_wheelhouse(tmp_path: Path):
    root = tmp_path / "source"
    root.mkdir()
    with pytest.raises(ValueError, match="PEER_SUPPLIED_OFFLINE_WHEELHOUSE_REQUIRED"):
        build_bundle(root, tmp_path / "missing-wheelhouse", tmp_path / "out.zip")


def test_offline_bundle_contains_source_wheels_and_hash_manifest(tmp_path: Path):
    root = tmp_path / "source"
    (root / "tools").mkdir(parents=True)
    (root / "pyproject.toml").write_text("[project]\nname='iao'\n", encoding="utf-8")
    (root / "tools" / "peer.py").write_text("PEER_RUNTIME = True\n", encoding="utf-8")
    wheelhouse = tmp_path / "wheelhouse"
    wheelhouse.mkdir()
    (wheelhouse / "setuptools-75.8.0-py3-none-any.whl").write_bytes(b"setuptools-wheel")
    (wheelhouse / "wheel-0.45.1-py3-none-any.whl").write_bytes(b"wheel-wheel")
    output = tmp_path / "dist" / "peer.zip"

    report = build_bundle(root, wheelhouse, output)

    assert report["schema"] == "IAOGPT_OFFLINE_PEER_BUNDLE_V1"
    assert report["network_access_during_build"] == "NONE"
    assert report["wheel_count"] == 2
    assert output.is_file()
    assert output.with_suffix(".zip.sha256").is_file()
    assert hashlib.sha256(output.read_bytes()).hexdigest() == report["bundle_sha256"]
    with zipfile.ZipFile(output) as archive:
        names = set(archive.namelist())
        assert "tools/peer.py" in names
        assert "wheelhouse/setuptools-75.8.0-py3-none-any.whl" in names
        assert "wheelhouse/wheel-0.45.1-py3-none-any.whl" in names
        manifest = json.loads(archive.read("bundle-manifest.json"))
        assert manifest["files"]["tools/peer.py"] == hashlib.sha256(
            b"PEER_RUNTIME = True\n"
        ).hexdigest()


def test_offline_bundle_rejects_incomplete_build_backend(tmp_path: Path):
    root = tmp_path / "source"
    root.mkdir()
    wheelhouse = tmp_path / "wheelhouse"
    wheelhouse.mkdir()
    (wheelhouse / "setuptools-75.8.0-py3-none-any.whl").write_bytes(b"setuptools")
    with pytest.raises(ValueError, match="OFFLINE_WHEELHOUSE_MISSING_PINNED_WHEEL_0_45_1"):
        build_bundle(root, wheelhouse, tmp_path / "out.zip")
