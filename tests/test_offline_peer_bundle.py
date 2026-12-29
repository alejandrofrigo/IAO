from __future__ import annotations

import hashlib
import json
from pathlib import Path
import tempfile
import unittest
import zipfile

from tools.build_offline_peer_bundle import build_bundle


class OfflinePeerBundleTests(unittest.TestCase):
    def test_requires_peer_supplied_wheelhouse(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            root = base / "source"
            root.mkdir()
            with self.assertRaisesRegex(ValueError, "PEER_SUPPLIED_OFFLINE_WHEELHOUSE_REQUIRED"):
                build_bundle(root, base / "missing-wheelhouse", base / "out.zip")

    def test_contains_source_wheels_and_hash_manifest(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            root = base / "source"
            (root / "tools").mkdir(parents=True)
            (root / "pyproject.toml").write_text("[project]\nname='iao'\n", encoding="utf-8")
            (root / "tools" / "peer.py").write_text("PEER_RUNTIME = True\n", encoding="utf-8")
            wheelhouse = base / "wheelhouse"
            wheelhouse.mkdir()
            (wheelhouse / "setuptools-75.8.0-py3-none-any.whl").write_bytes(b"setuptools-wheel")
            (wheelhouse / "wheel-0.45.1-py3-none-any.whl").write_bytes(b"wheel-wheel")
            output = base / "dist" / "peer.zip"

            report = build_bundle(root, wheelhouse, output)

            self.assertEqual(report["schema"], "IAOGPT_OFFLINE_PEER_BUNDLE_V1")
            self.assertEqual(report["network_access_during_build"], "NONE")
            self.assertEqual(report["wheel_count"], 2)
            self.assertTrue(output.is_file())
            self.assertTrue(output.with_suffix(".zip.sha256").is_file())
            self.assertEqual(hashlib.sha256(output.read_bytes()).hexdigest(), report["bundle_sha256"])
            with zipfile.ZipFile(output) as archive:
                names = set(archive.namelist())
                self.assertIn("tools/peer.py", names)
                self.assertIn("wheelhouse/setuptools-75.8.0-py3-none-any.whl", names)
                self.assertIn("wheelhouse/wheel-0.45.1-py3-none-any.whl", names)
                manifest = json.loads(archive.read("bundle-manifest.json"))
                self.assertEqual(
                    manifest["files"]["tools/peer.py"],
                    hashlib.sha256(b"PEER_RUNTIME = True\n").hexdigest(),
                )

    def test_rejects_incomplete_build_backend(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            root = base / "source"
            root.mkdir()
            wheelhouse = base / "wheelhouse"
            wheelhouse.mkdir()
            (wheelhouse / "setuptools-75.8.0-py3-none-any.whl").write_bytes(b"setuptools")
            with self.assertRaisesRegex(ValueError, "OFFLINE_WHEELHOUSE_MISSING_PINNED_WHEEL_0_45_1"):
                build_bundle(root, wheelhouse, base / "out.zip")


if __name__ == "__main__":
    unittest.main()
