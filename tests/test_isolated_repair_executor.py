from __future__ import annotations

import base64
import hashlib
import json
import sys
import types
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from omega.peer_promotion import DOMAIN as PEER_DOMAIN
from omega.repair_stager import CodeRepairStager
from tools.isolated_repair_executor import DOMAIN, run_isolated_suite


class _ImageNotFound(Exception):
    pass


class _FakeContainer:
    status = "exited"

    def reload(self):
        return None

    def wait(self, timeout=10):
        return {"StatusCode": 0}

    def logs(self, **_kwargs):
        return b"813 passed, 1 skipped"

    def remove(self, force=True):
        return None


class _FakeClient:
    def __init__(self):
        self.build_args = None
        self.run_args = None
        self.containers = types.SimpleNamespace(run=self._run)
        self.images = types.SimpleNamespace(get=self._get, build=self._build)

    def _get(self, _image):
        raise _ImageNotFound()

    def _build(self, **kwargs):
        self.build_args = kwargs
        return object()

    def _run(self, *args, **kwargs):
        self.run_args = (args, kwargs)
        return _FakeContainer()

    def close(self):
        return None


def test_isolated_executor_builds_no_network_container_and_signs_receipt(tmp_path, monkeypatch):
    source = tmp_path / "source"
    source.mkdir()
    (source / "README.md").write_text("baseline\n", encoding="utf-8")
    workspace = tmp_path / "repair-workspace"
    target = workspace / "omega/tools/fix.py"
    target.parent.mkdir(parents=True)
    target.write_text("VALUE = 1\n", encoding="utf-8")
    before = hashlib.sha256(target.read_bytes()).hexdigest()
    repair = CodeRepairStager(workspace).stage({"files": {
        "omega/tools/fix.py": {"expected_sha256": before, "content": "VALUE = 2\n"}
    }})
    state = tmp_path / "state"
    fake_client = _FakeClient()
    fake_docker = types.SimpleNamespace(
        from_env=lambda **_kwargs: fake_client,
        errors=types.SimpleNamespace(ImageNotFound=_ImageNotFound),
    )
    monkeypatch.setitem(sys.modules, "docker", fake_docker)

    result = run_isolated_suite(
        source_root=source, repair_workspace=workspace,
        repair_id=repair["repair_id"], state_dir=state,
        image="iao-repair-test:unit", timeout=30, suite="tests",
    )

    assert result["status"] == "ISOLATED_TESTS_PASSED"
    assert fake_client.build_args["dockerfile"] == "Dockerfile.repair-test"
    assert fake_client.run_args[1]["network_disabled"] is True
    assert fake_client.run_args[1]["read_only"] is True
    assert fake_client.run_args[1]["cap_drop"] == ["ALL"]
    assert fake_client.run_args[1]["pids_limit"] == 128

    receipt_path = Path(result["signed_receipt"])
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    signature = base64.b64decode(receipt.pop("receipt_signature"))
    public = bytes.fromhex(receipt["public_key"])
    Ed25519PublicKey.from_public_bytes(public).verify(
        signature, DOMAIN + json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode()
    )
    attestation = result["attestation"]
    peer_signature = base64.b64decode(attestation.pop("signature"))
    peer_public = bytes.fromhex(attestation["public_key"])
    Ed25519PublicKey.from_public_bytes(peer_public).verify(
        peer_signature,
        PEER_DOMAIN + json.dumps(attestation, sort_keys=True, separators=(",", ":"),
                                 ensure_ascii=False).encode(),
    )
    assert receipt["schema"] == "IAOGPT_ISOLATED_TEST_RESULT_V1"
    assert receipt["container_network"] == "none"
    assert receipt["exit_code"] == 0
    assert receipt["result_digest"] == result["result_digest"]
    assert attestation["test_receipt"]["receipt_signature"] == json.loads(receipt_path.read_text())["receipt_signature"]


def test_isolated_executor_rejects_unapproved_suite(tmp_path):
    import pytest
    source = tmp_path / "source"
    source.mkdir()
    workspace = tmp_path / "repair-workspace"
    target = workspace / "omega/tools/fix.py"
    target.parent.mkdir(parents=True)
    target.write_text("VALUE = 1\n", encoding="utf-8")
    before = hashlib.sha256(target.read_bytes()).hexdigest()
    repair = CodeRepairStager(workspace).stage({"files": {
        "omega/tools/fix.py": {"expected_sha256": before, "content": "VALUE = 2\n"}
    }})
    with pytest.raises(Exception, match="TEST_SUITE_NOT_ALLOWLISTED"):
        run_isolated_suite(
            source_root=source, repair_workspace=workspace,
            repair_id=repair["repair_id"], state_dir=tmp_path / "state",
            image="iao-repair-test:unit", suite="tests/../malicious.py",
        )
