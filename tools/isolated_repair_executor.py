"""Run a staged IAOGPT repair in a disposable no-network container and sign its receipt.

The candidate is copied over a clean source snapshot, mounted read-only, and
executed only inside a container with no network, no capabilities, bounded
resources, a read-only root filesystem, and a temporary writable /tmp.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import tempfile
import time
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization

from omega.federation_identity import load_or_create_key
from omega.peer_promotion import PeerPromotionCoordinator
from omega.repair_stager import CodeRepairStager

MAX_OUTPUT = 64_000
DEFAULT_TIMEOUT = 900
DOMAIN = b"IAOGPT_ISOLATED_TEST_RECEIPT_V1\x00"


class IsolatedExecutionError(RuntimeError):
    pass


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _safe_image(value: str) -> str:
    if not value or len(value) > 255 or any(ch.isspace() for ch in value):
        raise IsolatedExecutionError("INVALID_TEST_IMAGE")
    if value.startswith("-") or "://" in value:
        raise IsolatedExecutionError("INVALID_TEST_IMAGE")
    return value


def run_isolated_suite(
    *, source_root: str | Path, repair_workspace: str | Path, repair_id: str,
    state_dir: str | Path, image: str, timeout: int = DEFAULT_TIMEOUT,
    suite: str = "tests",
) -> dict[str, Any]:
    source = Path(source_root).resolve(strict=True)
    workspace = Path(repair_workspace).resolve(strict=True)
    state = Path(state_dir).resolve()
    if source == workspace or source in workspace.parents or workspace in source.parents:
        raise IsolatedExecutionError("SOURCE_AND_REPAIR_WORKSPACE_MUST_BE_DISJOINT")
    if not 1 <= timeout <= 1800:
        raise IsolatedExecutionError("TEST_TIMEOUT_OUT_OF_RANGE")
    if suite not in {"tests", "tests/test_peer_promotion.py", "tests/test_repair_stager.py"}:
        raise IsolatedExecutionError("TEST_SUITE_NOT_ALLOWLISTED")
    stager = CodeRepairStager(workspace)
    validation = stager.validate(repair_id)
    coordinator = PeerPromotionCoordinator(state, workspace)
    manifest = coordinator.build_manifest(repair_id)
    with tempfile.TemporaryDirectory(prefix="iao-isolated-tests-") as temp:
        candidate = Path(temp) / "candidate"
        shutil.copytree(
            source, candidate,
            ignore=shutil.ignore_patterns(".git", ".state", "__pycache__", ".pytest_cache",
                                          ".venv", "venv", "node_modules"),
            symlinks=False,
        )
        for item in manifest["files"]:
            relative = Path(item["path"])
            staged = workspace / relative
            target = candidate / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            data = staged.read_bytes()
            if _sha(data) != item["sha256"]:
                raise IsolatedExecutionError("CANDIDATE_CHANGED_AFTER_MANIFEST")
            target.write_bytes(data)
        result_path = Path(temp) / "result.json"
        started = time.time()
        client = None
        container = None
        exit_code = 125
        try:
            import docker
            client = docker.from_env(timeout=timeout + 30)
            try:
                client.images.get(_safe_image(image))
            except docker.errors.ImageNotFound:
                client.images.build(
                    path=str(source), dockerfile="Dockerfile.repair-test",
                    tag=_safe_image(image), rm=True, pull=True,
                )
            container = client.containers.run(
                _safe_image(image),
                ["python", "-m", "pytest", "-q", "-p", "no:cacheprovider", suite],
                detach=True,
                network_disabled=True,
                read_only=True,
                cap_drop=["ALL"],
                security_opt=["no-new-privileges:true"],
                pids_limit=128,
                mem_limit="1536m",
                nano_cpus=2_000_000_000,
                tmpfs={"/tmp": "rw,noexec,nosuid,nodev,size=256m"},
                volumes={str(candidate): {"bind": "/workspace", "mode": "ro"}},
                working_dir="/workspace",
                environment={"PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": "/workspace", "HOME": "/tmp", "TMPDIR": "/tmp"},
                user="65532:65532",
            )
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                container.reload()
                if container.status in {"exited", "dead"}:
                    break
                time.sleep(0.25)
            else:
                container.kill()
                exit_code = 124
            if exit_code != 124:
                exit_code = int(container.wait(timeout=10).get("StatusCode", 125))
            output = container.logs(stdout=True, stderr=True, tail=2000).decode("utf-8", "replace")[-MAX_OUTPUT:]
        except Exception as exc:
            if container is not None:
                try:
                    container.kill()
                except Exception:
                    pass
            raise IsolatedExecutionError(f"CONTAINER_EXECUTION_UNAVAILABLE:{type(exc).__name__}") from exc
        finally:
            if container is not None:
                try:
                    container.remove(force=True)
                except Exception:
                    pass
            if client is not None:
                client.close()
        duration = round(time.time() - started, 3)
        evidence = {
            "schema": "IAOGPT_ISOLATED_TEST_RESULT_V1",
            "manifest_digest": manifest["manifest_digest"],
            "suite": suite,
            "image": image,
            "container_network": "none",
            "root_filesystem": "read_only",
            "capabilities": "dropped_all",
            "timeout_seconds": timeout,
            "duration_seconds": duration,
            "exit_code": exit_code,
            "output": output,
            "validation": validation["status"],
            "completed_at": time.time(),
        }
        encoded = json.dumps(evidence, sort_keys=True, separators=(",", ":")).encode()
        result_digest = _sha(encoded)
        if exit_code != 0:
            raise IsolatedExecutionError(
                f"ISOLATED_TESTS_FAILED:{exit_code}:result_digest={result_digest}"
            )
        key_path = state / "federation-node-ed25519.key"
        key = load_or_create_key(key_path)
        public = key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        receipt = PeerPromotionCoordinator.create_test_receipt(evidence, key)
        attestation = PeerPromotionCoordinator.create_attestation(
            manifest["manifest_digest"], key, test_suite=suite,
            test_result_digest=receipt["result_digest"],
            test_receipt=receipt,
        )
        outbox = state / "federation" / "promotions" / "attestation-outbox"
        outbox.mkdir(parents=True, exist_ok=True, mode=0o700)
        stem = f"{manifest['manifest_digest']}-{attestation['node_id']}"
        receipt_destination = outbox / f"{stem}.receipt.json"
        receipt_temporary = receipt_destination.with_suffix(".tmp")
        receipt_temporary.write_text(json.dumps(receipt, sort_keys=True), encoding="utf-8")
        os.chmod(receipt_temporary, 0o600)
        os.replace(receipt_temporary, receipt_destination)
        attestation_destination = outbox / f"{stem}.json"
        attestation_temporary = attestation_destination.with_suffix(".tmp")
        attestation_temporary.write_text(json.dumps(attestation, sort_keys=True), encoding="utf-8")
        os.chmod(attestation_temporary, 0o600)
        os.replace(attestation_temporary, attestation_destination)
        return {
            "status": "ISOLATED_TESTS_PASSED",
            "manifest_digest": manifest["manifest_digest"],
            "result_digest": receipt["result_digest"],
            "signed_receipt": str(receipt_destination),
            "attestation": attestation,
        }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", default=os.environ.get("IAO_SOURCE_ROOT", "/app"))
    parser.add_argument("--workspace", default=os.environ.get("IAO_REPAIR_WORKSPACE", "/var/lib/iao/repair-workspace"))
    parser.add_argument("--state", default=os.environ.get("OMEGA_STATE_DIR", "/var/lib/iao"))
    parser.add_argument("--repair-id", required=True)
    parser.add_argument("--image", default=os.environ.get("IAO_REPAIR_TEST_IMAGE", "iao-repair-test:local"))
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT)
    parser.add_argument("--suite", default="tests")
    args = parser.parse_args()
    result = run_isolated_suite(
        source_root=args.source, repair_workspace=args.workspace,
        repair_id=args.repair_id, state_dir=args.state,
        image=args.image, timeout=args.timeout, suite=args.suite,
    )
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
