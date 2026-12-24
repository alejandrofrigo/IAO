"""Fail-closed process supervisor for quorum-promoted IAOGPT releases.

The supervisor owns the P2P child process. It accepts only locally signed
activation requests for immutable releases already promoted by the peer
quorum coordinator. It never evaluates model output or executes shell text.
"""
from __future__ import annotations

import base64
import fcntl
import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path, PurePosixPath
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization

from omega.federation_identity import load_or_create_key

REQUEST_DOMAIN = b"IAOGPT_ACTIVATION_REQUEST_V1\x00"
PROMOTION_DOMAIN = b"IAOGPT_PEER_RELEASE_ATTESTATION_V1\x00"
REPORT_SCHEMA = "IAOGPT_LIBP2P_FEDERATION_V1"
ALLOWED_PREFIXES = ("omega/tools/", "omega/adapters/", "omega/p2p/")
MAX_RELEASE_FILES = 6
MAX_RELEASE_BYTES = 24_000
CHILD_COMMAND = (sys.executable, "tools/iao_libp2p_federation_node.py")


class ActivationRejected(RuntimeError):
    """An activation request failed integrity or policy checks."""


def _canonical(value: dict[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _safe_release_path(raw: Any) -> str:
    if not isinstance(raw, str) or not raw or "\\" in raw:
        raise ActivationRejected("RELEASE_PATH_INVALID")
    path = PurePosixPath(raw)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
        raise ActivationRejected("RELEASE_PATH_TRAVERSAL")
    value = path.as_posix()
    if not value.endswith(".py") or not value.startswith(ALLOWED_PREFIXES):
        raise ActivationRejected("RELEASE_PATH_OUTSIDE_ALLOWLIST")
    if any(part.startswith(".") for part in path.parts):
        raise ActivationRejected("RELEASE_HIDDEN_PATH")
    return value


def create_activation_request(digest: str, key: Any, *, now: float | None = None) -> dict[str, Any]:
    """Create a durable request after peer_promotion_check has succeeded."""
    if len(digest) != 64 or any(ch not in "0123456789abcdef" for ch in digest):
        raise ActivationRejected("ACTIVATION_DIGEST_INVALID")
    body = {
        "schema": "IAOGPT_ACTIVATION_REQUEST_V1",
        "manifest_digest": digest,
        "issued_at": float(time.time() if now is None else now),
        "nonce": os.urandom(16).hex(),
    }
    signature = key.sign(REQUEST_DOMAIN + _canonical(body))
    return {**body, "signature": base64.b64encode(signature).decode("ascii")}


def write_activation_request(state_dir: str | Path, digest: str, key: Any) -> Path:
    root = Path(state_dir) / "federation" / "activations"
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    request = create_activation_request(digest, key)
    destination = root / "request.json"
    temporary = root / "request.tmp"
    temporary.write_text(json.dumps(request, sort_keys=True), encoding="utf-8")
    os.chmod(temporary, 0o600)
    os.replace(temporary, destination)
    return destination


class ActivationSupervisor:
    """Owns the P2P process and performs verified restart/rollback handoffs.

    Candidate and previous versions cannot bind the same P2P ports concurrently.
    The supervisor therefore performs a controlled stop/start handoff, records
    the interruption, and automatically restores the last healthy version if
    the candidate does not become healthy.
    """

    def __init__(
        self,
        *,
        source_root: str | Path = "/app",
        state_dir: str | Path = "/var/lib/iao",
        startup_timeout: int = 600,
        poll_seconds: float = 2.0,
    ) -> None:
        self.source_root = Path(source_root).resolve(strict=True)
        self.state_dir = Path(state_dir).resolve()
        self.activation_dir = self.state_dir / "activation"
        self.slots_dir = self.activation_dir / "slots"
        self.requests_dir = self.state_dir / "federation" / "activations"
        self.report_path = self.state_dir / "federation" / "libp2p" / "federation-report.json"
        self.active_path = self.activation_dir / "active.json"
        self.status_path = self.activation_dir / "supervisor-status.json"
        self.request_path = self.requests_dir / "request.json"
        self.startup_timeout = max(15, min(int(startup_timeout), 600))
        self.poll_seconds = max(0.5, min(float(poll_seconds), 30.0))
        self.key = load_or_create_key(self.state_dir / "federation-node-ed25519.key")
        self.child: subprocess.Popen[bytes] | None = None
        self.child_log = None
        self.log_path = self.activation_dir / "p2p-child.log"
        self.active_digest = "base"
        self.active_root = self.source_root
        self.stop_requested = False
        for directory in (self.activation_dir, self.slots_dir, self.requests_dir):
            directory.mkdir(parents=True, exist_ok=True, mode=0o700)

    def _read_object(self, path: Path, limit: int = 128_000) -> dict[str, Any]:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > limit:
            raise ActivationRejected("ACTIVATION_FILE_INVALID")
        value = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(value, dict):
            raise ActivationRejected("ACTIVATION_DOCUMENT_INVALID")
        return value

    def _verify_request(self, request: dict[str, Any]) -> str:
        body = {k: v for k, v in request.items() if k != "signature"}
        if (body.get("schema") != "IAOGPT_ACTIVATION_REQUEST_V1"
                or not isinstance(body.get("manifest_digest"), str)
                or len(body["manifest_digest"]) != 64
                or not isinstance(body.get("issued_at"), (int, float))
                or abs(time.time() - float(body["issued_at"])) > 900
                or not isinstance(body.get("nonce"), str)
                or len(body["nonce"]) != 32):
            raise ActivationRejected("ACTIVATION_REQUEST_SCHEMA_INVALID")
        public = self.key.public_key()
        try:
            signature = base64.b64decode(request["signature"], validate=True)
            public.verify(signature, REQUEST_DOMAIN + _canonical(body))
        except (KeyError, ValueError, InvalidSignature) as exc:
            raise ActivationRejected("ACTIVATION_REQUEST_SIGNATURE_INVALID") from exc
        return body["manifest_digest"]

    def _verify_release(self, digest: str) -> tuple[Path, dict[str, Any]]:
        if len(digest) != 64 or any(ch not in "0123456789abcdef" for ch in digest):
            raise ActivationRejected("RELEASE_DIGEST_INVALID")
        release = self.state_dir / "releases" / digest
        if release.is_symlink() or not release.is_dir() or release.resolve().parent != (self.state_dir / "releases").resolve():
            raise ActivationRejected("PROMOTED_RELEASE_NOT_FOUND")
        envelope = self._read_object(release / "promotion.json", 128_000)
        signature_text = envelope.pop("signature", None)
        if not isinstance(signature_text, str):
            raise ActivationRejected("PROMOTION_SIGNATURE_MISSING")
        try:
            signature = base64.b64decode(signature_text, validate=True)
            self.key.public_key().verify(signature, PROMOTION_DOMAIN + _canonical(envelope))
        except (ValueError, InvalidSignature) as exc:
            raise ActivationRejected("PROMOTION_SIGNATURE_INVALID") from exc
        manifest = envelope.get("manifest")
        if (not isinstance(manifest, dict)
                or manifest.get("schema") != "IAOGPT_PEER_RELEASE_MANIFEST_V1"
                or manifest.get("manifest_digest") != digest):
            raise ActivationRejected("PROMOTION_MANIFEST_BINDING_INVALID")
        manifest_body = {k: v for k, v in manifest.items() if k != "manifest_digest"}
        if _sha(_canonical(manifest_body)) != digest:
            raise ActivationRejected("PROMOTION_MANIFEST_DIGEST_INVALID")
        public_raw = self.key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        expected_node_id = _sha(public_raw)[:16]
        peer_ids = envelope.get("attesting_peers")
        attestations = envelope.get("attestations")
        if (envelope.get("promoted_by") != expected_node_id
                or not isinstance(peer_ids, list) or len(peer_ids) < 2
                or len(set(peer_ids)) != len(peer_ids)
                or not isinstance(attestations, list) or len(attestations) < 2
                or {item.get("node_id") for item in attestations if isinstance(item, dict)} != set(peer_ids)):
            raise ActivationRejected("PROMOTION_PEER_QUORUM_BINDING_INVALID")
        files = manifest.get("files")
        if not isinstance(files, list) or not 1 <= len(files) <= MAX_RELEASE_FILES:
            raise ActivationRejected("PROMOTION_FILE_LIST_INVALID")
        total = 0
        for item in files:
            if not isinstance(item, dict):
                raise ActivationRejected("PROMOTION_FILE_ENTRY_INVALID")
            relative = _safe_release_path(item.get("path"))
            target = release / relative
            if target.is_symlink() or not target.is_file() or not target.resolve().is_relative_to(release.resolve()):
                raise ActivationRejected("PROMOTION_FILE_MISSING_OR_UNSAFE")
            content = target.read_bytes()
            total += len(content)
            if (total > MAX_RELEASE_BYTES or item.get("bytes") != len(content)
                    or _sha(content) != item.get("sha256")):
                raise ActivationRejected("PROMOTION_FILE_DIGEST_INVALID")
        return release, envelope

    def _prepare_slot(self, digest: str, release: Path) -> Path:
        slot = self.slots_dir / digest
        if slot.exists():
            if slot.is_symlink() or not slot.is_dir():
                raise ActivationRejected("ACTIVATION_SLOT_UNSAFE")
            manifest = self._read_object(release / "promotion.json")["manifest"]
            for item in manifest["files"]:
                relative = _safe_release_path(item["path"])
                target = slot / relative
                if (target.is_symlink() or not target.is_file()
                        or _sha(target.read_bytes()) != item["sha256"]):
                    raise ActivationRejected("ACTIVATION_SLOT_DIGEST_INVALID")
            return slot
        temporary = self.slots_dir / (".stage-" + digest)
        if temporary.exists():
            shutil.rmtree(temporary)
        shutil.copytree(
            self.source_root, temporary, symlinks=False,
            ignore=shutil.ignore_patterns(".git", ".state", "__pycache__", ".pytest_cache",
                                          ".venv", "venv", "node_modules"),
        )
        manifest = self._read_object(release / "promotion.json")["manifest"]
        for item in manifest["files"]:
            relative = _safe_release_path(item["path"])
            source = release / relative
            target = temporary / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(source.read_bytes())
            os.chmod(target, 0o400)
        os.replace(temporary, slot)
        for directory, _subdirs, files in os.walk(slot, topdown=False):
            for filename in files:
                os.chmod(Path(directory) / filename, 0o400)
            os.chmod(directory, 0o500)
        return slot

    def _write_status(self, state: str, **details: Any) -> None:
        payload = {
            "schema": "IAOGPT_ACTIVATION_SUPERVISOR_V1",
            "state": state,
            "active_digest": self.active_digest,
            "updated_at": time.time(),
            **details,
        }
        temporary = self.status_path.with_suffix(".tmp")
        temporary.write_text(json.dumps(payload, sort_keys=True), encoding="utf-8")
        os.chmod(temporary, 0o600)
        os.replace(temporary, self.status_path)

    def _write_active(self, digest: str) -> None:
        payload = {"schema": "IAOGPT_ACTIVE_RELEASE_V1", "digest": digest, "updated_at": time.time()}
        temporary = self.active_path.with_suffix(".tmp")
        temporary.write_text(json.dumps(payload, sort_keys=True), encoding="utf-8")
        os.chmod(temporary, 0o600)
        os.replace(temporary, self.active_path)
        self.active_digest = digest
        self.active_root = self.source_root if digest == "base" else self.slots_dir / digest

    def _health(self, started_at: float) -> bool:
        child = self.child
        if child is None or child.poll() is not None:
            return False
        try:
            if self.report_path.is_symlink() or not self.report_path.is_file():
                return False
            if self.report_path.stat().st_mtime < started_at:
                return False
            if time.time() - self.report_path.stat().st_mtime > 45:
                return False
            report = self._read_object(self.report_path, 1_000_000)
            return (report.get("schema") == REPORT_SCHEMA
                    and isinstance(report.get("peer_id"), str)
                    and bool(report["peer_id"]))
        except (OSError, ValueError, ActivationRejected):
            return False

    def _start_child(self, root: Path) -> bool:
        self.report_path.unlink(missing_ok=True)
        environment = os.environ.copy()
        prior = environment.get("PYTHONPATH", "")
        environment["PYTHONPATH"] = str(root) + (os.pathsep + prior if prior else "")
        environment["OMEGA_STATE_DIR"] = str(self.state_dir)
        environment["IAO_STATE_DIR"] = str(self.state_dir)
        started_at = time.time()
        self.child_log = self.log_path.open("ab", buffering=0)
        os.chmod(self.log_path, 0o600)
        try:
            self.child = subprocess.Popen(
                list(CHILD_COMMAND), cwd=str(root), env=environment,
                stdin=subprocess.DEVNULL, stdout=self.child_log, stderr=subprocess.STDOUT,
                start_new_session=True,
            )
        except Exception:
            self.child_log.close()
            self.child_log = None
            raise
        deadline = time.monotonic() + self.startup_timeout
        while time.monotonic() < deadline:
            if self._health(started_at):
                return True
            if self.child.poll() is not None:
                return False
            time.sleep(1)
        return False

    def _stop_child(self) -> None:
        child, self.child = self.child, None
        try:
            if child is not None and child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=20)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=5)
        finally:
            if self.child_log is not None:
                self.child_log.close()
                self.child_log = None

    def _load_active(self) -> None:
        if not self.active_path.exists():
            self._write_active("base")
            return
        try:
            active = self._read_object(self.active_path, 4096)
            digest = active.get("digest")
            if digest == "base":
                self._write_active("base")
                return
            release, _ = self._verify_release(str(digest))
            slot = self._prepare_slot(str(digest), release)
            self.active_digest, self.active_root = str(digest), slot
        except Exception:
            self._write_active("base")
            self._write_status("ACTIVE_POINTER_INVALID_FALLBACK_TO_BASE")

    def activate(self, digest: str) -> dict[str, Any]:
        release, _ = self._verify_release(digest)
        candidate = self._prepare_slot(digest, release)
        previous_digest, previous_root = self.active_digest, self.active_root
        self._write_status("ACTIVATING", candidate_digest=digest,
                           previous_digest=previous_digest)
        self._stop_child()
        if self._start_child(candidate):
            self._write_active(digest)
            self._write_status("ACTIVE_HEALTHY", activated_digest=digest,
                               health_check="FRESH_SIGNED_PROMOTED_RELEASE_RUNTIME_REPORT")
            return {"status": "ACTIVATED", "active_digest": digest}
        self._stop_child()
        recovered = self._start_child(previous_root)
        if recovered:
            self._write_active(previous_digest)
            self._write_status("ROLLED_BACK", failed_digest=digest,
                               recovered_digest=previous_digest)
            return {"status": "ROLLED_BACK", "failed_digest": digest,
                    "active_digest": previous_digest}
        self._write_status("RECOVERY_DEGRADED", failed_digest=digest,
                           previous_digest=previous_digest)
        raise ActivationRejected("CANDIDATE_FAILED_AND_PREVIOUS_RELEASE_NOT_HEALTHY")

    def _process_request(self) -> None:
        if not self.request_path.exists():
            return
        try:
            request = self._read_object(self.request_path, 4096)
            digest = self._verify_request(request)
            if digest == self.active_digest:
                self.request_path.unlink(missing_ok=True)
                return
            result = self.activate(digest)
            self._write_status(result["status"], **result)
            self.request_path.unlink(missing_ok=True)
        except Exception as exc:
            self._write_status("ACTIVATION_REJECTED_OR_FAILED",
                               error=type(exc).__name__)
            failed = self.requests_dir / ("failed-" + str(int(time.time())) + ".json")
            try:
                os.replace(self.request_path, failed)
            except OSError:
                pass

    def run_forever(self) -> None:
        self._load_active()
        if not self._start_child(self.active_root):
            self._write_status("STARTUP_FAILED")
            raise ActivationRejected("INITIAL_P2P_RUNTIME_FAILED_HEALTH_CHECK")
        self._write_status("RUNNING")
        restart_delay = 5
        while not self.stop_requested:
            if self.child is None or self.child.poll() is not None:
                self._write_status("CHILD_EXITED_RESTARTING",
                                   next_retry_seconds=restart_delay)
                if self._start_child(self.active_root):
                    restart_delay = 5
                else:
                    self._write_status("CHILD_RESTART_FAILED",
                                       next_retry_seconds=restart_delay)
                    time.sleep(restart_delay)
                    restart_delay = min(restart_delay * 2, 300)
                    continue
            self._process_request()
            time.sleep(self.poll_seconds)
        self._stop_child()
        self._write_status("STOPPED")


def main() -> None:
    supervisor = ActivationSupervisor()
    lock_path = supervisor.activation_dir / "supervisor.lock"
    with lock_path.open("a+") as lock:
        try:
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise ActivationRejected("ACTIVATION_SUPERVISOR_ALREADY_RUNNING") from exc

        def stop(*_args: Any) -> None:
            supervisor.stop_requested = True
        signal.signal(signal.SIGTERM, stop)
        signal.signal(signal.SIGINT, stop)
        supervisor.run_forever()


if __name__ == "__main__":
    main()
