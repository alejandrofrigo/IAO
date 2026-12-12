"""Atomic, reversible pointer switching for independently promoted IAOGPT releases.

This supervisor changes only a node-local active-release pointer. A caller must
supply a health command from trusted node configuration, never from GPT output.
The running service must be launched through this pointer for activation to
affect it; this module does not claim to restart an external service by itself.
"""
from __future__ import annotations

import base64
import hashlib
import json as json_module
import json
import os
import re
import subprocess
import time
from pathlib import Path
from typing import Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization

from omega.federation_identity import load_or_create_key

PROMOTION_DOMAIN = b"IAOGPT_PEER_RELEASE_ATTESTATION_V1\x00"


class ActivationRejected(RuntimeError):
    pass


class ReleaseActivationSupervisor:
    def __init__(self, state_dir: str | Path, *, timeout_seconds: int = 45):
        self.state_dir = Path(state_dir).expanduser().resolve()
        self.releases = (self.state_dir / "releases").resolve()
        self.releases.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.active = self.state_dir / "federation" / "active-release"
        self.history = self.state_dir / "federation" / "activation-history"
        self.history.mkdir(parents=True, exist_ok=True, mode=0o700)
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int) or not 1 <= timeout_seconds <= 180:
            raise ActivationRejected("HEALTH_TIMEOUT_OUT_OF_RANGE")
        self.timeout_seconds = timeout_seconds

    def _release(self, value: str | Path) -> Path:
        raw_path = Path(value).expanduser()
        if raw_path.is_symlink():
            raise ActivationRejected("RELEASE_PATH_SYMLINK")
        path = raw_path.resolve(strict=True)
        if not path.is_dir() or not path.is_relative_to(self.releases):
            raise ActivationRejected("RELEASE_OUTSIDE_LOCAL_PROMOTED_STORE")
        digest = path.name
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ActivationRejected("RELEASE_DIGEST_DIRECTORY_INVALID")
        metadata = path / "promotion.json"
        if metadata.is_symlink() or not metadata.is_file():
            raise ActivationRejected("SIGNED_RELEASE_METADATA_MISSING")
        try:
            envelope = json.loads(metadata.read_text(encoding="utf-8"))
            signature = base64.b64decode(envelope.pop("signature"), validate=True)
            local_key = load_or_create_key(self.state_dir / "federation-node-ed25519.key")
            local_public = local_key.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw,
            )
            trusted = {}
            trust_path = Path(os.environ.get(
                "IAO_TRUSTED_PEERS_FILE",
                str(self.state_dir / "federation" / "trusted-peer-keys.json"),
            ))
            if trust_path.is_file() and not trust_path.is_symlink():
                trust_doc = json_module.loads(trust_path.read_text(encoding="utf-8"))
                if trust_doc.get("schema") == "IAOGPT_TRUSTED_PEERS_V1":
                    for item in trust_doc.get("peers", []):
                        if isinstance(item, dict) and item.get("enabled") is True:
                            node_id, encoded = item.get("node_id"), item.get("public_key")
                            if isinstance(node_id, str) and isinstance(encoded, str):
                                try:
                                    raw = bytes.fromhex(encoded)
                                    if len(raw) == 32 and hashlib.sha256(raw).hexdigest()[:16] == node_id:
                                        trusted[node_id] = raw
                                except ValueError:
                                    continue
            signer_id = envelope.get("promoted_by")
            signer_raw = local_public if signer_id == hashlib.sha256(local_public).hexdigest()[:16] else trusted.get(signer_id)
            if signer_raw is None:
                raise ActivationRejected("RELEASE_SIGNER_NOT_TRUSTED_BY_THIS_NODE")
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
            Ed25519PublicKey.from_public_bytes(signer_raw).verify(
                signature, PROMOTION_DOMAIN + json.dumps(
                    envelope, sort_keys=True, separators=(",", ":"), ensure_ascii=False
                ).encode()
            )
            manifest = envelope["manifest"]
            if manifest.get("manifest_digest") != digest:
                raise ActivationRejected("RELEASE_MANIFEST_DIGEST_MISMATCH")
            for item in manifest["files"]:
                relative = Path(item["path"])
                if relative.is_absolute() or ".." in relative.parts:
                    raise ActivationRejected("RELEASE_FILE_PATH_INVALID")
                current = path
                for part in relative.parts:
                    current = current / part
                    if current.is_symlink():
                        raise ActivationRejected("RELEASE_FILE_SYMLINK")
                target = path / relative
                if (not target.is_file()
                        or not target.resolve().is_relative_to(path)):
                    raise ActivationRejected("RELEASE_FILE_MISSING_OR_ESCAPES")
                if hashlib.sha256(target.read_bytes()).hexdigest() != item.get("sha256"):
                    raise ActivationRejected("RELEASE_FILE_DIGEST_MISMATCH")
        except (OSError, ValueError, KeyError, TypeError, InvalidSignature) as exc:
            if isinstance(exc, ActivationRejected):
                raise
            raise ActivationRejected("SIGNED_RELEASE_VERIFICATION_FAILED") from exc
        return path

    def activate(
        self, release_path: str | Path, *,
        health_command: Sequence[str], environment: dict[str, str] | None = None,
    ) -> dict[str, object]:
        release = self._release(release_path)
        if (not isinstance(health_command, (list, tuple)) or not health_command
                or len(health_command) > 16
                or any(not isinstance(part, str) or not part or len(part) > 512
                       or part.startswith("-") and part in {"--config", "--eval"} for part in health_command)):
            raise ActivationRejected("TRUSTED_HEALTH_COMMAND_REQUIRED")
        if any("\x00" in part for part in health_command):
            raise ActivationRejected("HEALTH_COMMAND_INVALID")
        previous = None
        if self.active.is_symlink():
            previous = os.readlink(self.active)
        elif self.active.exists():
            raise ActivationRejected("ACTIVE_RELEASE_POINTER_NOT_SYMLINK")
        temp = self.active.with_name("active-release.next")
        if temp.exists() or temp.is_symlink():
            raise ActivationRejected("ACTIVE_POINTER_TEMP_COLLISION")
        relative = os.path.relpath(release, self.active.parent)
        os.symlink(relative, temp)
        os.replace(temp, self.active)
        started = time.time()
        try:
            completed = subprocess.run(
                list(health_command), stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                timeout=self.timeout_seconds, check=False,
                text=True, encoding="utf-8", errors="replace",
                env={**os.environ, **(environment or {}),
                     "IAO_ACTIVE_RELEASE": str(self.active.resolve(strict=True))},
            )
            healthy = completed.returncode == 0
            health_code = completed.returncode
        except subprocess.TimeoutExpired:
            healthy = False
            health_code = 124
        if not healthy:
            rollback_temp = self.active.with_name("active-release.rollback")
            rollback_temp.unlink(missing_ok=True)
            if previous is None:
                self.active.unlink(missing_ok=True)
            else:
                os.symlink(previous, rollback_temp)
                os.replace(rollback_temp, self.active)
            return {
                "status": "ROLLED_BACK",
                "active_release": str(self.active.resolve()) if self.active.is_symlink() else None,
                "failed_release": str(release),
                "health_exit_code": health_code,
                "duration_seconds": round(time.time() - started, 3),
            }
        receipt = self.history / f"{int(time.time() * 1000)}-{release.name}.json"
        receipt.write_text(
            '{"status":"HEALTHY_POINTER_SWITCH","release_digest":"' + release.name
            + '","previous":"' + (previous or "") + '","activated_at":'
            + repr(time.time()) + '}',
            encoding="utf-8",
        )
        os.chmod(receipt, 0o600)
        return {
            "status": "HEALTHY_POINTER_SWITCH",
            "active_release": str(self.active.resolve()),
            "previous_release": previous,
            "health_exit_code": 0,
            "duration_seconds": round(time.time() - started, 3),
            "receipt": str(receipt),
            "service_restart": "NOT_PERFORMED_CALLER_MUST_USE_ACTIVE_RELEASE_POINTER",
        }
