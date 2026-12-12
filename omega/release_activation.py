"""Atomic, reversible pointer switching for independently promoted IAOGPT releases.

This supervisor changes only a node-local active-release pointer. A caller must
supply a health command from trusted node configuration, never from GPT output.
The running service must be launched through this pointer for activation to
affect it; this module does not claim to restart an external service by itself.
"""
from __future__ import annotations

import os
import re
import subprocess
import time
from pathlib import Path
from typing import Sequence


class ActivationRejected(RuntimeError):
    pass


class ReleaseActivationSupervisor:
    def __init__(self, state_dir: str | Path, *, timeout_seconds: int = 45):
        self.state_dir = Path(state_dir).expanduser().resolve()
        self.releases = (self.state_dir / "federation" / "releases").resolve()
        self.releases.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.active = self.state_dir / "federation" / "active-release"
        self.history = self.state_dir / "federation" / "activation-history"
        self.history.mkdir(parents=True, exist_ok=True, mode=0o700)
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int) or not 1 <= timeout_seconds <= 180:
            raise ActivationRejected("HEALTH_TIMEOUT_OUT_OF_RANGE")
        self.timeout_seconds = timeout_seconds

    def _release(self, value: str | Path) -> Path:
        path = Path(value).expanduser().resolve(strict=True)
        if not path.is_dir() or path.is_symlink() or not path.is_relative_to(self.releases):
            raise ActivationRejected("RELEASE_OUTSIDE_LOCAL_PROMOTED_STORE")
        digest = path.name
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ActivationRejected("RELEASE_DIGEST_DIRECTORY_INVALID")
        metadata = path / "release.json"
        if metadata.is_symlink() or not metadata.is_file():
            raise ActivationRejected("SIGNED_RELEASE_METADATA_MISSING")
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
