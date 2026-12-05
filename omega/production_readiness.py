"""Production readiness evidence; never infer durability from a writable directory."""
from __future__ import annotations

import os
from pathlib import Path

from omega.worker_heartbeat import read_worker_heartbeat


def _unescape_mount_path(value: str) -> str:
    return (
        value.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
    )


def persistent_mount_status(state_dir: str | Path) -> dict:
    path = Path(state_dir)
    if path.is_symlink():
        return {"ready": False, "reason": "STATE_PATH_SYMLINK"}
    try:
        resolved = str(path.resolve(strict=False))
        lines = Path("/proc/self/mountinfo").read_text(encoding="utf-8").splitlines()
    except OSError:
        return {"ready": False, "reason": "MOUNT_INFORMATION_UNAVAILABLE"}
    matches = []
    for line in lines:
        try:
            before, after = line.split(" - ", 1)
            fields = before.split()
            fs_type = after.split()[0]
            mountpoint = _unescape_mount_path(fields[4])
        except (ValueError, IndexError):
            continue
        if resolved == mountpoint or resolved.startswith(mountpoint.rstrip("/") + "/"):
            matches.append((len(mountpoint), mountpoint, fs_type))
    if not matches:
        return {"ready": False, "reason": "STATE_NOT_ON_MOUNTED_VOLUME"}
    _length, mountpoint, fs_type = max(matches)
    persistent = (
        mountpoint != "/"
        and fs_type not in {"overlay", "tmpfs", "devtmpfs", "ramfs"}
    )
    return {
        "ready": persistent,
        "mountpoint": mountpoint,
        "filesystem": fs_type,
        "reason": "PERSISTENT_MOUNT_CONFIRMED" if persistent else "EPHEMERAL_FILESYSTEM",
    }


def worker_status(state_dir: str | Path, *, max_age_seconds: float = 45.0) -> dict:
    return read_worker_heartbeat(state_dir, max_age_seconds=max_age_seconds)
