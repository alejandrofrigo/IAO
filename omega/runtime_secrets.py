"""Persistent first-boot secrets for a single IAO runtime."""
from __future__ import annotations
import os
import secrets
import stat
from pathlib import Path


def load_or_create_secret(path: str | Path, *, length: int = 32) -> str:
    """Load a stable local secret or atomically create one without following symlinks."""
    if length < 32:
        raise ValueError("RUNTIME_SECRET_LENGTH_TOO_SHORT")
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if target.parent.is_symlink() or target.is_symlink():
        raise RuntimeError("RUNTIME_SECRET_SYMLINK_REFUSED")
    os.chmod(target.parent, 0o700)

    def read_existing() -> str:
        fd = os.open(str(target), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise RuntimeError("RUNTIME_SECRET_NOT_REGULAR_FILE")
            raw = os.read(fd, length + 2)
        finally:
            os.close(fd)
        if len(raw) != length:
            raise RuntimeError("RUNTIME_SECRET_INVALID_LENGTH")
        os.chmod(target, 0o600)
        return raw.hex()

    if target.exists():
        return read_existing()
    raw = secrets.token_bytes(length)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(target), flags, 0o600)
    except FileExistsError:
        if target.is_symlink() or not target.is_file():
            raise RuntimeError("RUNTIME_SECRET_PATH_INVALID")
        return read_existing()
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        directory_fd = os.open(str(target.parent), os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    except Exception:
        try:
            target.unlink()
        except OSError:
            pass
        raise
    os.chmod(target, 0o600)
    return raw.hex()
