"""Cross-platform protection for local federation identity and secret files.

POSIX peers use mode 0600 and O_NOFOLLOW where available. Windows peers use
reparse-point checks plus an explicit current-user-only ACL via icacls.
No network service or package provider is involved.
"""
from __future__ import annotations

import getpass
import os
from pathlib import Path
import stat
import subprocess


def _windows_principal() -> str:
    username = os.environ.get("USERNAME") or getpass.getuser()
    domain = os.environ.get("USERDOMAIN")
    return f"{domain}\\{username}" if domain else username


def secure_private_directory(path: str | Path) -> None:
    target = Path(path)
    if target.is_symlink() or not target.is_dir():
        raise RuntimeError("PRIVATE_DIRECTORY_PATH_REFUSED")
    if os.name == "nt":
        result = subprocess.run(
            ["icacls", str(target), "/inheritance:r", "/grant:r",
             f"{_windows_principal()}:(OI)(CI)F"],
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode != 0:
            raise RuntimeError("WINDOWS_PRIVATE_DIRECTORY_ACL_FAILED")
        return
    os.chmod(target, 0o700)
    if stat.S_IMODE(target.stat().st_mode) != 0o700:
        raise RuntimeError("PRIVATE_DIRECTORY_PERMISSION_HARDENING_FAILED")


def secure_private_file(path: str | Path, fd: int | None = None) -> None:
    target = Path(path)
    if target.is_symlink():
        raise RuntimeError("PRIVATE_FILE_SYMLINK_FORBIDDEN")
    secure_private_directory(target.parent)
    if os.name == "nt":
        reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
        metadata = os.lstat(target)
        if getattr(metadata, "st_file_attributes", 0) & reparse_flag:
            raise RuntimeError("PRIVATE_FILE_REPARSE_POINT_FORBIDDEN")
        result = subprocess.run(
            ["icacls", str(target), "/inheritance:r", "/grant:r", f"{_windows_principal()}:(F)"],
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode != 0:
            raise RuntimeError("WINDOWS_PRIVATE_FILE_ACL_FAILED")
        return
    if fd is not None and hasattr(os, "fchmod"):
        os.fchmod(fd, 0o600)
    else:
        os.chmod(target, 0o600)
    mode = stat.S_IMODE(os.fstat(fd).st_mode) if fd is not None else stat.S_IMODE(target.stat().st_mode)
    if mode != 0o600:
        raise RuntimeError("PRIVATE_FILE_PERMISSION_HARDENING_FAILED")


def open_private_file(path: str | Path, flags: int, mode: int = 0o600) -> int:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    secure_private_directory(target.parent)
    if target.is_symlink():
        raise RuntimeError("PRIVATE_FILE_SYMLINK_FORBIDDEN")
    safe_flags = flags | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    descriptor = os.open(target, safe_flags, mode)
    try:
        opened = os.fstat(descriptor)
        if not stat.S_ISREG(opened.st_mode):
            raise RuntimeError("PRIVATE_FILE_MUST_BE_REGULAR")
        current = os.lstat(target)
        reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
        if stat.S_ISLNK(current.st_mode) or (
            os.name == "nt" and getattr(current, "st_file_attributes", 0) & reparse_flag
        ):
            raise RuntimeError("PRIVATE_FILE_SYMLINK_FORBIDDEN")
        if (opened.st_dev, opened.st_ino) != (current.st_dev, current.st_ino):
            raise RuntimeError("PRIVATE_FILE_PATH_CHANGED_DURING_OPEN")
        secure_private_file(target, descriptor)
        return descriptor
    except Exception:
        os.close(descriptor)
        raise
