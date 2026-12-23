"""Create and load durable runtime authentication/audit secrets.

Secrets are generated only inside the persistent state volume, never committed
to source control or printed. Operator root keys remain separately controlled
by OperatorIdentityAuthority and are never silently generated on behalf of an
unverified human operator.
"""
from __future__ import annotations

import os
import secrets
import stat
from pathlib import Path
from typing import MutableMapping

_SECRET_BYTES = 48
_MIN_SECRET_LENGTH = 32


class RuntimeSecretError(RuntimeError):
    """Stable, non-sensitive runtime secret initialization error."""


def _read_or_create(path: Path) -> str:
    if path.is_symlink():
        raise RuntimeSecretError("RUNTIME_SECRET_SYMLINK_REFUSED")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except FileNotFoundError:
        value = secrets.token_urlsafe(_SECRET_BYTES)
        create_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(str(path), create_flags, 0o600)
        except FileExistsError:
            return _read_or_create(path)
        try:
            os.write(fd, value.encode("ascii"))
            os.fsync(fd)
            os.fchmod(fd, 0o600)
        finally:
            os.close(fd)
        return value

    try:
        metadata = os.fstat(fd)
        if not stat.S_ISREG(metadata.st_mode):
            raise RuntimeSecretError("RUNTIME_SECRET_NOT_REGULAR_FILE")
        os.fchmod(fd, 0o600)
        chunks: list[bytes] = []
        while True:
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            chunks.append(chunk)
            if sum(map(len, chunks)) > 4096:
                raise RuntimeSecretError("RUNTIME_SECRET_INVALID_LENGTH")
        try:
            value = b"".join(chunks).decode("ascii")
        except UnicodeDecodeError:
            raise RuntimeSecretError("RUNTIME_SECRET_INVALID_ENCODING") from None
    finally:
        os.close(fd)
    if len(value) < _MIN_SECRET_LENGTH or len(value) > 4096:
        raise RuntimeSecretError("RUNTIME_SECRET_INVALID_LENGTH")
    return value


def ensure_runtime_secrets(
    state_dir: str | Path,
    environ: MutableMapping[str, str] | None = None,
) -> dict[str, str]:
    """Populate process environment from configured secrets or durable generated keys.

    Existing environment values take precedence and are validated but never
    written to disk. Missing values are generated once and persisted with
    owner-only permissions. The returned mapping contains names, not values.
    """
    env = os.environ if environ is None else environ
    root = Path(state_dir).expanduser()
    if root.is_symlink():
        raise RuntimeSecretError("RUNTIME_STATE_DIR_SYMLINK_REFUSED")
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not root.is_dir():
        raise RuntimeSecretError("RUNTIME_STATE_DIR_INVALID")
    os.chmod(root, 0o700)

    secret_dir = root / "secrets"
    if secret_dir.is_symlink():
        raise RuntimeSecretError("RUNTIME_SECRET_DIR_SYMLINK_REFUSED")
    secret_dir.mkdir(mode=0o700, exist_ok=True)
    if not secret_dir.is_dir():
        raise RuntimeSecretError("RUNTIME_SECRET_DIR_INVALID")
    os.chmod(secret_dir, 0o700)

    production = env.get("APP_ENV", "development") == "production"
    token_name = "OMEGA_TOKEN_KEY" if production else "OMEGA_DEV_TOKEN_KEY"
    names = {
        token_name: secret_dir / "omega-token.key",
        "AUDIT_HMAC_KEY": secret_dir / "audit-hmac.key",
    }
    for name, path in names.items():
        configured = env.get(name, "")
        if configured:
            if len(configured) < _MIN_SECRET_LENGTH:
                raise RuntimeSecretError(name + "_MISSING_OR_TOO_SHORT")
            continue
        env[name] = _read_or_create(path)
    return {"state": "READY", "generated_or_loaded": ",".join(sorted(names))}
