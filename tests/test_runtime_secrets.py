import stat
import pytest
from omega.runtime_secrets import load_or_create_secret


def test_runtime_secret_is_persistent_and_private(tmp_path):
    path = tmp_path / "state" / "runtime-auth.key"
    first = load_or_create_secret(path)
    assert len(first) == 64
    assert load_or_create_secret(path) == first
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700


def test_runtime_secret_refuses_symlink(tmp_path):
    target = tmp_path / "outside"
    target.write_bytes(b"x" * 32)
    path = tmp_path / "state" / "secret"
    path.parent.mkdir()
    path.symlink_to(target)
    with pytest.raises(RuntimeError, match="RUNTIME_SECRET_SYMLINK_REFUSED"):
        load_or_create_secret(path)


def test_runtime_secret_refuses_corrupt_existing_file(tmp_path):
    path = tmp_path / "secret"
    path.write_bytes(b"short")
    with pytest.raises(RuntimeError, match="RUNTIME_SECRET_INVALID_LENGTH"):
        load_or_create_secret(path)


def test_runtime_secret_rejects_weak_length(tmp_path):
    with pytest.raises(ValueError, match="RUNTIME_SECRET_LENGTH_TOO_SHORT"):
        load_or_create_secret(tmp_path / "secret", length=16)
