import pytest

from tools.iao_peer_package_mirror import (
    DISABLED_REASON,
    _allowed_url,
    mirror_once,
)


def test_no_http_or_hosted_url_is_a_valid_sovereign_package_source():
    assert not _allowed_url("https://github.com/owner/repo/releases/file.zip")
    assert not _allowed_url("https://example.com/package.zip")
    assert not _allowed_url("http://" + "a" * 56 + ".onion/package.zip")


def test_legacy_mirror_fails_closed_without_network_access():
    with pytest.raises(RuntimeError, match=DISABLED_REASON):
        mirror_once(None, None, None, set())
