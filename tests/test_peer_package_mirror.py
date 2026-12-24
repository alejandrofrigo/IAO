from omega import release_distribution
from tools.iao_peer_package_mirror import _allowed_url
def test_mirror_accepts_only_github_https_and_v3_onion():
    assert _allowed_url("https://github.com/owner/repo/releases/file.zip")
    assert _allowed_url("http://" + "a" * 56 + ".onion/package.zip")
def test_mirror_rejects_redirect_targets_and_private_networks():
    assert not _allowed_url("https://127.0.0.1/private")
    assert not _allowed_url("https://example.com/package.zip")
    assert not _allowed_url("http://localhost:8080/package.zip")
