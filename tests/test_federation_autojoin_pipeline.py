from tools import iao_federation_autojoin as autojoin


def test_legacy_autojoin_cli_never_reads_feeds_or_enrolls_peers():
    result = autojoin.run_once()
    assert result["status"] == "PERMANENTLY_DISABLED_P2P_ONLY"
    assert result["automatic_enrollment_performed"] is False
    assert result["enrolled"] == 0
    assert result["discovery"]["enrollment_performed"] is False
