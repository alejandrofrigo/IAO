from pathlib import Path

import pytest

from omega.federation_autojoin import (
    DISABLED_REASON,
    run_cycle,
    start_federation_autojoin,
)


def test_legacy_http_autojoin_is_permanently_disabled(tmp_path):
    result = run_cycle(object(), Path(tmp_path))
    assert result["status"] == "PERMANENTLY_DISABLED_P2P_ONLY"
    assert result["admitted"] == 0
    assert start_federation_autojoin(object(), Path(tmp_path)) is False


def test_legacy_http_autojoin_cannot_be_enabled_by_configuration():
    from omega import federation_autojoin
    assert "urlopen" not in federation_autojoin.__dict__
    assert federation_autojoin.DISABLED_REASON == DISABLED_REASON
