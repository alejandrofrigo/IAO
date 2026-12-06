from __future__ import annotations

import pytest

from tools.configure_pages_api import normalize_origin, render_config


def test_missing_origin_keeps_public_chat_fail_closed() -> None:
    config = render_config("")
    assert 'window.IAO_API_BASE = "";' in config
    assert 'window.IAO_BACKEND_STATUS = "BLOCKED_HOST_REQUIRED";' in config
    assert "IAO_BACKEND_NOT_CONNECTED" in config


def test_valid_https_origin_is_normalized_and_not_claimed_live() -> None:
    assert normalize_origin(" https://API.Example.org/ ") == "https://api.example.org"
    config = render_config("https://api.example.org")
    assert 'window.IAO_API_BASE = "https://api.example.org";' in config
    assert "ORIGIN_CONFIGURED_UNVERIFIED" in config
    assert "BLOCKED_HOST_REQUIRED" not in config


@pytest.mark.parametrize(
    "value",
    [
        "http://api.example.org",
        "https://user:pass@api.example.org",
        "https://api.example.org/v1",
        "https://api.example.org?token=x",
        "https://api.example.org#fragment",
        "https://api.example.org:8443",
        "//api.example.org",
        "https://127.0.0.1",
        "https://10.0.0.8",
        "https://192.168.1.20",
        "https://[::1]",
        "https://localhost",
        "https://api.local",
        "https://api.internal",
        "https://127.1",
        "https://0177.0.0.1",
        "https://2130706433",
        "https://0x7f000001",
        "https://0x7f.0x1",
    ],
)
def test_non_origin_or_unsafe_url_is_rejected(value: str) -> None:
    with pytest.raises(ValueError):
        normalize_origin(value)


def test_api_path_builder_restricts_paths() -> None:
    config = render_config("https://api.example.org")
    assert 'value.startsWith("/v1/")' in config
    assert 'value.startsWith("/health/")' in config
    assert "IAO_API_PATH_NOT_ALLOWED" in config
