from __future__ import annotations

import json

from omega import federation_discovery


def test_github_discovery_returns_disabled_without_network_access(monkeypatch, tmp_path):
    monkeypatch.delenv("IAO_FEDERATION_GITHUB_DISCOVERY_ENABLED", raising=False)

    def forbidden_request(*_args, **_kwargs):
        raise AssertionError("GitHub must not be contacted by default")

    monkeypatch.setattr(federation_discovery, "_request_json", forbidden_request)
    result = federation_discovery.discover_once(tmp_path)

    assert result == {
        "queries": 0,
        "repositories": 0,
        "errors": 0,
        "status": "DISABLED_BY_DEFAULT",
    }
    events = (tmp_path / "federation-discovery.jsonl").read_text(encoding="utf-8")
    assert "EXPLICIT_OPT_IN_REQUIRED" in events


def test_github_discovery_runs_only_after_explicit_local_opt_in(monkeypatch, tmp_path):
    monkeypatch.setenv("IAO_FEDERATION_GITHUB_DISCOVERY_ENABLED", "true")
    calls = []

    def empty_search(url, timeout=12):
        calls.append(url)
        return {"items": []}

    monkeypatch.setattr(federation_discovery, "_request_json", empty_search)
    result = federation_discovery.discover_once(tmp_path)

    assert result == {"queries": 2, "repositories": 0, "errors": 0}
    assert len(calls) == 2
    assert all(url.startswith("https://api.github.com/search/repositories?") for url in calls)
