from __future__ import annotations

import json

from tools import iao_federation_autojoin as autojoin


def test_discovery_worker_invokes_verified_autojoin_and_persists_report(monkeypatch, tmp_path):
    candidate_id = "a" * 24

    class FakeRegistry:
        def __init__(self, _path):
            pass

        def list_candidates(self):
            return [{
                "candidate_id": candidate_id,
                "endpoint": "https://peer.example.org/fed/v1/message",
                "source": "signed-feed",
            }]

    class FakeNode:
        peers = {
            "0123456789abcdef": {
                "revoked": False,
                "lease_expires_at": 4_102_444_800,
                "capabilities": ["llm.openai_compatible.chat_completions"],
            }
        }

    monkeypatch.setattr(autojoin, "CandidateRegistry", FakeRegistry)
    monkeypatch.setattr(autojoin.discovery_runtime, "cycle", lambda: {
        "active_authorized_feeds": 1, "new_candidates": 1, "errors": 0,
    })
    monkeypatch.setattr(autojoin, "run_p2p_discovery", lambda: {
        "status": "DISCOVERY_COMPLETED", "routing_peers_discovered": 3,
        "persisted_new_peers": 2, "enrollment_performed": False,
        "capabilities_granted": [],
    })
    monkeypatch.setattr(autojoin.federation_runtime, "load", lambda *_: {"enabled": True})
    monkeypatch.setattr(autojoin.federation_runtime, "make_node", lambda _policy: FakeNode())
    monkeypatch.setattr(autojoin, "run_discovered_cycle", lambda _node, _state, registry: {
        "status": "COMPLETED", "checked": 1, "enrolled": 1, "failed": 0,
        "inbound_capabilities_granted": 0,
    })
    monkeypatch.setattr(autojoin, "STATE", tmp_path)
    monkeypatch.setattr(autojoin, "REGISTRY", tmp_path / "candidates.json")
    monkeypatch.setattr(autojoin, "AUTOJOIN_REGISTRY", tmp_path / "autojoin.json")
    monkeypatch.setattr(autojoin, "REPORT", tmp_path / "report.json")

    result = autojoin.run_once()

    inventory = json.loads((tmp_path / "autojoin.json").read_text(encoding="utf-8"))
    report = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    assert inventory["candidates"][candidate_id]["origin"] == "https://peer.example.org"
    assert result["automatic_enrollment_performed"] is True
    assert result["active_peer_count"] == 1
    assert result["p2p_dht"]["routing_peers_discovered"] == 3
    assert report["enrolled"] == 1


def test_discovery_worker_fails_closed_when_federation_policy_is_disabled(monkeypatch, tmp_path):
    monkeypatch.setattr(autojoin, "CandidateRegistry", lambda _path: type(
        "EmptyRegistry", (), {"list_candidates": lambda self: []}
    )())
    monkeypatch.setattr(autojoin.discovery_runtime, "cycle", lambda: {"new_candidates": 0})
    monkeypatch.setattr(autojoin, "run_p2p_discovery", lambda: {
        "status": "BOOTSTRAP_UNAVAILABLE", "enrollment_performed": False,
        "capabilities_granted": [],
    })
    monkeypatch.setattr(autojoin.federation_runtime, "load", lambda *_: {"enabled": False})
    monkeypatch.setattr(autojoin, "STATE", tmp_path)
    monkeypatch.setattr(autojoin, "REGISTRY", tmp_path / "candidates.json")
    monkeypatch.setattr(autojoin, "AUTOJOIN_REGISTRY", tmp_path / "autojoin.json")
    monkeypatch.setattr(autojoin, "REPORT", tmp_path / "report.json")

    result = autojoin.run_once()

    assert result["status"] == "FEDERATION_POLICY_DISABLED"
    assert result["enrolled"] == 0
    assert result["automatic_enrollment_performed"] is False
