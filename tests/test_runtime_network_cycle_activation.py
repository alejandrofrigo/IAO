from __future__ import annotations

import json
from types import SimpleNamespace

from omega.self_evolution_runtime import build_engine


class EmptyModel:
    def chat_with_metadata(self, _messages):
        return {"reply": json.dumps({"actions": []})}


class Authority:
    def assert_production_identity_ready(self):
        return None


def test_runtime_runs_peer_exchange_stage_every_cycle_and_derives_state_path(tmp_path, monkeypatch):
    import omega.sovereign_cycle_network as network

    state_dir = tmp_path / "persistent-state"
    report_dir = state_dir / "federation" / "libp2p"
    report_dir.mkdir(parents=True)
    (report_dir / "federation-report.json").write_text(
        json.dumps({"verified_connections": []}), encoding="utf-8"
    )
    observed = {}

    def fake_stage(discovery, *, environ):
        observed["discovery"] = discovery
        observed["state_dir"] = environ.get("IAO_STATE_DIR")
        observed["persistent"] = environ.get("IAO_P2P_PERSISTENT_RUNTIME")
        return {"status": "SKIPPED_EPHEMERAL_RUNTIME", "attempted": 0}

    monkeypatch.setattr(network, "execute_network_stage", fake_stage)
    monkeypatch.delenv("IAO_STATE_DIR", raising=False)
    monkeypatch.delenv("IAO_P2P_PERSISTENT_RUNTIME", raising=False)
    monkeypatch.delenv("IAO_GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GH_TOKEN", raising=False)

    service = SimpleNamespace(model=EmptyModel(), operator_identity_authority=Authority())
    engine = build_engine(state_dir, service, tmp_path / "tor")
    result = engine.run_cycle()

    peer_action = next(item for item in result["results"] if item["kind"] == "peer_discovery")
    assert peer_action["state"] == "SUCCEEDED"
    assert peer_action["result"]["network_stage"]["status"] == "SKIPPED_EPHEMERAL_RUNTIME"
    assert observed["state_dir"] == str(state_dir)
    assert observed["discovery"] == {"verified_connections": []}
    assert observed["persistent"] is None


def test_runtime_peer_stage_does_not_claim_durable_replication_or_recovery(tmp_path, monkeypatch):
    import omega.sovereign_cycle_network as network

    state_dir = tmp_path / "state"
    (state_dir / "federation" / "libp2p").mkdir(parents=True)
    (state_dir / "federation" / "libp2p" / "federation-report.json").write_text(
        json.dumps({"verified_connections": []}), encoding="utf-8"
    )
    monkeypatch.delenv("IAO_P2P_PERSISTENT_RUNTIME", raising=False)
    monkeypatch.delenv("IAO_GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GH_TOKEN", raising=False)
    service = SimpleNamespace(model=EmptyModel(), operator_identity_authority=Authority())
    engine = build_engine(state_dir, service, tmp_path / "tor")
    result = engine.run_cycle()
    peer_action = next(item for item in result["results"] if item["kind"] == "peer_discovery")
    stage = peer_action["result"]["network_stage"]
    assert stage["status"] == "SKIPPED_EPHEMERAL_RUNTIME"
    assert stage["durable_replication_verified"] is False
    assert stage["source_loss_recovery_verified"] is False
