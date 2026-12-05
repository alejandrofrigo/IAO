from __future__ import annotations

import json

import pytest

from omega import llm_router
from omega.federation_ledger import FederationLedger


def test_successful_federated_exchange_is_durably_audited_without_prompt_or_reply(
    monkeypatch, tmp_path,
):
    monkeypatch.setenv("IAO_STATE_DIR", str(tmp_path))
    monkeypatch.setattr(llm_router, "STATE", tmp_path / "llm-health.json")
    messages = [{"role": "user", "content": "private question text"}]
    results = [{
        "peer_id": "0123456789abcdef",
        "provider_id": "federated:0123456789abcdef:model-a",
        "model": "model-a",
        "upstream_model": "remote-model-a",
        "reply": "private answer text",
    }]

    exchange_ids = llm_router._record_federated_successes(results, messages)

    assert len(exchange_ids) == 1
    ledger_path = tmp_path / "federation-audit.jsonl"
    ledger = FederationLedger(ledger_path, tmp_path / "federation-audit.key")
    assert ledger.verify() == (True, None)
    record = json.loads(ledger_path.read_text(encoding="utf-8").splitlines()[0])
    assert record["event_type"] == "FEDERATED_GPT_EXCHANGE_SUCCEEDED"
    assert record["details"]["exchange_id"] == exchange_ids[0]
    assert record["details"]["peer_id"] if "peer_id" in record["details"] else record["subject"] == results[0]["peer_id"]
    assert "private question text" not in ledger_path.read_text(encoding="utf-8")
    assert "private answer text" not in ledger_path.read_text(encoding="utf-8")
    health = json.loads((tmp_path / "llm-health.json").read_text(encoding="utf-8"))
    assert health[results[0]["provider_id"]]["last_success"] > 0


def test_tampered_federation_ledger_blocks_health_success(monkeypatch, tmp_path):
    monkeypatch.setenv("IAO_STATE_DIR", str(tmp_path))
    monkeypatch.setattr(llm_router, "STATE", tmp_path / "llm-health.json")
    ledger_path = tmp_path / "federation-audit.jsonl"
    ledger = FederationLedger(ledger_path, tmp_path / "federation-audit.key")
    ledger.append("system", "TEST", "peer")
    ledger_path.write_text('{"tampered":true}\\n', encoding="utf-8")

    with pytest.raises(Exception):
        llm_router._record_federated_successes([{
            "peer_id": "0123456789abcdef",
            "provider_id": "federated:0123456789abcdef:model-a",
            "model": "model-a",
            "reply": "reply",
        }], [{"role": "user", "content": "question"}])

    assert not (tmp_path / "llm-health.json").exists()
