import tempfile
from pathlib import Path
from omega.autonomous_core import AutonomousCore

def test_execution_and_persistence():
    with tempfile.TemporaryDirectory() as tmp:
        core = AutonomousCore(tmp)
        task = core.submit("self_check")
        result = core.run_one()
        assert result["id"] == task["id"]
        assert result["status"] == "COMPLETED"
        assert AutonomousCore(tmp).status()["task_states"]["COMPLETED"] == 1

def test_unknown_task_rejected():
    with tempfile.TemporaryDirectory() as tmp:
        core = AutonomousCore(tmp)
        try:
            core.submit("arbitrary_shell")
        except Exception as exc:
            assert "NOT_ALLOWED" in str(exc)
        else:
            raise AssertionError("unapproved task accepted")

def test_audit_created():
    with tempfile.TemporaryDirectory() as tmp:
        core = AutonomousCore(tmp)
        core.submit("capability_scan")
        core.cycle()
        assert Path(tmp, "events.jsonl").exists()

def test_worker_startup_recovers_interrupted_tasks():
    import json

    with tempfile.TemporaryDirectory() as tmp:
        core = AutonomousCore(tmp)
        task = core.submit("self_check")
        data = json.loads(Path(tmp, "tasks.json").read_text("utf-8"))
        data["tasks"][0]["status"] = "RUNNING"
        Path(tmp, "tasks.json").write_text(json.dumps(data), encoding="utf-8")

        # A stopped worker still performs startup reconciliation before polling.
        core.stop_event.set()
        core.serve(interval=1)

        recovered = json.loads(Path(tmp, "tasks.json").read_text("utf-8"))
        assert recovered["tasks"][0]["id"] == task["id"]
        assert recovered["tasks"][0]["status"] == "QUEUED"
        events = Path(tmp, "events.jsonl").read_text("utf-8")
        assert "TASK_RECOVERED" in events
        assert "WORKER_STARTUP_RECOVERY_COMPLETED" in events


def test_stale_worker_cannot_overwrite_recovered_task(tmp_path):
    core = AutonomousCore(tmp_path)
    task = core.submit("self_check")

    def interrupted_execution(_task):
        # Simulate another recovery owner taking over while this worker is executing.
        core.recover_interrupted_tasks()
        return {"stale": True}

    core._execute = interrupted_execution
    result = core.run_one()

    assert result["id"] == task["id"]
    assert result["status"] == "QUEUED"
    assert result.get("result") is None


def test_peer_discovery_research_is_read_only_and_requires_explicit_opt_in(tmp_path, monkeypatch):
    import json
    import omega.adapters.model as model

    monkeypatch.setenv("IAO_OPENAI_AUTONOMOUS_PEER_RESEARCH", "true")
    monkeypatch.setenv("OPENAI_ENABLE_WEB_SEARCH", "true")
    seen = []

    def transport(url, headers, body, timeout):
        seen.append((url, json.loads(body)))
        return 200, json.dumps({"output_text": "Candidate: example peer; source: https://example.org"}).encode()

    adapter = model.OpenAIResponsesAdapter(
        "gpt-4.1-mini", "TESTKEY-IAO-NOT-REAL", enable_web_search=True,
        transport=transport,
    )
    monkeypatch.setattr(model, "adapter_from_env", lambda _env: adapter)
    core = AutonomousCore(tmp_path)
    task = core.submit("peer_discovery_research", {"query": "public libp2p peers"})
    result = core.run_one()
    assert result["id"] == task["id"]
    assert result["status"] == "COMPLETED"
    assert result["result"]["classification"] == "UNTRUSTED_READ_ONLY_RESEARCH"
    assert result["result"]["peer_admission_performed"] is False
    assert result["result"]["network_dials_performed"] is False
    assert result["result"]["federation_policy_changed"] is False
    assert seen[0][0] == "https://api.openai.com/v1/responses"
    assert seen[0][1]["tools"] == [{"type": "web_search"}]
    assert seen[0][1]["store"] is False


def test_peer_discovery_research_is_blocked_without_explicit_opt_in(tmp_path, monkeypatch):
    monkeypatch.delenv("IAO_OPENAI_AUTONOMOUS_PEER_RESEARCH", raising=False)
    core = AutonomousCore(tmp_path)
    core.submit("peer_discovery_research", {"query": "independent peers"})
    result = core.run_one()
    assert result["status"] == "FAILED"
    assert result["result"]["message"] == "OPENAI_AUTONOMOUS_PEER_RESEARCH_NOT_ENABLED"


def test_peer_discovery_research_rejects_unbounded_queries(tmp_path):
    core = AutonomousCore(tmp_path)
    try:
        core.submit("peer_discovery_research", {"query": "x" * 501})
    except Exception as exc:
        assert "INVALID_PEER_RESEARCH_QUERY" in str(exc)
    else:
        raise AssertionError("unbounded research query accepted")
