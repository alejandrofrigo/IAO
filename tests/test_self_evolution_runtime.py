from __future__ import annotations
import json
from omega.self_evolution_runtime import _model_plan, _tor_socks_ready, collect_observation
class Model:
    def __init__(self,reply): self.reply=reply
    def chat_with_metadata(self,messages): return {"reply":self.reply,"model_identity":{"identity_status":"test"}}
def test_model_plan_filters_non_allowlisted_actions():
    model=Model(json.dumps({"actions":[{"kind":"self_check","payload":{}},{"kind":"run_shell","payload":{"cmd":"unsafe"}},{"kind":"improvement_plan","payload":{"target":"mesh"}}]}))
    assert [a.kind for a in _model_plan(model,{"worker":{"healthy":True}})]==["self_check","improvement_plan"]
def test_model_plan_rejects_invalid_json():
    assert _model_plan(Model("not json"),{})==[]
def test_tor_probe_does_not_claim_onion_route():
    assert _tor_socks_ready("127.0.0.1",1,timeout=0.01) is False
def test_observation_does_not_fabricate_missing_services(tmp_path):
    class Authority:
        def assert_production_identity_ready(self): raise RuntimeError("not enrolled")
    state=collect_observation(tmp_path,authority=Authority(),tor_state_dir=tmp_path/"tor",tor_host="127.0.0.1",tor_port=1)
    assert state["worker"]["healthy"] is False
    assert state["cryptographic_authority"]["root_and_primary_device_ready"] is False
    assert state["tor"]["end_to_end_onion_route_verified"] is False
    assert state["libp2p"]["verified_consenting_peer_count"]==0

def test_model_plan_proposes_decentralized_repair_domains_and_code_staging():
    reply=json.dumps({"actions":[
        {"kind":"dht_durability","payload":{"target":"persistent-record-store"}},
        {"kind":"peer_discovery","payload":{"target":"independent-peers"}},
        {"kind":"stage_code_repair","payload":{"files":{"omega/tools/new_probe.py":{
            "expected_sha256":"","content":"VALUE = 1\n"}}}},
        {"kind":"execute_arbitrary_shell","payload":{"cmd":"unsafe"}},
    ]})
    actions=_model_plan(Model(reply),{"libp2p":{"verified_consenting_peer_count":0}})
    assert [a.kind for a in actions]==["dht_durability","peer_discovery","stage_code_repair"]
    assert actions[2].payload["files"]["omega/tools/new_probe.py"]["content"]=="VALUE = 1\n"


def test_build_engine_stages_gpt_repair_without_human_roundtrip(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from omega.self_evolution_runtime import build_engine
    repair_reply=json.dumps({"actions":[{
        "kind":"stage_code_repair","payload":{"files":{"omega/tools/automatic_fix.py":{
            "expected_sha256":"","content":"VALUE = 7\n"}}}
    }]})
    class Authority:
        def assert_production_identity_ready(self): return None
    model=Model(repair_reply)
    service=SimpleNamespace(model=model,operator_identity_authority=Authority())
    monkeypatch.setenv("IAO_REPAIR_WORKSPACE",str(tmp_path/"repair-workspace"))
    engine=build_engine(tmp_path/"state",service,tmp_path/"tor")
    result=engine.run_cycle()
    assert result["results"][0]["state"]=="SUCCEEDED"
    staged=tmp_path/"repair-workspace/omega/tools/automatic_fix.py"
    assert staged.read_text()=="VALUE = 7\n"
    assert result["results"][0]["result"]["execution"]=="STAGED_NOT_DEPLOYED"
    assert result["results"][0]["result"]["validation"]["status"]=="STATIC_VALIDATION_PASSED"


def test_model_plan_accepts_peer_promotion_and_recovery_actions():
    reply=json.dumps({"actions":[
        {"kind":"peer_promotion_check","payload":{"repair_id":"a"*32}},
        {"kind":"peer_recovery_check","payload":{}},
        {"kind":"run_shell","payload":{"cmd":"unsafe"}},
    ]})
    actions=_model_plan(Model(reply),{})
    assert [action.kind for action in actions]==[
        "peer_promotion_check","peer_recovery_check"
    ]


def test_runtime_automatically_qualifies_pending_repairs_before_peer_promotion(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from omega.repair_stager import CodeRepairStager
    from omega.self_evolution_runtime import build_engine
    workspace=tmp_path/"repair-workspace"
    target=workspace/"omega/tools/fix.py"
    target.parent.mkdir(parents=True)
    target.write_text("VALUE = 1\n")
    import hashlib
    before=hashlib.sha256(target.read_bytes()).hexdigest()
    CodeRepairStager(workspace).stage({"files":{
        "omega/tools/fix.py":{"expected_sha256":before,"content":"VALUE = 2\n"}
    }})
    class Authority:
        def assert_production_identity_ready(self): return None
    service=SimpleNamespace(model=Model('{"actions":[]}'),operator_identity_authority=Authority())
    monkeypatch.setenv("IAO_REPAIR_WORKSPACE",str(workspace))
    monkeypatch.setenv("IAO_TRUSTED_PEERS_FILE",str(tmp_path/"missing-trust.json"))
    engine=build_engine(tmp_path/"state",service,tmp_path/"tor")
    result=engine.run_cycle()
    qualification=[item for item in result["results"] if item["kind"]=="run_isolated_repair_tests"]
    assert len(qualification)==1
    assert qualification[0]["state"]=="SUCCEEDED"
    assert qualification[0]["result"]["status"]=="ISOLATED_TESTS_FAILED_ROLLED_BACK"
    assert qualification[0]["result"]["recovery"]=="STAGED_CANDIDATE_REVERTED"
    assert qualification[0]["result"]["activation"]=="NEVER_ACTIVATED"



def test_failed_isolated_repair_is_automatically_rolled_back(tmp_path):
    import hashlib

    from omega.repair_stager import CodeRepairStager
    from omega.self_evolution_runtime import _run_isolated_repair_with_rollback
    from tools.isolated_repair_executor import IsolatedExecutionError

    workspace = tmp_path / "repair-workspace"
    target = workspace / "omega/tools/fix.py"
    target.parent.mkdir(parents=True)
    target.write_text("VALUE = 1\n", encoding="utf-8")
    before = hashlib.sha256(target.read_bytes()).hexdigest()
    stager = CodeRepairStager(workspace)
    staged = stager.stage({"files": {
        "omega/tools/fix.py": {
            "expected_sha256": before,
            "content": "VALUE = 2\n",
        },
        "omega/tools/new_fix.py": {
            "expected_sha256": "",
            "content": "VALUE = 3\n",
        },
    }})

    def failed_runner(**_kwargs):
        raise IsolatedExecutionError("ISOLATED_TESTS_FAILED:1:result_digest=redacted")

    result = _run_isolated_repair_with_rollback(
        runner=failed_runner,
        repair_stager=stager,
        repair_id=staged["repair_id"],
    )

    assert result["status"] == "ISOLATED_TESTS_FAILED_ROLLED_BACK"
    assert result["failure_code"] == "ISOLATED_TESTS_FAILED"
    assert result["recovery"] == "STAGED_CANDIDATE_REVERTED"
    assert result["activation"] == "NEVER_ACTIVATED"
    assert result["rollback"]["status"] == "ROLLED_BACK"
    assert target.read_text(encoding="utf-8") == "VALUE = 1\n"
    assert not (workspace / "omega/tools/new_fix.py").exists()


def test_failed_repair_does_not_overwrite_candidate_changed_after_test_failure(tmp_path):
    import hashlib
    import pytest

    from omega.repair_stager import CodeRepairStager, RepairRejected
    from omega.self_evolution_runtime import _run_isolated_repair_with_rollback
    from tools.isolated_repair_executor import IsolatedExecutionError

    workspace = tmp_path / "repair-workspace"
    target = workspace / "omega/tools/fix.py"
    target.parent.mkdir(parents=True)
    target.write_text("VALUE = 1\n", encoding="utf-8")
    before = hashlib.sha256(target.read_bytes()).hexdigest()
    stager = CodeRepairStager(workspace)
    staged = stager.stage({"files": {
        "omega/tools/fix.py": {
            "expected_sha256": before,
            "content": "VALUE = 2\n",
        }
    }})

    def tampered_runner(**_kwargs):
        target.write_text("VALUE = 99\n", encoding="utf-8")
        raise IsolatedExecutionError("ISOLATED_TESTS_FAILED:1")

    with pytest.raises(RepairRejected, match="ROLLBACK_TARGET_CHANGED"):
        _run_isolated_repair_with_rollback(
            runner=tampered_runner,
            repair_stager=stager,
            repair_id=staged["repair_id"],
        )
    assert target.read_text(encoding="utf-8") == "VALUE = 99\n"


def test_infrastructure_failure_retains_candidate_without_rollback(tmp_path):
    import hashlib

    from omega.repair_stager import CodeRepairStager
    from omega.self_evolution_runtime import _run_isolated_repair_with_rollback
    from tools.isolated_repair_executor import IsolatedExecutionError

    workspace = tmp_path / "repair-workspace"
    target = workspace / "omega/tools/fix.py"
    target.parent.mkdir(parents=True)
    target.write_text("VALUE = 1\\n", encoding="utf-8")
    before = hashlib.sha256(target.read_bytes()).hexdigest()
    stager = CodeRepairStager(workspace)
    staged = stager.stage({"files": {
        "omega/tools/fix.py": {
            "expected_sha256": before,
            "content": "VALUE = 2\\n",
        }
    }})

    def unavailable_runner(**_kwargs):
        raise IsolatedExecutionError("CONTAINER_EXECUTION_UNAVAILABLE:DockerException")

    result = _run_isolated_repair_with_rollback(
        runner=unavailable_runner,
        repair_stager=stager,
        repair_id=staged["repair_id"],
    )

    assert result["status"] == "ISOLATED_TESTS_UNAVAILABLE_RETAINED"
    assert result["failure_category"] == "QUALIFICATION_INFRASTRUCTURE_UNAVAILABLE"
    assert result["recovery"] == "CANDIDATE_RETAINED_FOR_RETRY"
    assert result["activation"] == "NEVER_ACTIVATED"
    assert target.read_text(encoding="utf-8") == "VALUE = 2\\n"
    assert stager.validate(staged["repair_id"])["status"] == "STATIC_VALIDATION_PASSED"


def test_unknown_isolated_failure_retains_candidate_for_review(tmp_path):
    import hashlib

    from omega.repair_stager import CodeRepairStager
    from omega.self_evolution_runtime import _run_isolated_repair_with_rollback
    from tools.isolated_repair_executor import IsolatedExecutionError

    workspace = tmp_path / "repair-workspace"
    target = workspace / "omega/tools/fix.py"
    target.parent.mkdir(parents=True)
    target.write_text("VALUE = 1\\n", encoding="utf-8")
    before = hashlib.sha256(target.read_bytes()).hexdigest()
    stager = CodeRepairStager(workspace)
    staged = stager.stage({"files": {
        "omega/tools/fix.py": {
            "expected_sha256": before,
            "content": "VALUE = 2\\n",
        }
    }})

    def unknown_runner(**_kwargs):
        raise IsolatedExecutionError("UNEXPECTED_EXECUTOR_STATE")

    result = _run_isolated_repair_with_rollback(
        runner=unknown_runner,
        repair_stager=stager,
        repair_id=staged["repair_id"],
    )

    assert result["status"] == "ISOLATED_QUALIFICATION_BLOCKED_RETAINED"
    assert result["failure_category"] == "QUALIFICATION_BLOCKED_UNCLASSIFIED"
    assert result["recovery"] == "CANDIDATE_RETAINED_FOR_REVIEW"
    assert result["activation"] == "NEVER_ACTIVATED"
    assert target.read_text(encoding="utf-8") == "VALUE = 2\\n"
