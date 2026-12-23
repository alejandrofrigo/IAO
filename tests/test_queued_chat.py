from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

from omega.auth import issue_token
from omega.service import OmegaService, POLICY_VERSION
from omega.store import Store
from omega.task_worker import TaskWorker
from omega.tools.registry import ToolRegistry


class FakeDeviceAuthority:
    def verify_request(self, proof, *, method, path, request_digest, owner_subject):
        assert proof["device_id"] == "b" * 64
        assert method == "POST"
        assert path in {"/v1/chat", "/v1/plans"}
        assert len(request_digest) == 64
        assert owner_subject == "operator:test"


class FakeOperatorAuthority:
    def verify_authenticated_session(self, owner, token):
        assert owner == "operator:test"
        assert isinstance(token, str) and token
        return True

    def verify_primary_device_for_session(self, owner, token, device_id):
        assert owner == "operator:test"
        assert isinstance(token, str) and token
        assert device_id == "b" * 64

    def session_credential_digest(self, token):
        assert isinstance(token, str) and token
        return "a" * 64

    def verify_primary_device_for_session_digest(self, owner, digest, device_id):
        assert owner == "operator:test"
        assert digest == "a" * 64
        assert device_id == "b" * 64


class FakeModel:
    def chat_with_metadata(self, messages):
        assert messages[0]["role"] == "system"
        assert "ROLE ID: orchestrator" in messages[0]["content"]
        assert "SKILL ID: research-first" in messages[0]["content"]
        memory_messages = [
            item["content"] for item in messages
            if item["role"] == "system" and "MEMORIA PERSISTENTE AUTORIZADA" in item["content"]
        ]
        if memory_messages:
            assert "Prefiere respuestas con pruebas verificables" in memory_messages[0]
            assert "MATERIAL PRIVADO DE OTRO USUARIO" not in memory_messages[0]
        assert messages[-1] == {"role": "user", "content": "Resume el estado de IAO"}
        return {
            "reply": "IAO: respuesta generada por el worker",
            "model_identity": {
                "provider_id": "gemini",
                "configured_model": "gemini-test",
                "identity_status": "upstream_model_reported",
            },
        }


def test_signed_phone_chat_is_queued_executed_and_audited_by_worker(tmp_path):
    store = Store(
        tmp_path / "queued-chat.db",
        audit_key=b"queued-chat-audit-key-at-least-32-bytes",
    )
    try:
        conversation_id = store.create_conversation("operator:test", "IAO")
        now = datetime.now(timezone.utc).isoformat()
        store.memory_add(
            "operator:test", "PREFERENCE",
            "Prefiere respuestas con pruebas verificables",
            "operator-confirmed", now, None,
        )
        store.memory_add(
            "guest:other", "FACT",
            "MATERIAL PRIVADO DE OTRO USUARIO",
            "other-owner", now, None,
        )
        token_key = "development-token-key-" + "x" * 32
        service = OmegaService(
            store,
            ToolRegistry(),
            token_key,
            # API authorizes/enqueues; model credentials belong to the worker.
            device_authority=FakeDeviceAuthority(),
            operator_identity_authority=FakeOperatorAuthority(),
        )
        body_data = {
            "conversation_id": conversation_id,
            "message": "Resume el estado de IAO",
            "execution_mode": "queued",
        }
        body = json.dumps(body_data).encode("utf-8")
        headers = {
            "authorization": "Bearer " + issue_token(
                token_key, "operator:test", [], ttl=900,
            ),
            "x-iao-device-proof": json.dumps({"device_id": "b" * 64}),
            "idempotency-key": "queued-chat-e2e-001",
        }
        response_status, response = service.handle(
            "POST", "/v1/chat", headers, body,
        )
        assert response_status == 202
        assert response["state"] == "QUEUED"
        task_id = response["task_id"]
        before = store.get_task(task_id, "operator:test")
        assert before["state"] == "QUEUED"
        intent = json.loads(before["intent_json"])
        assert intent["allowed_capabilities"] == ["chat.generate"]
        assert intent["operator_session_digest"] == "a" * 64
        assert intent["operator_device_id"] == "b" * 64
        assert intent["agent_profile"] == "orchestrator"
        assert intent["skill_ids"] == ["research-first", "context-budget"]
        assert store.list_messages(conversation_id, "operator:test") == []

        worker = TaskWorker(
            store,
            ToolRegistry(),
            worker_id="queued-chat-worker",
            lease_seconds=30,
            operator_identity_authority=FakeOperatorAuthority(),
            model_adapter=FakeModel(),
        )
        assert worker.run_once()

        completed = store.get_task(task_id, "operator:test")
        result = json.loads(completed["result_json"])
        assert completed["state"] == "SUCCEEDED"
        assert result["reply"] == "IAO: respuesta generada por el worker"
        assert result["model_identity"]["provider_id"] == "gemini"
        messages = store.list_messages(conversation_id, "operator:test")
        assert [item["role"] for item in messages] == ["USER", "ASSISTANT"]
        assert messages[1]["content"] == result["reply"]
        events = store.audit_events("operator:test", 100)
        assert any(event["event_type"] == "CHAT_TASK_QUEUED" for event in events)
        assert any(event["event_type"] == "AGENT_RUNTIME_SELECTED" for event in events)
        assert any(
            event["event_type"] == "CHAT_COMPLETED"
            and event["details"].get("task_id") == task_id
            for event in events
        )
        assert store.audit_status()["valid"] is True
    finally:
        store.close()


def test_queued_chat_worker_fails_closed_when_primary_device_is_revoked(tmp_path):
    store = Store(
        tmp_path / "queued-chat-revoked.db",
        audit_key=b"queued-chat-revoked-audit-key-123456",
    )
    try:
        conversation_id = store.create_conversation("operator:test", "IAO")
        expires = (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()
        intent = {
            "policy_version": POLICY_VERSION,
            "allowed_capabilities": ["chat.generate"],
            "authorized_scopes": [],
            "input": {"conversation_id": conversation_id, "message": "Hola"},
            "conversation_id": conversation_id,
            "message": "Hola",
            "expires_at": expires,
            "budget": {"max_model_calls": 1, "timeout_seconds": 30},
            "operator_session_digest": "a" * 64,
            "operator_device_id": "b" * 64,
        }
        task, created = store.create_task("revoked-chat-task", "operator:test", intent, None)
        assert created
        store.set_task_state(task["id"], "AUTHORIZED")
        assert store.queue_task(task["id"])

        class RevokedAuthority:
            def verify_primary_device_for_session_digest(self, *_args):
                raise PermissionError("revoked")

        worker = TaskWorker(
            store,
            ToolRegistry(),
            worker_id="revoked-chat-worker",
            operator_identity_authority=RevokedAuthority(),
            model_adapter=FakeModel(),
        )
        assert worker.run_once()
        failed = store.get_task(task["id"], "operator:test")
        assert failed["state"] == "FAILED"
        assert json.loads(failed["result_json"])["error"] == "WORKER_OPERATOR_AUTHORITY_REVOKED"
        assert store.list_messages(conversation_id, "operator:test") == []
    finally:
        store.close()

def test_restart_recovery_fails_interrupted_queued_chat_without_partial_messages(tmp_path):
    db_path = tmp_path / "queued-chat-restart.db"
    store = Store(
        db_path,
        audit_key=b"queued-chat-restart-audit-key-123456",
    )
    conversation_id = store.create_conversation("operator:test", "IAO")
    expires = (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()
    intent = {
        "policy_version": POLICY_VERSION,
        "allowed_capabilities": ["chat.generate"],
        "authorized_scopes": [],
        "input": {"conversation_id": conversation_id, "message": "Continuar"},
        "conversation_id": conversation_id,
        "message": "Continuar",
        "expires_at": expires,
        "budget": {"max_model_calls": 1, "timeout_seconds": 30},
        "operator_session_digest": "a" * 64,
        "operator_device_id": "b" * 64,
    }
    task, created = store.create_task("restart-chat-task", "operator:test", intent, None)
    assert created
    store.set_task_state(task["id"], "AUTHORIZED")
    assert store.queue_task(task["id"])
    assert store.claim_next_task("worker-before-restart", lease_seconds=1) is not None
    store.close()

    recovered_store = Store(
        db_path,
        audit_key=b"queued-chat-restart-audit-key-123456",
    )
    try:
        recovered = recovered_store.recover_interrupted_tasks(
            now="2999-01-01T00:00:00+00:00"
        )
        assert recovered == [{"id": task["id"], "owner": "operator:test"}]
        final = recovered_store.get_task(task["id"], "operator:test")
        assert final["state"] == "FAILED"
        assert json.loads(final["result_json"]) == {
            "decision": "INTERRUPTED",
            "error": "PROCESS_INTERRUPTED",
        }
        assert recovered_store.list_messages(conversation_id, "operator:test") == []
        assert recovered_store.claim_next_task("worker-after-restart") is None
    finally:
        recovered_store.close()

def test_public_guest_cannot_submit_queued_chat(tmp_path):
    store = Store(
        tmp_path / "queued-chat-guest.db",
        audit_key=b"queued-chat-guest-audit-key-1234567",
    )
    try:
        token_key = "guest-token-key-" + "x" * 40
        service = OmegaService(
            store,
            ToolRegistry(),
            token_key,
            model_adapter=FakeModel(),
        )
        conversation_id = store.create_conversation("guest:test", "Public IAO")
        body_data = {
            "conversation_id": conversation_id,
            "message": "Intenta entrar en la cola",
            "execution_mode": "queued",
        }
        body = json.dumps(body_data).encode("utf-8")
        headers = {
            "authorization": "Bearer " + issue_token(
                token_key, "guest:test", [], ttl=900,
            ),
            "x-iao-device-proof": json.dumps({"device_id": "b" * 64}),
        }
        status, response = service.handle("POST", "/v1/chat", headers, body)
        assert status == 403
        assert response["error"] == "OPERATOR_SESSION_REQUIRED"
        assert store.get_task_by_idempotency("guest:test", "unused") is None
    finally:
        store.close()



def test_primary_device_can_submit_idempotent_durable_plan(tmp_path):
    store = Store(
        tmp_path / "queued-plan.db",
        audit_key=b"queued-plan-audit-key-at-least-32-bytes",
    )
    try:
        token_key = "development-token-key-" + "x" * 32
        service = OmegaService(
            store,
            ToolRegistry(),
            token_key,
            device_authority=FakeDeviceAuthority(),
            operator_identity_authority=FakeOperatorAuthority(),
        )
        service.quota = 2
        body_data = {
            "goal": "Consultar información con autorización",
            "steps": [
                {
                    "id": "lookup",
                    "capability": "knowledge.search",
                    "input": {"query": "IAOGPT"},
                    "depends_on": [],
                }
            ],
            "budget": {"max_model_calls": 0, "timeout_seconds": 60},
        }
        body = json.dumps(body_data).encode("utf-8")
        headers = {
            "authorization": "Bearer " + issue_token(
                token_key, "operator:test", ["knowledge.search"], ttl=900,
            ),
            "x-iao-device-proof": json.dumps({"device_id": "b" * 64}),
            "idempotency-key": "plan-api-e2e-001",
        }
        status, response = service.handle("POST", "/v1/plans", headers, body)
        assert status == 202
        assert response["state"] == "RUNNING"
        assert response["steps"] == [
            {"id": "lookup", "capability": "knowledge.search", "state": "RUNNING"}
        ]
        root = store.get_task(response["parent_task_id"], "operator:test")
        assert root is not None and root["state"] == "AUTHORIZED"
        child = store.claim_next_task("plan-api-worker")
        assert child is not None
        child_intent = json.loads(child["intent_json"])
        assert child_intent["plan_id"] == response["plan_id"]
        assert child_intent["plan_step_id"] == "lookup"
        assert child_intent["operator_session_digest"] == "a" * 64

        # Idempotent replay must work even after the quota is consumed.
        replay_status, replay = service.handle("POST", "/v1/plans", headers, body)
        assert replay_status == 202
        assert replay["plan_id"] == response["plan_id"]
        assert replay["idempotent_replay"] is True
        assert store.audit_status()["valid"] is True
    finally:
        store.close()



class FakePlannerModel:
    def __init__(self):
        self.calls = 0

    def chat_with_metadata(self, messages):
        self.calls += 1
        assert messages[0]["role"] == "system"
        assert "knowledge.search" in messages[0]["content"]
        return {
            "reply": json.dumps({
                "steps": [{
                    "id": "lookup",
                    "capability": "knowledge.search",
                    "input": {"query": "IAOGPT federation"},
                    "depends_on": [],
                }]
            }),
            "model_identity": {
                "provider_id": "openai",
                "configured_model": "gpt-planner-test",
                "identity_status": "upstream_model_reported",
            },
        }


def test_gpt_assisted_plan_api_is_authorized_and_idempotent_without_replanning(tmp_path):
    store = Store(
        tmp_path / "gpt-plan-api.db",
        audit_key=b"gpt-plan-api-audit-key-at-least-32-bytes",
    )
    try:
        token_key = "development-token-key-" + "x" * 32
        planner_model = FakePlannerModel()
        service = OmegaService(
            store,
            ToolRegistry(),
            token_key,
            model_adapter=planner_model,
            device_authority=FakeDeviceAuthority(),
            operator_identity_authority=FakeOperatorAuthority(),
        )
        body = json.dumps({
            "goal": "Investiga el estado de la federación GPT",
            "planning_mode": "gpt",
            "budget": {"max_model_calls": 2, "timeout_seconds": 60},
        }).encode("utf-8")
        headers = {
            "authorization": "Bearer " + issue_token(
                token_key, "operator:test", ["knowledge.search"], ttl=900,
            ),
            "x-iao-device-proof": json.dumps({"device_id": "b" * 64}),
            "idempotency-key": "gpt-plan-api-001",
        }
        status, response = service.handle("POST", "/v1/plans", headers, body)
        assert status == 202
        assert response["planning_mode"] == "gpt"
        assert response["planner_model_identity"]["provider_id"] == "openai"
        assert response["steps"] == [
            {"id": "lookup", "capability": "knowledge.search", "state": "RUNNING"}
        ]
        assert planner_model.calls == 1

        replay_status, replay = service.handle("POST", "/v1/plans", headers, body)
        assert replay_status == 202
        assert replay["idempotent_replay"] is True
        assert replay["plan_id"] == response["plan_id"]
        assert planner_model.calls == 1
        root = store.get_task(response["parent_task_id"], "operator:test")
        root_intent = json.loads(root["intent_json"])
        assert root_intent["budget"]["planning_model_calls"] == 1
        assert root_intent["budget"]["max_model_calls"] == 1
        assert store.audit_status()["valid"] is True
    finally:
        store.close()


def test_gpt_assisted_plan_fails_closed_without_model(tmp_path):
    store = Store(
        tmp_path / "gpt-plan-no-model.db",
        audit_key=b"gpt-plan-no-model-audit-key-32bytes",
    )
    try:
        token_key = "development-token-key-" + "x" * 32
        service = OmegaService(
            store,
            ToolRegistry(),
            token_key,
            device_authority=FakeDeviceAuthority(),
            operator_identity_authority=FakeOperatorAuthority(),
        )
        body = json.dumps({
            "goal": "Plan sin proveedor",
            "planning_mode": "gpt",
            "budget": {"max_model_calls": 2, "timeout_seconds": 60},
        }).encode("utf-8")
        headers = {
            "authorization": "Bearer " + issue_token(
                token_key, "operator:test", ["knowledge.search"], ttl=900,
            ),
            "x-iao-device-proof": json.dumps({"device_id": "b" * 64}),
            "idempotency-key": "gpt-plan-no-model-001",
        }
        status, response = service.handle("POST", "/v1/plans", headers, body)
        assert status == 503
        assert response["error"] == "PLAN_MODEL_UNAVAILABLE"
        assert store.audit_status()["valid"] is True
    finally:
        store.close()
