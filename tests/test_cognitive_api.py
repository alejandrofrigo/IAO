import json
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from omega.auth import issue_token
from omega.cognitive_runtime import CognitiveQueue, CognitiveWorker
from omega.server import build_service

KEY = "cognitive-api-test-key-0123456789"
CORPUS = Path(__file__).resolve().parent.parent / "docs" / "corpus"


class FakeModel:
    def chat(self, messages):
        packet = json.loads(messages[-1]["content"])
        return json.dumps({
            "protocol": "iao-cognitive/1",
            "proposal_id": "proposal-api-test",
            "task_id": packet["task_id"],
            "correlation_id": packet["correlation_id"],
            "created_at": datetime.now(timezone.utc).isoformat(),
            "engine": "fake-model",
            "summary": "Propuesta de prueba",
            "assumptions": [],
            "steps": ["Validar el resultado"],
            "uncertainties": [],
            "expected_evidence": ["Propuesta persistida"],
            "provenance": {
                "origin": "model_provider",
                "trust": "untrusted",
                "actor_id": "fake-model",
            },
        })


def test_authenticated_cognitive_submit_and_owner_scoped_read(tmp_path):
    with patch.dict("os.environ", {"AUDIT_HMAC_KEY": "a" * 64}):
        svc = build_service(
            tmp_path, KEY, CORPUS, model_adapter=FakeModel(),
        )
    svc.operator_identity_authority = SimpleNamespace(
        verify_authenticated_session=lambda subject, token: True,
        verify_primary_device_for_session=lambda subject, token, device_id: (
            True if device_id == "primary-device" else (_ for _ in ()).throw(ValueError("wrong device"))
        ),
    )
    svc.device_authority = SimpleNamespace(
        verify_request=lambda proof, **expected: (
            True if proof.get("device_id") == "primary-device"
            and expected["method"] == "POST"
            and expected["path"] == "/v1/cognitive/tasks"
            else (_ for _ in ()).throw(ValueError("invalid device proof"))
        ),
    )

    def headers(subject, scopes, *, proof=False):
        token = issue_token(KEY, subject, scopes)
        result = {"authorization": "Bearer " + token}
        if proof:
            result["x-iao-device-proof"] = json.dumps({
                "device_id": "primary-device",
                "signature": "test-signature",
            })
        return result

    try:
        status, _ = svc.handle(
            "POST", "/v1/cognitive/tasks", {},
            json.dumps({"objective": "Planificar una prueba"}).encode(),
        )
        assert status == 401

        status, _ = svc.handle(
            "POST", "/v1/cognitive/tasks",
            headers("guest:one", ["cognitive.submit"]),
            json.dumps({"objective": "Planificar una prueba"}).encode(),
        )
        assert status == 403

        status, _ = svc.handle(
            "POST", "/v1/cognitive/tasks",
            headers("operator:alice", []),
            json.dumps({"objective": "Planificar una prueba"}).encode(),
        )
        assert status == 401

        status, submitted = svc.handle(
            "POST", "/v1/cognitive/tasks",
            headers("operator:alice", [], proof=True),
            json.dumps({
                "objective": "Planificar una prueba",
                "context": [{"source": "test", "text": "contexto"}],
                "idempotency_key": "cognitive-api-test-key-0001",
            }).encode(),
        )
        assert status == 202
        assert submitted["state"] == "QUEUED"
        assert submitted["authority"] == "PROPOSAL_ONLY"

        same_request = json.dumps({
            "objective": "Planificar una prueba",
            "context": [{"source": "test", "text": "contexto"}],
            "idempotency_key": "cognitive-api-test-key-0001",
        }).encode()
        status, duplicate = svc.handle(
            "POST", "/v1/cognitive/tasks",
            headers("operator:alice", [], proof=True), same_request,
        )
        assert status == 202
        assert duplicate["task_id"] == submitted["task_id"]

        conflicting_request = json.dumps({
            "objective": "Objetivo diferente",
            "context": [{"source": "test", "text": "contexto"}],
            "idempotency_key": "cognitive-api-test-key-0001",
        }).encode()
        status, conflict = svc.handle(
            "POST", "/v1/cognitive/tasks",
            headers("operator:alice", [], proof=True), conflicting_request,
        )
        assert status == 409
        assert conflict["error"] == "IDEMPOTENCY_KEY_CONFLICT"

        worker = CognitiveWorker(
            CognitiveQueue(svc.store), svc.model, worker_id="api-test-worker",
        )
        assert worker.run_once() is True

        status, completed_duplicate = svc.handle(
            "POST", "/v1/cognitive/tasks",
            headers("operator:alice", [], proof=True), same_request,
        )
        assert status == 202
        assert completed_duplicate["task_id"] == submitted["task_id"]
        assert completed_duplicate["state"] == "PROPOSED"

        status, result = svc.handle(
            "GET", submitted["status_url"],
            headers("operator:alice", []), b"",
        )
        assert status == 200
        assert result["state"] == "PROPOSED"
        assert result["proposal"]["authority"] == "proposal_only"
        assert result["proposal"]["provenance"]["trust"] == "untrusted"
        assert "owner" not in result

        status, _ = svc.handle(
            "GET", submitted["status_url"],
            headers("operator:bob", []), b"",
        )
        assert status == 404
    finally:
        svc.store.close()
