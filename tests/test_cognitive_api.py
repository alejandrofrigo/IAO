import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from omega.auth import issue_token
from omega.server import build_service

KEY = "cognitive-api-test-key-0123456789"
CORPUS = Path(__file__).resolve().parent.parent / "docs" / "corpus"


class FakeModel:
    def chat(self, messages):
        raise AssertionError("API submission must not synchronously call the model")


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
            }).encode(),
        )
        assert status == 202
        assert submitted["state"] == "QUEUED"
        assert submitted["authority"] == "PROPOSAL_ONLY"

        status, result = svc.handle(
            "GET", submitted["status_url"],
            headers("operator:alice", []), b"",
        )
        assert status == 200
        assert result["state"] == "QUEUED"
        assert "owner" not in result

        status, _ = svc.handle(
            "GET", submitted["status_url"],
            headers("operator:bob", []), b"",
        )
        assert status == 404
    finally:
        svc.store.close()
