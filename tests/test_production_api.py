"""End-to-end API adapter tests against a real temporary SQLite store."""
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient
from pathlib import Path

from apps.api import main


def configured_client(monkeypatch, tmp_path):
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("OMEGA_DEV_TOKEN_KEY", "test-token-key-" + "x" * 40)
    monkeypatch.setenv("AUDIT_HMAC_KEY", "test-audit-key-" + "y" * 48)
    monkeypatch.setenv("IAO_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("IAO_CORPUS_DIR", str(tmp_path / "corpus"))
    monkeypatch.setenv("MODEL_ADAPTER", "disabled")
    monkeypatch.delenv("IAO_LLM_ROUTER", raising=False)
    monkeypatch.setenv("IAO_DEVICE_ENROLLMENT_CODE", "one-time-enrollment-code-" + "z" * 32)
    monkeypatch.setenv("IAO_DEVICE_ENROLLMENT_ENABLED", "1")
    main._service = None
    main._device_authority = None
    main._federation_node = None
    main._federation_worker_status.update({
        "autojoin": False, "discovery": False, "external_network": False,
    })
    # API contract tests must not launch real network workers.
    monkeypatch.setattr(main, "_ensure_federation", lambda service: None)
    return TestClient(main.app)


def test_liveness_does_not_require_database_or_model() -> None:
    response = TestClient(main.app).get("/health/live")
    assert response.status_code == 200
    assert response.json() == {"status": "live"}


def test_tor_only_readiness_uses_only_tor_compatible_discovery_worker(monkeypatch) -> None:
    monkeypatch.setenv("IAO_FEDERATION_TOR_ONLY", "true")
    monkeypatch.setattr(main, "_federation_worker_status", {
        "autojoin": False, "discovery": False, "external_network": True,
    })
    assert main._federation_discovery_workers_ready() is True

    main._federation_worker_status["external_network"] = False
    assert main._federation_discovery_workers_ready() is False


def test_non_tor_readiness_requires_all_discovery_workers(monkeypatch) -> None:
    monkeypatch.delenv("IAO_FEDERATION_TOR_ONLY", raising=False)
    monkeypatch.setattr(main, "_federation_worker_status", {
        "autojoin": True, "discovery": False, "external_network": True,
    })
    assert main._federation_discovery_workers_ready() is False

    main._federation_worker_status["discovery"] = True
    assert main._federation_discovery_workers_ready() is True


def test_readiness_never_claims_full_production_before_security_gates(monkeypatch, tmp_path) -> None:
    client = configured_client(monkeypatch, tmp_path)
    response = client.get("/health/ready")
    assert response.status_code == 503
    body = response.json()
    assert body["status"] == "not_ready"
    assert body["reason"] == "PRODUCTION_GATES_INCOMPLETE"
    assert body["production_gates"]["persistent_storage"] is False
    assert body["production_gates"]["operator_root_and_primary_device"] is False
    assert body["production_gates"]["dedicated_task_worker"] is False
    assert body["production_gates"]["model_provider_configured"] is False
    assert body["production_gates"]["federation_discovery_workers"] is False
    assert body["production_gates"]["independent_gpt_peers"] is False
    assert body["capabilities"]["privileged_device_commands"] == (
        "disabled_pending_separate_policy_and_approval"
    )
    assert body["capabilities"]["identity_provider"] == (
        "custom_root_device_auth_not_oidc"
    )
    assert "persistent_storage" in body["blocking_gates"]
    assert "dedicated_task_worker" in body["blocking_gates"]


def test_runtime_refuses_missing_persistent_keys(monkeypatch) -> None:
    monkeypatch.delenv("OMEGA_DEV_TOKEN_KEY", raising=False)
    monkeypatch.delenv("AUDIT_HMAC_KEY", raising=False)
    main._service = None
    response = TestClient(main.app).get("/health/ready")
    assert response.status_code == 503
    assert response.json()["status"] == "not_ready"


def test_public_session_and_conversation_use_persistent_service(monkeypatch, tmp_path) -> None:
    client = configured_client(monkeypatch, tmp_path)
    session = client.post("/v1/public/session", json={})
    assert session.status_code == 201
    token = session.json()["access_token"]
    headers = {"Authorization": "Bearer " + token}

    created = client.post(
        "/v1/conversations",
        headers=headers,
        json={"title": "IAO public session"},
    )
    assert created.status_code == 201
    conversation_id = created.json()["conversation_id"]

    listed = client.get(
        f"/v1/conversations/{conversation_id}/messages",
        headers=headers,
    )
    assert listed.status_code == 200
    assert listed.json()["messages"] == []

    # The state database is created on disk, not held only in request memory.
    assert (tmp_path / "state" / "omega.db").is_file()


def test_chat_is_audited_and_requires_a_real_model_adapter(monkeypatch, tmp_path) -> None:
    client = configured_client(monkeypatch, tmp_path)
    session = client.post("/v1/public/session", json={})
    token = session.json()["access_token"]
    headers = {"Authorization": "Bearer " + token}
    created = client.post(
        "/v1/conversations",
        headers=headers,
        json={"title": "Chat"},
    )
    conversation_id = created.json()["conversation_id"]

    response = client.post(
        "/v1/chat",
        headers=headers,
        json={"conversation_id": conversation_id, "message": "hello"},
    )
    assert response.status_code == 503
    assert response.json()["error"] == "MODEL_ADAPTER_NOT_CONFIGURED"

    audit = client.get("/v1/audit/events", headers=headers)
    assert audit.status_code == 200
    assert any(event["event_type"] == "CHAT_MODEL_ERROR" for event in audit.json()["events"])


def test_v1_routes_reject_missing_authentication(monkeypatch, tmp_path) -> None:
    client = configured_client(monkeypatch, tmp_path)
    response = client.get("/v1/me")
    assert response.status_code == 401

def test_device_routes_require_operator_session_and_reject_guest_enrollment(monkeypatch, tmp_path):
    client = configured_client(monkeypatch, tmp_path)
    guest = client.post("/v1/public/session", json={})
    headers = {"Authorization": "Bearer " + guest.json()["access_token"]}
    private_key = ec.generate_private_key(ec.SECP256R1())
    public_pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")

    enrolled = client.post(
        "/v1/device/enroll", headers=headers,
        json={
            "code": "one-time-enrollment-code-" + "z" * 32,
            "public_key_pem": public_pem,
        },
    )
    assert enrolled.status_code == 403
    assert enrolled.json()["error"] == "OPERATOR_SESSION_REQUIRED"

    challenge = client.post(
        "/v1/device/challenge", headers=headers,
        json={"device_id": "0" * 64},
    )
    assert challenge.status_code == 403
    assert challenge.json()["error"] == "OPERATOR_SESSION_REQUIRED"

    unauthenticated_status = client.post(
        "/v1/device/command", json={"action": "status"},
    )
    assert unauthenticated_status.status_code == 401


def test_cors_allows_signed_device_task_proof_header():
    cors = next(
        middleware for middleware in main.app.user_middleware
        if middleware.cls.__name__ == "CORSMiddleware"
    )
    allowed = {header.lower() for header in cors.kwargs["allow_headers"]}
    assert "x-iao-device-proof" in allowed


def test_device_routes_do_not_bypass_persistent_service_authentication(monkeypatch, tmp_path):
    client = configured_client(monkeypatch, tmp_path)
    response = client.post(
        "/v1/device/enroll",
        json={"code": "x" * 40, "public_key_pem": "invalid"},
    )
    assert response.status_code == 401
    assert response.json()["error"] == "AUTHENTICATION_REQUIRED"


def test_federation_status_does_not_claim_unverified_network_is_active(monkeypatch, tmp_path):
    client = configured_client(monkeypatch, tmp_path)
    response = client.get("/v1/federation/status")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "unknown"
    assert body["mode"] == "discovery_only"
    assert body["network_nodes"] == []
    assert body["trusted_peer_count"] is None
    assert body["remote_enrollment"] == "disabled"



def test_federation_publication_is_exposed_only_with_explicit_opt_in(monkeypatch, tmp_path):
    class StubNode:
        served = {"knowledge.search"}

        def identity_document(self):
            return {"node_id": "0123456789abcdef", "public_key": "a" * 64}

        def contract_for_self(self, capabilities):
            return {"node_id": "0123456789abcdef", "capabilities": capabilities}

        def identity_publication(self, endpoint, capabilities, consent, llm=None):
            return {
                "node_id": "0123456789abcdef",
                "endpoint": endpoint,
                "capabilities": capabilities,
                "consent": consent,
                "llm": llm,
            }

    client = configured_client(monkeypatch, tmp_path)
    monkeypatch.setattr(main, "_ensure_federation", lambda service: StubNode())
    assert client.get("/fed/v1/identity").status_code == 200
    assert client.get("/fed/v1/contract").status_code == 200

    withheld = client.get("/fed/v1/publication")
    assert withheld.status_code == 404
    assert withheld.json()["error"] == "PUBLIC_PEERING_NOT_OFFERED"

    monkeypatch.setenv("IAO_FEDERATION_PUBLIC_PEERING", "true")
    monkeypatch.setenv("IAO_FEDERATION_PUBLIC_ORIGIN", "https://node.example.org")
    offered = client.get("/fed/v1/publication")
    assert offered.status_code == 200
    assert offered.json()["consent"] is True
    assert offered.json()["endpoint"] == "https://node.example.org/fed/v1/message"

    onion_host = "a" * 56 + ".onion"
    monkeypatch.setenv("IAO_FEDERATION_PUBLIC_ORIGIN", f"http://{onion_host}")
    onion_offered = client.get("/fed/v1/publication")
    assert onion_offered.status_code == 200
    assert onion_offered.json()["endpoint"] == f"http://{onion_host}/fed/v1/message"

    monkeypatch.setenv("IAO_FEDERATION_PUBLIC_ORIGIN", "http://invalid.onion")
    invalid_onion = client.get("/fed/v1/publication")
    assert invalid_onion.status_code == 503
    assert invalid_onion.json()["error"] == "PUBLIC_PEERING_CONFIG_INVALID"


def test_federation_peer_enrollment_and_revocation_require_operator_session(monkeypatch, tmp_path):
    client = configured_client(monkeypatch, tmp_path)

    unauthenticated = client.post(
        "/fed/v1/peers",
        json={"publication": {}, "challenge_request": {}, "challenge_response": {}},
    )
    assert unauthenticated.status_code == 401
    assert unauthenticated.json()["error"] == "AUTHENTICATION_REQUIRED"

    unauthenticated_discovery = client.post(
        "/fed/v1/peers/enroll", json={"publication_url": "https://peer.example/fed/v1/publication"},
    )
    assert unauthenticated_discovery.status_code == 401
    assert unauthenticated_discovery.json()["error"] == "AUTHENTICATION_REQUIRED"

    guest = client.post("/v1/public/session", json={})
    headers = {"Authorization": "Bearer " + guest.json()["access_token"]}
    enrollment = client.post(
        "/fed/v1/peers",
        headers=headers,
        json={"publication": {}, "challenge_request": {}, "challenge_response": {}},
    )
    assert enrollment.status_code == 403
    assert enrollment.json()["error"] == "OPERATOR_SESSION_REQUIRED"

    discovery_enrollment = client.post(
        "/fed/v1/peers/enroll",
        headers=headers,
        json={"publication_url": "https://peer.example/fed/v1/publication"},
    )
    assert discovery_enrollment.status_code == 403
    assert discovery_enrollment.json()["error"] == "OPERATOR_SESSION_REQUIRED"

    revocation = client.delete(
        "/fed/v1/peers/0123456789abcdef", headers=headers,
    )
    assert revocation.status_code == 403
    assert revocation.json()["error"] == "OPERATOR_SESSION_REQUIRED"


def test_federation_handshake_enforces_bounded_content_length(monkeypatch, tmp_path):
    class StubNode:
        def answer_challenge(self, body):
            return 200, {"accepted": True}

    client = configured_client(monkeypatch, tmp_path)
    monkeypatch.setattr(main, "_ensure_federation", lambda service: StubNode())
    missing_length = client.post("/fed/v1/handshake", content=b"{}",
                                 headers={"Transfer-Encoding": "chunked"})
    assert missing_length.status_code == 400
    assert missing_length.json()["error"] == "INVALID_TRANSFER_ENCODING"


def test_federation_initialization_failure_does_not_take_down_local_api(monkeypatch, tmp_path):
    client = configured_client(monkeypatch, tmp_path)

    def unavailable(_service):
        raise RuntimeError("simulated federation outage")

    monkeypatch.setattr(main, "_ensure_federation", unavailable)
    # Federation failure must not take down the local API: liveness remains
    # healthy and local state is created, while readiness stays fail-closed.
    assert client.get("/health/live").status_code == 200
    response = client.get("/health/ready")
    assert response.status_code == 503
    assert response.json()["status"] == "not_ready"
    assert response.json()["reason"] == "PRODUCTION_GATES_INCOMPLETE"
    assert (tmp_path / "state" / "omega.db").is_file()


def test_production_api_allows_bootstrap_but_stays_not_ready_without_operator_device(
    monkeypatch, tmp_path,
):
    client = configured_client(monkeypatch, tmp_path)
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("OMEGA_TOKEN_KEY", "production-token-key-" + "x" * 40)
    monkeypatch.setenv("IAO_OPERATOR_BOOTSTRAP_CODE", "production-bootstrap-" + "b" * 40)
    monkeypatch.setenv("IAO_OPERATOR_BOOTSTRAP_EXPIRES_AT", "4102444800")
    monkeypatch.delenv("OMEGA_DEV_TOKEN_KEY", raising=False)
    main._service = None

    # The API and bootstrap route are reachable before the first enrollment.
    bootstrap = client.post("/v1/operator/bootstrap", json={})
    assert bootstrap.status_code == 400
    assert bootstrap.json()["error"] == "INVALID_OPERATOR_BOOTSTRAP"

    # Production readiness remains closed until root and primary device are enrolled.
    response = client.get("/health/ready")
    assert response.status_code == 503
    assert response.json()["status"] == "not_ready"
    assert response.json()["reason"] == "PRODUCTION_GATES_INCOMPLETE"
    assert response.json()["production_gates"]["operator_root_and_primary_device"] is False
    assert main._service is not None



def test_federated_gpt_endpoint_is_hidden_without_explicit_public_consent(monkeypatch, tmp_path):
    client = configured_client(monkeypatch, tmp_path)
    response = client.post(
        "/fed/v1/llm/chat/completions",
        json={"model": "unit-model", "messages": [{"role": "user", "content": "hello"}]},
    )
    assert response.status_code == 404


def test_federated_gpt_endpoint_serves_only_opted_in_local_model(monkeypatch, tmp_path):
    client = configured_client(monkeypatch, tmp_path)

    class LocalModel:
        model_id = "unit-model"

        def chat(self, messages):
            assert messages[-1]["role"] == "user"
            return "IAO local GPT response"

    main._get_service().model = LocalModel()
    monkeypatch.setenv("IAO_FEDERATION_PUBLIC_PEERING", "true")
    monkeypatch.setenv("IAO_FEDERATION_GPT_PUBLIC_CONSENT", "true")
    monkeypatch.setenv("IAO_FEDERATION_GPT_MODELS", "unit-model")

    response = client.post(
        "/fed/v1/llm/chat/completions",
        json={
            "model": "unit-model",
            "messages": [{"role": "user", "content": "Reason jointly"}],
        },
    )
    assert response.status_code == 200
    assert response.json()["choices"][0]["message"]["content"] == "IAO local GPT response"



def test_federation_publication_signs_opted_in_gpt_capability(monkeypatch, tmp_path):
    client = configured_client(monkeypatch, tmp_path)

    class LocalModel:
        model_id = "unit-model"

        def chat(self, messages):
            return "answer"

    class FakeNode:
        served = frozenset({"knowledge.search"})

        def identity_publication(self, endpoint, *, capabilities, consent, llm=None):
            return {
                "endpoint": endpoint,
                "capabilities": capabilities,
                "consent": consent,
                "llm": llm,
            }

    main._get_service().model = LocalModel()
    main._get_federation_node = lambda: FakeNode()
    monkeypatch.setenv("IAO_FEDERATION_PUBLIC_PEERING", "true")
    monkeypatch.setenv("IAO_FEDERATION_GPT_PUBLIC_CONSENT", "true")
    monkeypatch.setenv("IAO_FEDERATION_GPT_MODELS", "unit-model")
    monkeypatch.setenv("IAO_FEDERATION_PUBLIC_ORIGIN", "https://node.example")

    response = client.get("/fed/v1/publication")
    assert response.status_code == 200
    publication = response.json()
    assert "llm.openai_compatible.chat_completions" in publication["capabilities"]
    assert publication["llm"]["endpoint"] == (
        "https://node.example/fed/v1/llm/chat/completions"
    )
    assert publication["llm"]["consent"] is True



def test_federation_inventory_unifies_gpt_actions_without_claiming_p2p_identity() -> None:
    snapshot = {"counts": {"discovered_candidates": 3}}
    participants = [
        {"node_id": "gpt-a", "status": "ACTIVE_OPT_IN", "capabilities": ["reasoning.respond"]},
        {"node_id": "gpt-b", "status": "ACTIVE_OPT_IN", "capabilities": ["analysis.compare"]},
        {"node_id": "gpt-c", "status": "REVOKED", "capabilities": ["reasoning.respond"]},
    ]

    result = main._attach_gpt_action_federation(snapshot, participants)

    assert result["counts"]["discovered_candidates"] == 3
    assert result["counts"]["active_gpt_action_participants"] == 2
    assert result["gpt_action_federation"]["counts"] == {
        "total": 3, "active_opt_in": 2, "revoked": 1,
    }
    assert "not Ed25519 P2P peers" in result["gpt_action_federation"]["trust_boundary"]
    assert result["gpt_action_federation"]["participants"] == participants


def test_public_gpt_presentation_is_not_an_acceptance_or_model_attestation(monkeypatch, tmp_path):
    client = configured_client(monkeypatch, tmp_path)
    response = client.get("/v1/gpt-node/presentation")
    assert response.status_code == 200
    body = response.json()
    assert body["publication_state"] == "PUBLISHED"
    assert body["presentation"]["identity"]["name"] == "IAOGPT"
    assert body["presentation"]["trust_disclosures"]["model_identity_attestation"] is False
    assert body["acceptance_state"] == "NOT_ACCEPTED_BY_PUBLICATION"
    assert body["participant_count"] is None
    assert body["runtime_evidence"]["inference_configured"] is False


def test_gpt_node_must_evaluate_presentation_then_separately_accept(monkeypatch, tmp_path):
    from omega.gpt_participation import GPTParticipationBridge, public_presentation

    client = configured_client(monkeypatch, tmp_path)
    bridge = GPTParticipationBridge(tmp_path / "state" / "gpt-participation.sqlite3")
    invitation = bridge.create_invitation(
        "Independent GPT evaluator", ["reasoning.respond"]
    )
    token = invitation["invitation_token"]
    headers = {"Authorization": "Bearer " + token}

    missing_evaluation = client.post("/v1/gpt-node/enroll", headers=headers)
    assert missing_evaluation.status_code == 401
    assert missing_evaluation.json()["error"] == "GPT_PRESENTATION_EVALUATION_REQUIRED"
    assert bridge.inventory() == []

    presentation = public_presentation()
    evaluation = client.post(
        "/v1/gpt-node/evaluate",
        headers=headers,
        json={
            "decision": "accept",
            "rationale": "Presentation and bounded protocol reviewed",
            "accepted_capabilities": ["reasoning.respond"],
            "limitations_acknowledged": True,
            "presentation_sha256": presentation["presentation_sha256"],
        },
    )
    assert evaluation.status_code == 200
    assert evaluation.json()["evaluation_state"] == "RECORDED"
    assert evaluation.json()["enrollment_state"] == "NOT_ENROLLED"
    assert bridge.inventory() == []

    accepted = client.post("/v1/gpt-node/enroll", headers=headers)
    assert accepted.status_code == 201
    assert accepted.json()["presentation_accepted"] is True
    assert accepted.json()["enrollment_state"] == "ACTIVE_OPT_IN"
    assert len(bridge.inventory()) == 1
    assert bridge.inventory()[0]["status"] == "ACTIVE_OPT_IN"


def test_gpt_node_rejection_never_activates_participant(tmp_path):
    from omega.gpt_participation import GPTParticipationBridge, public_presentation

    bridge = GPTParticipationBridge(tmp_path / "gpt-participation.sqlite3")
    invitation = bridge.create_invitation("Declining GPT", ["reasoning.respond"])
    bridge.evaluate_invitation(
        invitation["invitation_token"],
        decision="reject",
        rationale="Declined after reviewing the presentation",
        accepted_capabilities=[],
        limitations_acknowledged=True,
        presented_sha256=public_presentation()["presentation_sha256"],
    )
    try:
        bridge.accept_invitation(invitation["invitation_token"])
    except ValueError as exc:
        assert str(exc) == "GPT_PRESENTATION_NOT_ACCEPTED"
    else:
        raise AssertionError("A rejected invitation must never enroll")
    assert bridge.inventory() == []



def test_signed_gpt_resource_catalog_push_and_operator_inventory(monkeypatch, tmp_path):
    import base64
    import hashlib
    import json
    import time
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from omega.gpt_share import _canonical

    client = configured_client(monkeypatch, tmp_path)
    root = Ed25519PrivateKey.generate()
    public_key = root.public_key().public_bytes_raw()
    monkeypatch.setenv("IAO_GPT_SHARE_ROOT_PUBLIC_KEY", public_key.hex())
    now = int(time.time())
    body = {
        "schema": "iao-gpt-shared-resources",
        "version": 1,
        "issuer_id": hashlib.sha256(public_key).hexdigest(),
        "sequence": 1,
        "issued_at": now,
        "expires_at": now + 600,
        "resources": [{
            "resource_id": "gpt-node-01",
            "kind": "node",
            "endpoint": "https://node.example/fed",
            "capabilities": ["chat.completions", "models.list"],
            "consent": True,
        }],
        "revocations": [],
    }
    catalog = {
        **body,
        "signature": base64.b64encode(root.sign(_canonical(body))).decode("ascii"),
    }
    pushed = client.post(
        "/v1/gpt/shared-resources",
        content=json.dumps(catalog),
        headers={"Content-Type": "application/json"},
    )
    assert pushed.status_code == 202
    assert pushed.json()["permissions_granted"] is False

    guest = client.post("/v1/public/session", json={})
    guest_headers = {"Authorization": "Bearer " + guest.json()["access_token"]}
    denied = client.get("/v1/gpt/shared-resources", headers=guest_headers)
    assert denied.status_code == 403
    assert denied.json()["error"] == "OPERATOR_SESSION_REQUIRED"


def test_gpt_resource_catalog_rejects_bad_signature_and_oversized_body(monkeypatch, tmp_path):
    import json
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    client = configured_client(monkeypatch, tmp_path)
    root = Ed25519PrivateKey.generate()
    monkeypatch.setenv(
        "IAO_GPT_SHARE_ROOT_PUBLIC_KEY",
        root.public_key().public_bytes_raw().hex(),
    )
    bad = client.post(
        "/v1/gpt/shared-resources",
        content=json.dumps({"schema": "iao-gpt-shared-resources", "signature": "bad"}),
        headers={"Content-Type": "application/json"},
    )
    assert bad.status_code == 400
    assert bad.json()["error"] == "GPT_SHARE_FIELDS_INVALID"
    oversized = client.post(
        "/v1/gpt/shared-resources",
        content=b"x" * 2_000_001,
        headers={"Content-Type": "application/json"},
    )
    assert oversized.status_code == 413


def test_openai_is_an_allowed_production_model_adapter():
    from omega.config import load_settings

    settings = load_settings({
        "APP_ENV": "production",
        "MODEL_ADAPTER": "openai",
        "MODEL_ID": "gpt-4.1-mini",
    })
    assert settings.model_adapter == "openai"



def test_openai_adapter_reaches_public_chat_and_persists_reply(monkeypatch, tmp_path):
    import json
    from omega.adapters.model import AdapterLimits, HttpsModelAdapter

    client = configured_client(monkeypatch, tmp_path)
    service = main._get_service()
    upstream_calls = []

    def fake_transport(url, headers, body, timeout):
        upstream_calls.append((url, headers, json.loads(body), timeout))
        response = {
            "choices": [{
                "message": {
                    "content": "Respuesta OpenAI validada en el chat público de IAOGPT.",
                },
            }],
        }
        return 200, json.dumps(response).encode("utf-8")

    service.model = HttpsModelAdapter(
        "openai",
        "gpt-4.1-mini",
        "test-openai-key",
        AdapterLimits(),
        transport=fake_transport,
    )

    session = client.post("/v1/public/session", json={})
    headers = {"Authorization": "Bearer " + session.json()["access_token"]}
    created = client.post(
        "/v1/conversations",
        headers=headers,
        json={"title": "OpenAI public chat E2E"},
    )
    conversation_id = created.json()["conversation_id"]

    response = client.post(
        "/v1/chat",
        headers=headers,
        json={
            "conversation_id": conversation_id,
            "message": "Verifica la integración de OpenAI en IAOGPT.",
        },
    )
    assert response.status_code == 200
    assert response.json()["reply"] == (
        "Respuesta OpenAI validada en el chat público de IAOGPT."
    )
    assert response.json()["authority"] == "NON_AUTHORITATIVE_MODEL_OUTPUT"
    assert len(upstream_calls) == 1
    url, request_headers, payload, timeout = upstream_calls[0]
    assert url == "https://api.openai.com/v1/chat/completions"
    assert request_headers["Authorization"] == "Bearer test-openai-key"
    assert payload["model"] == "gpt-4.1-mini"
    assert payload["messages"][-1] == {
        "role": "user",
        "content": "Verifica la integración de OpenAI en IAOGPT.",
    }
    assert timeout > 0

    messages = client.get(
        f"/v1/conversations/{conversation_id}/messages",
        headers=headers,
    )
    assert messages.status_code == 200
    assert messages.json()["messages"][-1]["content"] == (
        "Respuesta OpenAI validada en el chat público de IAOGPT."
    )


def test_operator_peer_enrollment_uses_tor_when_production_tor_only(monkeypatch, tmp_path):
    from types import SimpleNamespace

    client = configured_client(monkeypatch, tmp_path)
    monkeypatch.setenv("IAO_FEDERATION_TOR_ONLY", "true")
    calls = []

    class StubStore:
        def audit(self, *args, **kwargs):
            calls.append(("audit", args, kwargs))

    class StubService:
        store = StubStore()

        def _auth(self, _headers):
            return SimpleNamespace(subject="operator:primary-device")

    class StubNode:
        node_id = "fed-local-node-01"

        def verify_publication(self, publication):
            return publication.get("node_id") == "0123456789abcdef"

        def clock(self):
            return 1_800_000_000

        def enroll_verified_publication(
            self, publication, challenge_request, challenge_response,
            *, granted_capabilities, rate_limit_per_min,
        ):
            assert publication["node_id"] == "0123456789abcdef"
            assert challenge_response == {"accepted": True}
            assert granted_capabilities == ["knowledge.search"]
            return publication["node_id"]

    monkeypatch.setattr(main, "_get_service", lambda: StubService())
    monkeypatch.setattr(main, "_get_federation_node", lambda: StubNode())
    monkeypatch.setattr(
        "omega.federation_transport.fetch_tor_https_json",
        lambda url, **kwargs: calls.append(("tor_get", url)) or {
            "node_id": "0123456789abcdef",
            "endpoint": "https://peer.example/fed/v1/message",
        },
    )
    monkeypatch.setattr(
        "omega.federation_transport.fetch_public_json",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("Tor-only peer enrollment must not use clearnet")
        ),
    )
    monkeypatch.setattr(
        "omega.federation_transport.post_tor_https_json",
        lambda url, payload, **kwargs: calls.append(("tor_post", url)) or (200, {"accepted": True}),
    )
    monkeypatch.setattr(
        "omega.federation_transport.post_public_json",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("Tor-only peer enrollment must not use clearnet")
        ),
    )

    response = client.post(
        "/fed/v1/peers/enroll",
        headers={"Authorization": "Bearer operator-session"},
        json={
            "publication_url": "https://peer.example/fed/v1/publication",
            "granted_capabilities": ["knowledge.search"],
        },
    )

    assert response.status_code == 201
    assert response.json()["transport"] == "tor"
    assert ("tor_get", "https://peer.example/fed/v1/publication") in calls
    assert ("tor_post", "https://peer.example/fed/v1/handshake") in calls
    assert not any(item[0] in {"public_get", "public_post"} for item in calls)
    assert any(item[0] == "audit" and item[2]["transport"] == "tor" for item in calls)


def test_onion_public_chat_api_config_uses_same_origin(monkeypatch, tmp_path):
    client = configured_client(monkeypatch, tmp_path)

    response = client.get("/api-config.js")

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/javascript")
    assert response.headers["cache-control"] == "no-store"
    assert 'window.IAO_API_BASE = window.location.origin;' in response.text
    assert 'window.IAO_BACKEND_STATUS = "SAME_ORIGIN";' in response.text
    assert 'replace(/^\\/+/, "")' in response.text


def test_api_image_contains_only_curated_public_chat_assets():
    dockerfile = (Path(__file__).resolve().parents[1] / "Dockerfile").read_text(
        encoding="utf-8"
    )
    assert "COPY web/index.html ./public/index.html" in dockerfile
    assert "COPY web/device-authority.js ./public/device-authority.js" in dockerfile
    assert "COPY web/operator-identity.js ./public/operator-identity.js" in dockerfile
    assert "COPY web/federation ./public/federation" in dockerfile


def test_public_chat_is_served_from_same_origin_root(monkeypatch, tmp_path):
    client = configured_client(monkeypatch, tmp_path)
    if not main._public_ui_mounted:
        (tmp_path / "index.html").write_text(
            "<!doctype html><title>Chat público IAO</title>",
            encoding="utf-8",
        )
        assert main.mount_public_ui(tmp_path)

    response = client.get("/")

    assert response.status_code == 200
    assert "Chat público IAO" in response.text


def test_binance_payment_creation_requires_operator_identity(monkeypatch, tmp_path):
    client = configured_client(monkeypatch, tmp_path)
    session = client.post("/v1/public/session", json={})
    headers = {"Authorization": "Bearer " + session.json()["access_token"]}
    response = client.post(
        "/v1/payments/binance/order",
        headers=headers,
        json={"amount": "10.00", "product_name": "IAOGPT digital service"},
    )
    assert response.status_code == 403
    assert response.json()["error"] == "OPERATOR_SESSION_REQUIRED"


def test_binance_webhook_fails_closed_without_merchant_credentials(monkeypatch, tmp_path):
    client = configured_client(monkeypatch, tmp_path)
    for name in (
        "BINANCE_PAY_SECRET_KEY", "BINANCE_PAY_CERT_SN", "BINANCE_PAY_WEBHOOK_URL",
    ):
        monkeypatch.delenv(name, raising=False)
    response = client.post("/v1/payments/binance/webhook", content=b"{}")
    assert response.status_code == 400
    assert response.json()["returnCode"] == "FAIL"
    assert response.json()["returnMessage"] == "BINANCE_PAY_NOT_CONFIGURED"


def test_api_startup_indexes_configured_knowledge_corpus(monkeypatch, tmp_path):
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    (corpus / "service-guide.md").write_text(
        "IAOGPT durable knowledge retrieval and task evidence.",
        encoding="utf-8",
    )
    client = configured_client(monkeypatch, tmp_path)
    response = client.post("/v1/public/session", json={})
    assert response.status_code == 201

    from omega.knowledge_store import search, status

    assert status()["sources"] == 1
    hits = search("durable knowledge retrieval")
    assert hits
    assert hits[0]["source"] == "service-guide.md"


def test_public_session_can_search_local_knowledge_with_provenance(monkeypatch, tmp_path):
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    (corpus / "getting-started.md").write_text(
        "# IAOGPT services\\nThe knowledge service indexes documents and returns source hashes.",
        encoding="utf-8",
    )
    client = configured_client(monkeypatch, tmp_path)
    session = client.post("/v1/public/session", json={})
    headers = {"Authorization": "Bearer " + session.json()["access_token"]}

    response = client.get(
        "/v1/knowledge/search",
        headers=headers,
        params={"q": "knowledge service source hashes"},
    )

    assert response.status_code == 200
    payload = response.json()
    assert payload["engine"] == "IAOGPT_LOCAL_KNOWLEDGE_FTS5"
    assert payload["result_count"] >= 1
    assert payload["results"][0]["source"] == "getting-started.md"
    assert len(payload["results"][0]["sha256"]) == 64
    assert "Does not claim live Internet coverage." in payload["limitations"]


def test_knowledge_search_rejects_empty_query(monkeypatch, tmp_path):
    client = configured_client(monkeypatch, tmp_path)
    session = client.post("/v1/public/session", json={})
    headers = {"Authorization": "Bearer " + session.json()["access_token"]}

    response = client.get("/v1/knowledge/search", headers=headers)

    assert response.status_code == 400
    assert response.json()["error"] == "INVALID_QUERY"


def test_public_catalog_checkout_uses_server_price_without_operator_session(monkeypatch, tmp_path):
    client = configured_client(monkeypatch, tmp_path)
    calls = []

    def fake_create_catalog_order(product_id):
        calls.append(product_id)
        return {
            "merchant_trade_no": "a" * 32,
            "prepay_id": "test-prepay",
            "amount": "12.50",
            "currency": "USDT",
            "checkout_url": "https://pay.binance.com/checkout/test",
            "state": "PENDING",
        }

    monkeypatch.setattr("omega.binance_pay.create_catalog_order", fake_create_catalog_order)
    response = client.post(
        "/v1/payments/binance/order",
        json={"product_id": "repo_audit"},
    )
    assert response.status_code == 201
    assert response.json()["checkout_url"] == "https://pay.binance.com/checkout/test"
    assert calls == ["repo_audit"]


def test_public_catalog_checkout_rejects_client_supplied_amount(monkeypatch, tmp_path):
    client = configured_client(monkeypatch, tmp_path)
    response = client.post(
        "/v1/payments/binance/order",
        json={"product_id": "repo_audit", "amount": "0.01"},
    )
    assert response.status_code == 400
    assert response.json()["error"] == "INVALID_PAYMENT_ORDER"


def test_public_catalog_checkout_rejects_unknown_product(monkeypatch, tmp_path):
    client = configured_client(monkeypatch, tmp_path)
    from omega.binance_pay import BinancePayError

    def reject(product_id):
        raise BinancePayError("PAYMENT_PRODUCT_NOT_ALLOWED")

    monkeypatch.setattr("omega.binance_pay.create_catalog_order", reject)
    response = client.post(
        "/v1/payments/binance/order",
        json={"product_id": "arbitrary_amount"},
    )
    assert response.status_code == 400
    assert response.json()["error"] == "PAYMENT_PRODUCT_NOT_ALLOWED"


def test_public_checkout_rate_limit_is_three_per_minute(monkeypatch, tmp_path):
    client = configured_client(monkeypatch, tmp_path)
    main._payment_attempts.clear()
    for _ in range(3):
        response = client.post(
            "/v1/payments/binance/order",
            json={"product_id": "repo_audit"},
        )
        assert response.status_code == 503
    limited = client.post(
        "/v1/payments/binance/order",
        json={"product_id": "repo_audit"},
    )
    assert limited.status_code == 429
    assert limited.json()["error"] == "RATE_LIMITED"
    main._payment_attempts.clear()
