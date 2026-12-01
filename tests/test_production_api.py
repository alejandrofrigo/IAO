"""End-to-end API adapter tests against a real temporary SQLite store."""
import base64
import hashlib
import json
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient

from apps.api import main
from omega.cognitive_runtime import CognitiveQueue
from omega.store import Store


def _valid_onion_hostname():
    public_key = bytes(range(32))
    version = bytes([3])
    checksum = hashlib.sha3_256(
        b".onion checksum" + public_key + version
    ).digest()[:2]
    return (
        base64.b32encode(public_key + checksum + version).decode().lower()
        + ".onion"
    )


def configured_client(monkeypatch, tmp_path):
    monkeypatch.setenv("OMEGA_DEV_TOKEN_KEY", "test-token-key-" + "x" * 40)
    monkeypatch.setenv("AUDIT_HMAC_KEY", "test-audit-key-" + "y" * 48)
    monkeypatch.setenv("IAO_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("IAO_CORPUS_DIR", str(tmp_path / "corpus"))
    monkeypatch.setenv("MODEL_ADAPTER", "disabled")
    monkeypatch.setenv("IAO_AUTONOMY_WORKER_ENABLED", "false")
    monkeypatch.delenv("IAO_LLM_ROUTER", raising=False)
    monkeypatch.setenv("IAO_DEVICE_ENROLLMENT_CODE", "one-time-enrollment-code-" + "z" * 32)
    monkeypatch.setenv("IAO_DEVICE_ENROLLMENT_ENABLED", "1")
    main._service = None
    main._device_authority = None
    main._federation_node = None
    if main._autonomous_core is not None:
        main._autonomous_core.stop_worker(timeout=1)
    main._autonomous_core = None
    main._autonomous_core_status.update({"enabled": False, "running": False, "recovered_tasks": 0})
    main._federation_worker_status.update({
        "autojoin": False, "discovery": False, "external_network": False,
    })
    # API contract tests must not launch real network workers.
    monkeypatch.setattr(main, "_ensure_federation", lambda service: None)
    return TestClient(main.app)




def test_fastapi_lifespan_cognitive_worker_processes_durable_queue(monkeypatch, tmp_path):
    from types import SimpleNamespace

    called = threading.Event()

    class FakeModel:
        provider = "test-model"

        def chat(self, messages):
            packet = json.loads(messages[-1]["content"])
            called.set()
            return json.dumps({
                "protocol": "iao-cognitive/1",
                "proposal_id": "proposal-fastapi-lifecycle",
                "task_id": packet["task_id"],
                "correlation_id": packet["correlation_id"],
                "created_at": datetime.now(timezone.utc).isoformat(),
                "engine": "test-model",
                "summary": "Resultado de integración",
                "assumptions": [],
                "steps": ["Verificar el ciclo FastAPI"],
                "uncertainties": [],
                "expected_evidence": ["Propuesta persistida"],
                "provenance": {
                    "origin": "model_provider",
                    "trust": "untrusted",
                    "actor_id": "test-model",
                },
            })

    monkeypatch.setenv("IAO_COGNITIVE_WORKER_ENABLED", "true")
    monkeypatch.setenv("IAO_COGNITIVE_POLL_SECONDS", "1")
    monkeypatch.setenv("IAO_COGNITIVE_LEASE_SECONDS", "10")
    store = Store(tmp_path / "omega.db", audit_key=b"c" * 32)
    queue = CognitiveQueue(store)
    task_id = queue.submit("operator:integration", "Probar worker FastAPI")
    service = SimpleNamespace(store=store, model=FakeModel())
    main._stop_cognitive_worker(timeout=1)
    try:
        assert main._start_cognitive_worker(service) is True
        assert called.wait(3)
        deadline = time.monotonic() + 3
        result = queue.get(task_id, "operator:integration")
        while result["state"] != "PROPOSED" and time.monotonic() < deadline:
            time.sleep(0.01)
            result = queue.get(task_id, "operator:integration")
        assert result["state"] == "PROPOSED"
        assert result["proposal"]["provenance"]["trust"] == "untrusted"
        assert main._cognitive_worker_status["running"] is True
    finally:
        assert main._stop_cognitive_worker(timeout=3) is True
        store.close()

def test_liveness_does_not_require_database_or_model() -> None:
    response = TestClient(main.app).get("/health/live")
    assert response.status_code == 200
    assert response.json() == {"status": "live"}


def test_readiness_never_claims_full_production_before_security_gates(monkeypatch, tmp_path) -> None:
    client = configured_client(monkeypatch, tmp_path)
    response = client.get("/health/ready")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "degraded"
    assert body["production_gates"]["device_identity_verification"] == "integrated_read_only"
    assert body["production_gates"]["privileged_device_commands"] == "disabled"
    assert body["production_gates"]["identity_provider"] == "hmac_token_auth_oidc_unconfigured"
    federation = body["production_gates"]["independent_federation"]
    assert federation["status"] == "not_running"
    assert federation["peer_connectivity_confirmed"] is False
    assert federation["peer_trust_confirmed"] is False
    assert all(
        item["worker_running"] is False
        for item in federation["workers"].values()
    )
    assert body["production_gates"]["model_provider"] == "not_configured"
    assert body["production_gates"]["network_discovery"]["status"] == "unknown"
    assert body["production_gates"]["network_discovery"]["external_connectivity_confirmed"] is False
    assert body["production_gates"]["network_discovery"]["cryptographic_trust_confirmed"] is False


def test_autonomous_health_reports_live_worker_and_queue_without_task_payloads(monkeypatch):
    from types import SimpleNamespace

    class StubCore:
        worker = SimpleNamespace(is_alive=lambda: True)

        def status(self):
            return {
                "worker_running": True,
                "task_count": 4,
                "task_states": {"QUEUED": 2, "COMPLETED": 2},
            }

    monkeypatch.setattr(main, "_autonomous_core", StubCore())
    monkeypatch.setattr(
        main, "_autonomous_core_status",
        {"enabled": True, "running": True, "recovered_tasks": 1},
    )
    health = main._autonomous_core_health()
    assert health == {
        "status": "running_read_only",
        "worker_running": True,
        "task_count": 4,
        "task_states": {"QUEUED": 2, "COMPLETED": 2},
        "recovered_tasks": 1,
    }
    assert "tasks" not in health
    assert "payload" not in health


def test_autonomous_health_does_not_trust_stale_startup_flag(monkeypatch):
    from types import SimpleNamespace

    class StoppedCore:
        worker = SimpleNamespace(is_alive=lambda: False)

        def status(self):
            return {
                "worker_running": False,
                "task_count": 1,
                "task_states": {"QUEUED": 1},
            }

    monkeypatch.setattr(main, "_autonomous_core", StoppedCore())
    monkeypatch.setattr(
        main, "_autonomous_core_status",
        {"enabled": True, "running": True, "recovered_tasks": 0},
    )
    health = main._autonomous_core_health()
    assert health["status"] == "worker_stopped"
    assert health["worker_running"] is False
    assert health["task_states"] == {"QUEUED": 1}


def test_runtime_refuses_missing_persistent_keys(monkeypatch) -> None:
    monkeypatch.delenv("OMEGA_DEV_TOKEN_KEY", raising=False)
    monkeypatch.delenv("AUDIT_HMAC_KEY", raising=False)
    main._service = None
    with TestClient(main.app) as client:
        response = client.get("/health/ready")
    assert response.status_code == 503
    assert response.json()["status"] == "not_ready"
    assert response.json()["runtime_startup"] == {
        "status": "blocked", "reason": "PERSISTENT_KEYS_NOT_CONFIGURED",
    }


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

        def identity_publication(self, endpoint, capabilities, consent):
            return {
                "node_id": "0123456789abcdef",
                "endpoint": endpoint,
                "capabilities": capabilities,
                "consent": consent,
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

    monkeypatch.delenv("IAO_FEDERATION_PUBLIC_ORIGIN")
    hostname_file = tmp_path / "tor" / "hostname"
    hostname_file.parent.mkdir()
    hostname = _valid_onion_hostname()
    hostname_file.write_text(hostname + "\n", encoding="ascii")
    monkeypatch.setenv("IAO_TOR_HIDDEN_SERVICE_HOSTNAME_FILE", str(hostname_file))
    onion = client.get("/.well-known/iao-federation.json")
    assert onion.status_code == 200
    assert onion.json()["consent"] is True
    assert onion.json()["endpoint"] == "http://" + hostname + "/fed/v1/message"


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
    response = client.get("/health/ready")
    assert response.status_code == 200
    assert response.json()["status"] == "degraded"
    assert (tmp_path / "state" / "omega.db").is_file()

    
def test_autonomous_core_worker_starts_and_recovers_persisted_tasks(monkeypatch, tmp_path):
    from omega.autonomous_core import AutonomousCore
    import json

    monkeypatch.setenv("IAO_AUTONOMY_WORKER_ENABLED", "true")
    monkeypatch.setenv("IAO_AUTONOMY_INTERVAL_SECONDS", "10")
    monkeypatch.setenv("IAO_STATE_DIR", str(tmp_path / "state"))
    main._autonomous_core = None
    core = AutonomousCore(tmp_path / "state" / "autonomous-core")
    task = core.submit("self_check")
    with core.lock:
        data = json.loads(core.tasks_path.read_text("utf-8"))
        data["tasks"][0]["status"] = "RUNNING"
        core._save(data)

    started = main._ensure_autonomous_core()
    try:
        assert started is main._autonomous_core
        assert started.status()["worker_running"] is True
        assert main._autonomous_core_status["running"] is True
        assert main._autonomous_core_status["recovered_tasks"] == 1
        recovered = json.loads(started.tasks_path.read_text("utf-8"))
        assert recovered["tasks"][0]["status"] in {"QUEUED", "RUNNING", "COMPLETED", "BLOCKED"}
        assert recovered["tasks"][0]["id"] == task["id"]
    finally:
        started.stop_worker(timeout=2)
        main._autonomous_core = None
        main._autonomous_core_status.update({
            "enabled": False, "running": False, "recovered_tasks": 0,
        })


def test_existing_autonomous_core_worker_restarts_after_api_lifespan_restart(monkeypatch, tmp_path):
    from omega.autonomous_core import AutonomousCore

    monkeypatch.setenv("IAO_AUTONOMY_WORKER_ENABLED", "true")
    monkeypatch.setenv("IAO_AUTONOMY_INTERVAL_SECONDS", "10")
    monkeypatch.setenv("IAO_STATE_DIR", str(tmp_path / "state"))
    core = AutonomousCore(tmp_path / "state" / "autonomous-core")
    assert core.start_worker(interval=10) is True
    assert core.stop_worker(timeout=2) is True
    assert core.worker is not None and not core.worker.is_alive()

    monkeypatch.setattr(main, "_autonomous_core", core)
    monkeypatch.setattr(main, "_autonomous_core_status", {
        "enabled": True, "running": False, "recovered_tasks": 2,
    })
    try:
        assert main._ensure_autonomous_core() is core
        assert core.worker is not None and core.worker.is_alive()
        assert main._autonomous_core_status == {
            "enabled": True, "running": True, "recovered_tasks": 2,
        }
    finally:
        assert core.stop_worker(timeout=2) is True
        main._autonomous_core = None
        main._autonomous_core_status.update({
            "enabled": False, "running": False, "recovered_tasks": 0,
        })


def test_autonomous_core_can_be_disabled_explicitly(monkeypatch, tmp_path):
    monkeypatch.setenv("IAO_AUTONOMY_WORKER_ENABLED", "false")
    monkeypatch.setenv("IAO_STATE_DIR", str(tmp_path / "state"))
    main._autonomous_core = None
    assert main._ensure_autonomous_core() is None
    assert main._autonomous_core_status["enabled"] is False
    assert main._autonomous_core_status["running"] is False


def test_runtime_startup_failure_is_visible_without_breaking_liveness(monkeypatch):
    monkeypatch.setenv("OMEGA_DEV_TOKEN_KEY", "x" * 40)
    monkeypatch.setenv("AUDIT_HMAC_KEY", "y" * 48)
    monkeypatch.setenv("IAO_AUTONOMY_WORKER_ENABLED", "false")
    main._runtime_startup_status = {"status": "not_started", "reason": None}

    def fail_startup():
        raise RuntimeError("sensitive details must not escape")

    monkeypatch.setattr(main, "_get_service", fail_startup)
    with TestClient(main.app) as client:
        assert client.get("/health/live").status_code == 200

    assert main._runtime_startup_status == {
        "status": "degraded", "reason": "RuntimeError",
    }


def test_runtime_startup_reports_missing_keys_as_blocked(monkeypatch):
    monkeypatch.delenv("OMEGA_DEV_TOKEN_KEY", raising=False)
    monkeypatch.delenv("AUDIT_HMAC_KEY", raising=False)
    main._runtime_startup_status = {"status": "not_started", "reason": None}
    with TestClient(main.app) as client:
        assert client.get("/health/live").status_code == 200
    assert main._runtime_startup_status == {
        "status": "blocked", "reason": "PERSISTENT_KEYS_NOT_CONFIGURED",
    }




def test_production_runtime_rejects_hmac_auth_until_oidc_is_implemented(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("OMEGA_DEV_TOKEN_KEY", "d" * 64)
    monkeypatch.setenv("OMEGA_TOKEN_SIGNING_KEY", "production-signing-key-" + "p" * 48)
    try:
        main._runtime_token_key()
    except RuntimeError as exc:
        assert str(exc) == "PRODUCTION_OIDC_AUTH_NOT_IMPLEMENTED"
    else:
        raise AssertionError("production must not start with local HMAC bearer auth")


def test_nonproduction_runtime_keeps_development_key_compatibility(monkeypatch):
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.delenv("OMEGA_TOKEN_SIGNING_KEY", raising=False)
    monkeypatch.setenv("OMEGA_DEV_TOKEN_KEY", "dev-key-" + "x" * 40)
    assert main._runtime_token_key() == "dev-key-" + "x" * 40



def test_production_readiness_blocks_development_secret_even_with_audit_key(monkeypatch, tmp_path):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("OMEGA_DEV_TOKEN_KEY", "development-secret-" + "d" * 48)
    monkeypatch.delenv("OMEGA_TOKEN_SIGNING_KEY", raising=False)
    monkeypatch.setenv("AUDIT_HMAC_KEY", "audit-secret-" + "a" * 48)
    monkeypatch.setenv("IAO_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("IAO_CORPUS_DIR", str(tmp_path / "corpus"))
    (tmp_path / "corpus").mkdir()
    main._service = None
    main._federation_node = None
    with TestClient(main.app) as client:
        assert client.get("/health/live").status_code == 200
        response = client.get("/health/ready")
    assert response.status_code == 503
    assert response.json()["runtime_startup"] == {
        "status": "blocked", "reason": "PRODUCTION_OIDC_AUTH_NOT_IMPLEMENTED",
    }


def test_self_hosted_compose_forces_production_auth_mode():
    compose = Path(__file__).resolve().parents[1] / "deploy" / "compose.yaml"
    config = compose.read_text(encoding="utf-8")
    assert "APP_ENV: production" in config
    assert "/health/ready" in config
    assert "d.get('status') == 'ready'" in config
    assert "runtime_startup" in config
    assert "/health/live" not in config


def test_production_environment_template_fails_closed_without_generated_secrets():
    template = Path(__file__).resolve().parents[1] / "deploy" / ".env.production.example"
    values = {
        line.split("=", 1)[0]: line.split("=", 1)[1]
        for line in template.read_text(encoding="utf-8").splitlines()
        if "=" in line and not line.lstrip().startswith("#")
    }
    assert values["APP_ENV"] == "production"
    assert values["OMEGA_TOKEN_SIGNING_KEY"] == ""
    assert values["AUDIT_HMAC_KEY"] == ""
    assert values["IAO_CORS_ORIGINS"] == ""


def test_federation_health_reports_live_threads_not_stale_start_flags(monkeypatch):
    from omega import federation_autojoin, federation_discovery, external_network

    class Worker:
        def __init__(self, alive):
            self.alive = alive
        def is_alive(self):
            return self.alive

    monkeypatch.setattr(main, "_federation_worker_status", {
        "autojoin": True, "discovery": True, "external_network": True,
    })
    monkeypatch.setattr(federation_autojoin, "_THREAD", Worker(True))
    monkeypatch.setattr(federation_discovery, "_THREAD", Worker(False))
    monkeypatch.setattr(external_network, "_THREAD", None)

    health = main._federation_worker_health()
    assert health["status"] == "running_unverified"
    assert health["workers"]["autojoin"]["worker_running"] is True
    assert health["workers"]["discovery"]["worker_running"] is False
    assert health["workers"]["external_network"]["worker_running"] is False
    assert health["peer_connectivity_confirmed"] is False
    assert health["peer_trust_confirmed"] is False


def test_existing_federation_identity_restarts_workers_after_api_restart(monkeypatch, tmp_path):
    from types import SimpleNamespace
    from omega import federation_autojoin, federation_discovery, external_network

    node = object()
    calls = []
    monkeypatch.setenv("IAO_STATE_DIR", str(tmp_path))
    monkeypatch.setattr(main, "_federation_node", node)
    monkeypatch.setattr(
        federation_autojoin, "start_federation_autojoin",
        lambda received_node, state: (calls.append(("autojoin", received_node, state)) or True),
    )
    monkeypatch.setattr(
        federation_discovery, "start_federation_discovery",
        lambda state: (calls.append(("discovery", state)) or True),
    )
    monkeypatch.setattr(
        external_network, "start_external_network",
        lambda state, fed_node=None: (
            calls.append(("external_network", state, fed_node)) or True
        ),
    )
    main._federation_worker_status.update({
        "autojoin": False, "discovery": False, "external_network": False,
    })

    service = SimpleNamespace(store=SimpleNamespace(audit=lambda *args, **kwargs: None))
    assert main._ensure_federation(service) is node
    assert [item[0] for item in calls] == [
        "autojoin", "discovery", "external_network",
    ]
    assert calls[0][1] is node
    assert calls[2][2] is node



def test_public_federation_plane_starts_without_production_chat_auth(monkeypatch, tmp_path):
    from omega import external_network, federation_autojoin, federation_discovery

    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("OMEGA_DEV_TOKEN_KEY", "d" * 64)
    monkeypatch.setenv("AUDIT_HMAC_KEY", "a" * 64)
    monkeypatch.setenv("IAO_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("IAO_CORPUS_DIR", str(tmp_path / "corpus"))
    monkeypatch.setenv("IAO_FEDERATION_PUBLIC_PEERING", "true")
    hostname_file = tmp_path / "onion" / "hostname"
    hostname_file.parent.mkdir()
    hostname = _valid_onion_hostname()
    hostname_file.write_text(hostname + "\n", encoding="ascii")
    monkeypatch.setenv("IAO_TOR_HIDDEN_SERVICE_HOSTNAME_FILE", str(hostname_file))

    monkeypatch.setattr(federation_autojoin, "start_federation_autojoin", lambda *a, **k: False)
    monkeypatch.setattr(federation_discovery, "start_federation_discovery", lambda *a, **k: False)
    monkeypatch.setattr(external_network, "start_external_network", lambda *a, **k: False)
    main._service = None
    main._federation_node = None
    (tmp_path / "corpus").mkdir()

    with TestClient(main.app) as client:
        assert client.get("/health/ready").status_code == 503
        publication = client.get("/.well-known/iao-federation.json")
        assert publication.status_code == 200
        assert publication.json()["endpoint"] == (
            "http://" + hostname + "/fed/v1/message"
        )
        assert client.get("/fed/v1/identity").status_code == 200
        status = client.get("/fed/v1/status")
        assert status.status_code == 200
        assert status.json()["onion_service_published"] is True
        assert status.json()["private_chat_authentication"] == "BLOCKED_UNTIL_OIDC_ACCEPTED"
        assert status.json()["peer_trust_confirmed"] is False
        assert status.json()["auto_enrollment_enabled"] is False

    # Public federation has its own read-only store/registry path; it does not
    # silently enable the operator-authenticated chat service.
    assert main._service is None
    assert main._runtime_startup_status["reason"] == "PRODUCTION_OIDC_AUTH_NOT_IMPLEMENTED"



def test_federation_health_distinguishes_verified_onion_identity_from_peer_trust(monkeypatch):
    from omega import external_network

    monkeypatch.setattr(external_network, "network_status", lambda *_: {
        "status": "observed",
        "verified_onion_peer_count": 1,
        "external_connectivity_confirmed": True,
        "cryptographic_trust_confirmed": False,
    })
    health = main._federation_worker_health()
    assert health["status"] == "onion_identity_verified_unenrolled"
    assert health["verified_onion_peer_count"] == 1
    assert health["peer_connectivity_confirmed"] is True
    assert health["peer_trust_confirmed"] is False
