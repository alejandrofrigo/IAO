"""Contract tests for the hardened, persistent single-host production package."""
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_production_compose_is_private_and_persistent():
    compose = (ROOT / "compose.production.yaml").read_text(encoding="utf-8")
    assert 'APP_ENV: production' in compose
    assert '"127.0.0.1:8080:8080"' in compose
    assert 'IAO_SESSION_SIGNING_KEY: ${IAO_SESSION_SIGNING_KEY:?Set IAO_SESSION_SIGNING_KEY}' in compose
    assert 'OMEGA_TOKEN_SIGNING_KEY' not in compose
    assert 'IAO_OIDC_ISSUER: ${IAO_OIDC_ISSUER:?Set IAO_OIDC_ISSUER}' in compose
    assert 'IAO_OIDC_CLIENT_ID: ${IAO_OIDC_CLIENT_ID:?Set IAO_OIDC_CLIENT_ID}' in compose
    assert 'IAO_OIDC_REDIRECT_URI: ${IAO_OIDC_REDIRECT_URI:?Set IAO_OIDC_REDIRECT_URI}' in compose
    assert 'IAO_OIDC_RETURN_URI: ${IAO_OIDC_RETURN_URI:?Set IAO_OIDC_RETURN_URI}' in compose
    assert 'IAO_OPERATOR_BOOTSTRAP_CODE: ${IAO_OPERATOR_BOOTSTRAP_CODE:-}' in compose
    assert 'IAO_DEVICE_ENROLLMENT_CODE: ${IAO_DEVICE_ENROLLMENT_CODE:-}' in compose
    assert 'AUDIT_HMAC_KEY: ${AUDIT_HMAC_KEY:?Set AUDIT_HMAC_KEY}' in compose
    assert 'IAO_CORS_ORIGINS: ${IAO_CORS_ORIGINS:?Set IAO_CORS_ORIGINS' in compose
    assert 'iao-state:/var/lib/iao' in compose
    assert 'restart: unless-stopped' in compose
    assert 'read_only: true' in compose
    assert 'no-new-privileges:true' in compose
    assert 'cap_drop:' in compose and '      - ALL' in compose


def test_production_compose_does_not_enable_unconfigured_paid_or_llm_provider():
    compose = (ROOT / "compose.production.yaml").read_text(encoding="utf-8")
    assert "IAO_LLM_ROUTER" not in compose
    assert "ANTHROPIC_API_KEY" not in compose
    assert "GEMINI_API_KEY" not in compose
    assert "GROQ_API_KEY" not in compose


def test_production_docs_state_single_instance_and_unverified_infrastructure():
    docs = (ROOT / "docs" / "production-host.md").read_text(encoding="utf-8")
    assert "single API instance" in docs
    assert "do not scale replicas" in docs.lower()
    assert "does not establish global P2P connectivity" in docs
    assert "does not" in docs and "24/7 service" in docs


def test_construction_worker_is_independent_and_has_heartbeat_healthcheck():
    compose = (ROOT / "compose.production.yaml").read_text(encoding="utf-8")
    worker = compose.split("  iao-construction-worker:", 1)[1].split("\nvolumes:", 1)[0]
    assert "depends_on:" not in worker
    assert "worker-status.json" in worker
    assert "heartbeat_epoch" in worker
    assert "restart: unless-stopped" in worker
    assert "iao-state:/var/lib/iao" in worker
