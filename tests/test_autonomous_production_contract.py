from pathlib import Path


def test_production_compose_separates_api_and_autonomous_worker():
    content = Path("compose.production.yaml").read_text(encoding="utf-8")
    assert 'IAO_AUTONOMY_WORKER_ENABLED: "false"' in content
    assert 'IAO_COGNITIVE_WORKER_ENABLED: "false"' in content
    assert 'IAO_CONSTRUCTION_PLANNER_ENABLED: "false"' in content
    assert "MODEL_PROVIDER: ${MODEL_PROVIDER:-disabled}" in content
    assert "MODEL_ID: ${MODEL_ID:-unconfigured}" in content
    assert "MODEL_API_KEY: ${MODEL_API_KEY:-}" in content
    assert "restart: unless-stopped" in content
    assert "iao-state:/var/lib/iao" in content
    assert "iao-construction-worker:" in content
    assert "omega.construction_worker" in content
    assert "construction-supervisor" in content


def test_production_runbook_does_not_claim_oidc_or_host_is_ready():
    content = Path("docs/iao-production-runtime.md").read_text(encoding="utf-8")
    assert "PRODUCTION_OIDC_AUTH_NOT_IMPLEMENTED" in content
    assert "not a persistent IAO production host" in content
    assert "not evidence of 24/7 uptime" in content
