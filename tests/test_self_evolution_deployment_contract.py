from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_self_evolution_is_an_opt_in_sidecar_sharing_peer_state():
    source = (ROOT / "compose.peer-runtime.yaml").read_text(encoding="utf-8")
    assert "  self-evolution:" in source
    assert 'profiles: ["self-evolution"]' in source
    assert 'command: ["python", "-m", "omega.self_evolution_runtime"]' in source
    assert "peer-state:/var/lib/iao" in source
    assert "depends_on:" in source


def test_self_evolution_requires_local_production_authority_secrets():
    source = (ROOT / "compose.peer-runtime.yaml").read_text(encoding="utf-8")
    assert "OMEGA_TOKEN_KEY: \"${OMEGA_TOKEN_KEY:?" in source
    assert "AUDIT_HMAC_KEY: \"${AUDIT_HMAC_KEY:?" in source
    assert "IAO_REPAIR_WORKSPACE: /var/lib/iao/repair-workspace" in source


def test_self_evolution_sidecar_does_not_mount_container_engine_socket():
    source = (ROOT / "compose.peer-runtime.yaml").read_text(encoding="utf-8")
    sidecar = source.split("  self-evolution:", 1)[1].split("\nvolumes:", 1)[0]
    assert "/var/run/docker.sock" not in sidecar
    assert "cap_drop: [ALL]" in sidecar
    assert "no-new-privileges:true" in sidecar


def test_self_evolution_documentation_states_non_deployment_and_fail_closed_rules():
    docs = (ROOT / "docs" / "SELF_EVOLUTION_RUNTIME.md").read_text(encoding="utf-8")
    assert "nunca directamente sobre el árbol activo" in docs
    assert "falla de forma cerrada" in docs
    assert "no demuestra por sí sola" in docs
