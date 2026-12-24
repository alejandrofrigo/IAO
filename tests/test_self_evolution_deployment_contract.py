from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_self_evolution_is_an_opt_in_sidecar_sharing_peer_state():
    source = (ROOT / "compose.peer-runtime.yaml").read_text(encoding="utf-8")
    assert "  self-evolution:" in source
    assert 'profiles: ["self-evolution"]' in source
    assert 'command: ["python", "-m", "omega.self_evolution_runtime"]' in source
    assert "peer-state:/var/lib/iao" in source
    assert "depends_on:" in source


def test_self_evolution_secrets_are_runtime_validated_not_required_for_compose_parse():
    source = (ROOT / "compose.peer-runtime.yaml").read_text(encoding="utf-8")
    assert 'OMEGA_TOKEN_KEY: "${OMEGA_TOKEN_KEY:-}"' in source
    assert 'AUDIT_HMAC_KEY: "${AUDIT_HMAC_KEY:-}"' in source
    runtime = (ROOT / "omega" / "self_evolution_runtime.py").read_text(encoding="utf-8")
    assert "SELF_EVOLUTION_TOKEN_KEY_REQUIRED" in runtime
    assert "AUDIT_HMAC_KEY_REQUIRED" in runtime
    assert "IAO_REPAIR_WORKSPACE: /var/lib/iao/repair-workspace" in source


def test_self_evolution_sidecar_does_not_mount_container_engine_socket():
    source = (ROOT / "compose.peer-runtime.yaml").read_text(encoding="utf-8")
    sidecar = source.split("  self-evolution:", 1)[1].split("\nvolumes:", 1)[0]
    assert "/var/run/docker.sock" not in sidecar
    assert "cap_drop: [ALL]" in sidecar
    assert "no-new-privileges:true" in sidecar


def test_perpetual_autoevolution_contract_requires_effective_activation_and_recovery():
    docs = (ROOT / "docs" / "SELF_EVOLUTION_RUNTIME.md").read_text(encoding="utf-8")
    assert "ciclo operativo continuo" in docs
    assert "autopromoción efectiva" in docs
    assert "activación efectiva" in docs
    assert "Revertir y reintentar" in docs
    assert "Repetir indefinidamente" in docs
    assert "NOT_ACTIVATED_RUNNING_PROCESS_UNCHANGED" in docs
    assert "no cuenta como autoevolución efectiva" in docs
    assert "nunca directamente sobre el árbol activo" in docs
    assert "falla de forma cerrada" in docs
