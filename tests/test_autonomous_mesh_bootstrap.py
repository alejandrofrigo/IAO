from __future__ import annotations

import importlib.util
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = ROOT / "tools" / "start_iaogpt_mesh.py"
SPEC = importlib.util.spec_from_file_location("iao_mesh_bootstrap", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
bootstrap = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(bootstrap)


def test_first_contact_defaults_to_no_local_or_remote_consent():
    env = {}
    policy = bootstrap.configure_first_contact_environment(env)

    assert env["IAO_LIBP2P_FEDERATION_CONSENT"] == "0"
    assert env["IAO_LIBP2P_AUTO_ADMIT_BASIC"] == "0"
    assert env["IAO_LIBP2P_CONSENT"] == "0"
    assert policy["local_federation_consent"] is False
    assert policy["remote_consent_assumed"] is False
    assert policy["remote_code_execution"] is False
    assert policy["central_coordinator"] is False


def test_explicit_local_opt_out_is_preserved():
    env = {"IAO_LIBP2P_FEDERATION_CONSENT": "false", "IAO_LIBP2P_CONSENT": "false"}
    policy = bootstrap.configure_first_contact_environment(env)

    assert env["IAO_LIBP2P_FEDERATION_CONSENT"] == "false"
    assert env["IAO_LIBP2P_CONSENT"] == "false"
    assert policy["local_federation_consent"] is False
    assert policy["remote_consent_assumed"] is False


def test_first_contact_uses_user_owned_state_directory_by_default():
    env = {}
    bootstrap.configure_first_contact_environment(env)
    assert Path(env["IAO_STATE_DIR"]) == Path.home() / ".iao"


def test_explicit_state_directory_is_preserved():
    env = {"IAO_STATE_DIR": "/custom/iao-state"}
    bootstrap.configure_first_contact_environment(env)
    assert env["IAO_STATE_DIR"] == "/custom/iao-state"


def test_explicit_local_opt_in_spellings_are_accepted():
    for value in ("1", "true", "yes", "on", "TRUE"):
        policy = bootstrap.configure_first_contact_environment(
            {"IAO_LIBP2P_FEDERATION_CONSENT": value}
        )
        assert policy["local_federation_consent"] is True


def test_first_contact_never_enables_replication_or_storage_by_default():
    env = {}
    bootstrap.configure_first_contact_environment(env)
    assert env["IAO_LIBP2P_CONSENT"] == "0"
    assert env.get("IAO_EDGE_ADMISSION_ENABLED") is None
    assert env.get("IAO_EDGE_REPLICATION_ENABLED") is None


def test_network_launcher_imports_the_daemon_loader():
    source = MODULE_PATH.read_text(encoding="utf-8")
    assert "import importlib" in source
    assert 'importlib.import_module("iao_libp2p_federation_node")' in source
