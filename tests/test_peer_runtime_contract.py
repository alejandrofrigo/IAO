from __future__ import annotations

from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_standalone_peer_runtime_has_its_own_durable_lifecycle():
    compose = (ROOT / "compose.peer-runtime.yaml").read_text(encoding="utf-8")
    assert "command: [\"python\", \"-m\", \"omega.activation_supervisor\"]" in compose
    assert "restart: unless-stopped" in compose
    assert "peer-state:/var/lib/iao" in compose
    assert "4001:4001/tcp" in compose
    assert "IAO_LIBP2P_FEDERATION_CONSENT:-false" in compose
    assert "IAO_LIBP2P_AUTO_ADMIT_BASIC:-true" in compose
    assert "IAO_LIBP2P_CONSENT:-false" in compose
    assert "IAO_LIBP2P_RELAY_HOP_OPT_IN:-false" in compose
    assert "IAO_EDGE_ADMISSION_ENABLED:-true" in compose
    assert "IAO_EDGE_REPLICATION_ENABLED:-true" in compose
    assert "IAO_EDGE_STORAGE_OFFER_BYTES:-0" in compose
    assert "IAO_LIBP2P_CONSENT:-false" in compose
    assert "federation-report.json" in compose
    assert "/etc/iao" not in compose
    assert "DOCKER_HOST" not in compose
    assert "cloudflare" not in compose.lower()


def test_standalone_runtime_automatically_joins_with_least_privilege():
    compose = (ROOT / "compose.peer-runtime.yaml").read_text(encoding="utf-8")
    daemon = (ROOT / "tools/iao_libp2p_federation_node.py").read_text(encoding="utf-8")
    assert "IAO_LIBP2P_CONSENT:-false" in compose
    assert "IAO_EDGE_STORAGE_OFFER_BYTES:-0" in compose
    assert "IAO_REMOTE_TASK_EXECUTION_OPT_IN" in daemon
    assert 'os.environ.get("IAO_REMOTE_TASK_EXECUTION_OPT_IN", "")' in daemon
    assert "SOVEREIGN_PROTOCOL_ID" in daemon
    assert "EdgeAdmissionRegistry" in daemon
    assert "if CONSENT and EDGE_ADMISSION_OPT_IN:" in daemon
    assert "if CONSENT and EDGE_REPLICATION_OPT_IN:" in daemon
    assert "create_resource_offer" in daemon
    assert "federation-report.json" in compose


def test_peer_launcher_consent_is_basic_only_and_never_enables_privileged_scopes():
    launcher = (ROOT / "tools/iao_peer_runtime.py").read_text(encoding="utf-8")
    assert "def configure_runtime_consents(" in launcher
    assert 'environ["IAO_LIBP2P_CONSENT"] = "true" if replication_consent else "false"' in launcher
    assert '"--replication-consent"' in launcher
    assert '"--memory-sync-consent"' in launcher
    assert '"--storage-quota-bytes"' in launcher


def test_production_peer_enables_replication_without_auto_offering_storage():
    compose = (ROOT / "compose.production.yaml").read_text(encoding="utf-8")
    assert 'IAO_EDGE_REPLICATION_ENABLED: "${IAO_EDGE_REPLICATION_ENABLED:-true}"' in compose
    assert 'IAO_EDGE_STORAGE_OFFER_BYTES: "${IAO_EDGE_STORAGE_OFFER_BYTES:-0}"' in compose


def test_operator_contract_preserves_bilateral_consent_and_independent_identity():
    document = (ROOT / "docs/operations/independent-peer-runtime.md").read_text(encoding="utf-8")
    for marker in (
        "bilateral offer/acceptance",
        "distinct identity",
        "signed receipt",
        "source-loss",
        "Zero means no outbound storage offer",
        "worldwide/permanent federation claim remains false",
    ):
        assert marker in document

def test_ephemeral_ci_runner_is_never_claimed_as_a_persistent_federation_peer():
    workflow = (
        ROOT / ".github/workflows/iaogpt-persistent-onion-deploy.yml"
    ).read_text(encoding="utf-8")
    assert "BLOCKED_PERSISTENT_PEER_HOST_NOT_CONFIGURED" in workflow
    assert "Record missing persistent peer host" in workflow
    assert "Execute standalone/local mode when SSH is not configured" not in workflow
    assert "tools/deploy_persistent_onion.py --mode standalone-or-local" not in workflow



def test_genesis_solo_is_wired_into_peer_daemon_before_network_start():
    daemon = (ROOT / "tools/iao_libp2p_federation_node.py").read_text(encoding="utf-8")
    launcher = (ROOT / "tools/iao_peer_runtime.py").read_text(encoding="utf-8")
    assert "initialize_genesis(" in daemon
    assert "identity_key_path=state_root /" in daemon
    assert '"--genesis-only"' in launcher
    assert "network_started" in launcher


def test_clean_install_has_no_preconfigured_bootstrap_peer_ids():
    discovery = (ROOT / "omega/libp2p_discovery.py").read_text(encoding="utf-8")
    assert "DEFAULT_BOOTSTRAP: tuple[str, ...] = ()" in discovery
    assert "bootstrap.libp2p.io/p2p/" not in discovery


def test_first_contact_launcher_requires_explicit_local_consent():
    launcher = (ROOT / "tools/start_iaogpt_mesh.py").read_text(encoding="utf-8")
    assert 'target.setdefault("IAO_LIBP2P_FEDERATION_CONSENT", "0")' in launcher
    assert 'target.setdefault("IAO_LIBP2P_AUTO_ADMIT_BASIC", "0")' in launcher
    assert 'target.setdefault("IAO_LIBP2P_CONSENT", "0")' in launcher
    assert 'if not args.genesis_only and not args.consent:' in launcher
    assert "basic_consent=args.consent" in launcher
