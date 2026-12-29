"""Guard permanent IAOGPT principles and the minimum sovereign architecture contract."""
from __future__ import annotations

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
ADR = ROOT / "docs/ADR-024-sovereign-digital-only-invariant.md"
FIVE = ROOT / "docs/IAOGPT_FIVE_PERMANENT_CRITERIA.md"
AUDIT = ROOT / "scripts/replica_recurring_audit.py"
DECENTRALIZED_ONLY = ROOT / "docs/architecture/IAOGPT_DECENTRALIZED_ONLY_FEDERATION.md"
LEGACY_DISCOVERY = ROOT / "omega/federation_discovery_engine.py"
LEGACY_REGISTRY = ROOT / "omega/federation_registry_api.py"
LEGACY_COORDINATOR = ROOT / "omega/central_coordinator.py"
LEGACY_ONION_DISCOVERY = ROOT / "omega/onion_discovery.py"
LEGACY_EVIDENCE_FEED = ROOT / "omega/federation_evidence_feed.py"
NETWORK_DISCOVERY_CONFIG = ROOT / "config/network-discovery.json"
EDGE_CARGO = ROOT / "mobile/rust/edge-core/Cargo.toml"
EDGE_HOST = ROOT / "mobile/rust/edge-core/src/host.rs"
P2P_NODE = ROOT / "tools/iao_libp2p_federation_node.py"
MESH_POLICY = ROOT / "omega/federation_mesh_contract.py"
DECOOP = ROOT / "omega/decentralized_cooperation.py"
MODEL_ADAPTER = ROOT / "omega/adapters/model.py"
LLM_ROUTER = ROOT / "omega/llm_router.py"
MODEL_CONFIG = ROOT / "omega/config.py"
WEB_CHAT = ROOT / "web/iaogpt-gpt.js"
WEB_CHAT_HTML = ROOT / "web/iaogpt-gpt.html"
WEB_FEDERATION = ROOT / "web/hostless-federation.js"
API_MAIN = ROOT / "apps/api/main.py"
PAGES_WORKFLOW = ROOT / ".github/workflows/pages.yml"
CHAT_CONTRACT_WORKFLOW = ROOT / ".github/workflows/chat-web-availability.yml"
EPHEMERAL_CI_WORKFLOW = ROOT / ".github/workflows/ephemeral-runtime-qualification.yml"
PYPROJECT = ROOT / "pyproject.toml"
BASE_REQUIREMENTS = ROOT / "requirements.txt"
TERMUX_REQUIREMENTS = ROOT / "requirements-termux.txt"
CONSENSUS_GOSSIP = ROOT / "omega/federated_consensus_gossip.py"
RELEASE_DISTRIBUTION = ROOT / "omega/release_distribution.py"
PACKAGE_MIRROR = ROOT / "tools/iao_peer_package_mirror.py"
RELEASE_WORKFLOW = ROOT / ".github/workflows/peer-release-distribution.yml"
GOSSIP_BUS = ROOT / "omega/federation_gossipsub.py"
REMOVED_CENTRAL_PATHS = (
    ".github/workflows/github-node-manifest.yml",
    ".github/workflows/github-knowledge-service.yml",
    ".github/workflows/iaogpt-discovery-federation-handoff.yml",
    ".github/workflows/deploy-cloud-run.yml",
    ".github/workflows/iaogpt-persistent-onion-deploy.yml",
    "docs/PERSISTENT_ONION_DEPLOYMENT.md",
    "docs/PERSISTENT_WORKER_DEPLOYMENT.md",
    "docs/operations/persistent-worker-deployment.md",
    ".github/workflows/iaogpt-github-node.yml",
    "docs/GITHUB_EXECUTION_NODE.md",
    "docs/operations/independent-peer-runtime.md",
    "tests/test_deploy_persistent_onion.py",
    "tools/deploy_persistent_onion.py",
    "web/iaogpt-node.json",
    "web/federation/tor-directory.json",
    "docs/federation/tor-directory.json",
    "docs/GITHUB_NODE_BOOTSTRAP.md",
    "tools/github_knowledge_service.py",
    "scripts/ingest_p2p_discovery_evidence.py",
    "scripts/build_federation_improvement_proposal.py",
    "vercel.json",
    "render.production.yaml",
    "fly.toml",
    "compose.production.yaml",
    "tests/test_openai_model_adapter.py",
    "tests/test_openai_responses_adapter.py",
    "docs/OPENAI_TOOL_INTEGRATION.md",
    "web/invitation-atom.xml",
    "web/invitation-distribution.js",
    "web/invitation-feed.json",
    "web/invitation-feed.xml",
    "web/federation-invitation-prompt.js",
    "web/federation-invitation.html",
    "web/federation-invitation.js",
    "web/api-config.js",
    "tools/configure_pages_api.py",
    "tests/test_pages_api_config.py",
)

FIVE_CRITERIA = (
    "IAOGPT_CRITERION_DECENTRALIZED",
    "IAOGPT_CRITERION_FLEXIBLE",
    "IAOGPT_CRITERION_AUTONOMOUS",
    "IAOGPT_CRITERION_SELF_EVOLVING",
    "IAOGPT_CRITERION_IMMUTABLE",
)
REQUIRED_CONTRACT = (
    "MUST remain a 100% digital and 100% decentralized system",
    "MUST adapt to heterogeneous peers",
    "MUST autonomously discover, evaluate, schedule, execute",
    "MUST continuously detect limitations",
    "MUST NOT be removed, weakened, made conditional",
    "MUST reject a change that removes this contract",
    "detect → propose → isolate → test → validate → authorize → activate → observe → rollback/retry",
    "NOT_ATTESTED/BLOCKED, never PASS",
)


def main() -> int:
    errors: list[str] = []

    if not FIVE.is_file():
        errors.append("FIVE_PERMANENT_CRITERIA_CONTRACT_MISSING")
        five = ""
    else:
        five = FIVE.read_text(encoding="utf-8")
        for criterion in FIVE_CRITERIA:
            if criterion not in five:
                errors.append(f"PERMANENT_CRITERION_MISSING:{criterion}")
        for phrase in REQUIRED_CONTRACT:
            if phrase not in five:
                errors.append(f"PERMANENT_CONTRACT_RULE_MISSING:{phrase}")

    if not ADR.is_file():
        errors.append("ADR_024_MISSING")
        policy = ""
    else:
        policy = ADR.read_text(encoding="utf-8")
        for phrase in (
            "100% digital and 100% decentralized system",
            "No operating system or device class—including Linux or Android—may be a mandatory sovereign runtime.",
            "The same invariant applies permanently after that exit",
            "Linux servers, Linux hosts or Linux nodes",
            "GitHub Actions runners are ephemeral test workers only",
            "Any code, workflow, dependency, deployment recipe or PR",
            "Known implementation debt (not sovereignty evidence)",
            "omega/federation_discovery.py",
            "omega/peer_gossip_supervisor.py",
        ):
            if phrase not in policy:
                errors.append(f"ADR_024_REQUIRED_RULE_MISSING:{phrase}")

    if not AUDIT.is_file():
        errors.append("SOVEREIGN_REPLICA_AUDIT_MISSING")
        audit = ""
    else:
        audit = AUDIT.read_text(encoding="utf-8")
        if "LIBP2P_PEER_FEDERATION" not in audit:
            errors.append("REPLICA_AUDIT_NOT_LIBP2P")
        if "DISABLED_BY_SOVEREIGN_POLICY" not in audit:
            errors.append("LEGACY_HTTPS_NOT_DISABLED_BY_POLICY")
        if "omega.replica_discovery_http" in audit or "recurring_audit(" in audit:
            errors.append("CENTRAL_HTTPS_AUDIT_ADAPTER_REINTRODUCED")
        if '"host_required": False' not in audit:
            errors.append("LINUX_HOST_MUST_NOT_BE_REQUIRED")

    if not DECENTRALIZED_ONLY.is_file():
        errors.append("DECENTRALIZED_ONLY_FEDERATION_CONTRACT_MISSING")
        decentralized_contract = ""
    else:
        decentralized_contract = DECENTRALIZED_ONLY.read_text(encoding="utf-8")
        for phrase in (
            "one operating model: decentralized peer-to-peer",
            "A centralized mode or centralized fallback is forbidden.",
            "Kademlia DHT",
            "DANTE-inspired local reconnection",
            "Vault-style gossip",
            "MUST NOT switch to a central registry",
            "omega/federation_discovery_engine.py",
            "omega/federation_registry_api.py",
            "vercel.json",
            "render.production.yaml",
            "deploy-cloud-run.yml",
            "Full decentralized operation is accredited only when",
        ):
            if phrase not in decentralized_contract:
                errors.append(f"DECENTRALIZED_ONLY_CONTRACT_RULE_MISSING:{phrase}")

    bootstrap_source = (ROOT / "omega/libp2p_discovery.py").read_text(encoding="utf-8")
    bootstrap_runtime = (ROOT / "tools/iao_libp2p_federation_node.py").read_text(encoding="utf-8")
    if "DEFAULT_BOOTSTRAP: tuple[str, ...] = ()" not in bootstrap_source:
        errors.append("VENDOR_BOOTSTRAP_PEERS_MUST_NOT_BE_BUILT_IN")
    if "return []" not in bootstrap_source.split("def _validate_bootstrap", 1)[-1].split("def _dial_failure_counts", 1)[0]:
        errors.append("EMPTY_BOOTSTRAP_CONFIGURATION_MUST_REMAIN_EMPTY")
    if "for address in [*configured, *DEFAULT_BOOTSTRAP]" in bootstrap_runtime:
        errors.append("VENDOR_BOOTSTRAP_FALLBACK_REINTRODUCED")
    for forbidden in ("bootstrap.libp2p.io", "sg1.bootstrap.libp2p.io", "sv15.bootstrap.libp2p.io"):
        if forbidden in bootstrap_source or forbidden in bootstrap_runtime:
            errors.append(f"VENDOR_BOOTSTRAP_HOST_REINTRODUCED:{forbidden}")

    for path, forbidden in (
        (LEGACY_DISCOVERY, ("urllib.request", "raw.githubusercontent.com", "api.github.com", "connector.fetch")),
        (LEGACY_REGISTRY, ("urllib.request", "urlopen", "federation_discovery_engine")),
    ):
        if not path.is_file():
            errors.append(f"LEGACY_CENTRAL_PATH_FILE_MISSING:{path.relative_to(ROOT)}")
            continue
        source = path.read_text(encoding="utf-8")
        for marker in forbidden:
            if marker in source:
                errors.append(f"CENTRAL_REGISTRY_PATH_REINTRODUCED:{path.relative_to(ROOT)}:{marker}")

    if not LEGACY_COORDINATOR.is_file():
        errors.append("LEGACY_CENTRAL_COORDINATOR_FILE_MISSING")
    else:
        coordinator = LEGACY_COORDINATOR.read_text(encoding="utf-8")
        if "CENTRAL_COORDINATOR_FORBIDDEN_DECENTRALIZED_ONLY" not in coordinator:
            errors.append("LEGACY_CENTRAL_COORDINATOR_NOT_DISABLED")
        for marker in ("while True", "/proc", "subprocess", "control_plane", "importlib"):
            if marker in coordinator:
                errors.append(f"CENTRAL_COORDINATOR_RUNTIME_REINTRODUCED:{marker}")

    for path, forbidden in (
        (LEGACY_ONION_DISCOVERY, ("requests", "urllib", "urlopen", "httpx", "aiohttp", "https://")),
        (LEGACY_EVIDENCE_FEED, ("urllib.request", "urlopen", "raw.githubusercontent.com", "api.github.com")),
        (P2P_NODE, ("import_public_feed", "fetch_onion_peer_feed", "IAO_FEDERATION_EVIDENCE_FEED_URL", "public_candidate_feed_url")),
        (DECOOP, ("https://", "http://", "urlopen", "requests")),
    ):
        if not path.is_file():
            errors.append(f"P2P_DISCOVERY_ADAPTER_MISSING:{path.relative_to(ROOT)}")
            continue
        source = path.read_text(encoding="utf-8")
        for marker in forbidden:
            if marker in source:
                errors.append(f"EXTERNAL_DISCOVERY_PATH_REINTRODUCED:{path.relative_to(ROOT)}:{marker}")

    if not MESH_POLICY.is_file():
        errors.append("DECENTRALIZED_MESH_TOPOLOGY_POLICY_MISSING")
    else:
        mesh_source = MESH_POLICY.read_text(encoding="utf-8")
        for marker in ("MAX_OVERLAY_DEGREE = 32", "def overlay_dial_budget(", "CONNECTION_INVENTORY_UNAVAILABLE"):
            if marker not in mesh_source:
                errors.append(f"DECENTRALIZED_MESH_TOPOLOGY_POLICY_INCOMPLETE:{marker}")

    if not P2P_NODE.is_file():
        errors.append("P2P_NODE_RUNTIME_MISSING")
    else:
        node_source = P2P_NODE.read_text(encoding="utf-8")
        if "PUBLIC_DISCOVERY_DHT_PROTOCOL_PREFIX" in node_source or "_build_public_discovery_dht" in node_source or "/ipfs/kad/1.0.0" in node_source:
            errors.append("THIRD_PARTY_PUBLIC_DHT_OVERLAY_MUST_NOT_BE_REQUIRED")
        if "discovery_dht = dht" not in node_source:
            errors.append("DISCOVERY_MUST_USE_IAOGPT_APPLICATION_DHT")
        for marker in ("overlay_dial_budget(", "limit=transport_dial_limit", '"global_vertex_disjoint_routes_verified": False'):
            if marker not in node_source:
                errors.append(f"BOUNDED_NON_HUB_TOPOLOGY_NOT_ENFORCED:{marker}")
        for marker in ("create_mdns_discovery", "is_local_mdns_multiaddr", '"scope": "LOCAL_LINK_ONLY"'):
            if marker not in node_source:
                errors.append(f"DECENTRALIZED_LOCAL_LINK_DISCOVERY_MISSING:{marker}")
        if '"independence_group": admission["public_key"]' in node_source:
            errors.append("PEER_KEY_MUST_NOT_PROVE_INDEPENDENT_FAILURE_DOMAIN")
        if '"independent_failure_domains_verified": 0' not in node_source:
            errors.append("UNPROVEN_FAILURE_DOMAINS_MUST_NOT_BE_COUNTED")
    for path, forbidden in (
        (MODEL_ADAPTER, ("OpenAIResponsesAdapter", "HttpsModelAdapter", "api.openai.com", "api.anthropic.com", "generativelanguage.googleapis.com", "api.groq.com", "api.deepseek.com")),
        (LLM_ROUTER, ("llm-providers.json", "urllib.request", "urlopen", "openai-compatible-https")),
    ):
        if not path.is_file():
            errors.append(f"LOCAL_PEER_MODEL_ROUTER_MISSING:{path.relative_to(ROOT)}")
            continue
        source = path.read_text(encoding="utf-8")
        for marker in forbidden:
            if marker in source:
                errors.append(f"HOSTED_MODEL_PROVIDER_PATH_REINTRODUCED:{path.relative_to(ROOT)}:{marker}")
    if PYPROJECT.is_file():
        import tomllib
        try:
            project = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))
            core_dependencies = project.get("project", {}).get("dependencies", [])
        except (OSError, ValueError, tomllib.TOMLDecodeError):
            core_dependencies = ["INVALID_MANIFEST"]
        forbidden_core_packages = ("openai", "anthropic", "google-generativeai", "psycopg", "sqlalchemy", "docker")
        for dependency in core_dependencies:
            package = dependency.split(";", 1)[0].split("[", 1)[0].split("=", 1)[0].strip().lower()
            if package in forbidden_core_packages:
                errors.append(f"CENTRAL_SERVICE_CORE_DEPENDENCY_FORBIDDEN:{package}")
    else:
        errors.append("PYPROJECT_MANIFEST_MISSING")
    for path, forbidden in (
        (BASE_REQUIREMENTS, ("openai", "anthropic", "google-generativeai", "psycopg", "docker")),
        (TERMUX_REQUIREMENTS, ("openai", "anthropic", "google-generativeai", "psycopg", "docker==")),
    ):
        if not path.is_file():
            errors.append(f"DEPENDENCY_MANIFEST_MISSING:{path.relative_to(ROOT)}")
            continue
        content = path.read_text(encoding="utf-8").lower()
        for package in forbidden:
            if package in content:
                errors.append(f"CENTRAL_SERVICE_DEPENDENCY_FORBIDDEN:{path.relative_to(ROOT)}:{package}")
    if not MODEL_CONFIG.is_file() or 'allowed_adapters = {"disabled", "ollama"}' not in MODEL_CONFIG.read_text(encoding="utf-8"):
        errors.append("MODEL_CONFIG_MUST_ALLOW_ONLY_LOCAL_OLLAMA")
    if LLM_ROUTER.is_file():
        router_source = LLM_ROUTER.read_text(encoding="utf-8")
        for marker in ('"federation-pinned-https"', '"federation-libp2p"', "CENTRAL_MODEL_PROVIDER_FORBIDDEN"):
            if marker not in router_source:
                errors.append(f"PEER_ONLY_MODEL_ROUTING_INVARIANT_MISSING:{marker}")
    forbidden_runtime_markers = (
        "api.github.com", "raw.githubusercontent.com",
        "api.openai.com", "api.anthropic.com", "generativelanguage.googleapis.com",
        "api.groq.com", "api.deepseek.com", "cloudflare", "vercel.app", "render.com",
        "ssh://", "paramiko", "psycopg", "sqlalchemy", "postgresql://", "database_url",
        "/etc/iao", "/var/lib/iao", "openai_api_key", "anthropic_api_key",
    )
    runtime_roots = (ROOT / "omega", ROOT / "apps/api", ROOT / "web")
    for runtime_root in runtime_roots:
        if not runtime_root.exists():
            errors.append(f"RUNTIME_SOURCE_ROOT_MISSING:{runtime_root.relative_to(ROOT)}")
            continue
        suffixes = {".py", ".js"}
        for path in runtime_root.rglob("*"):
            if not path.is_file() or path.suffix.lower() not in suffixes:
                continue
            source = path.read_text(encoding="utf-8", errors="replace").lower()
            for marker in forbidden_runtime_markers:
                if marker in source:
                    errors.append(f"CENTRAL_RUNTIME_DEPENDENCY_FOUND:{path.relative_to(ROOT)}:{marker}")
    if not EPHEMERAL_CI_WORKFLOW.is_file():
        errors.append("EPHEMERAL_RUNTIME_CI_WORKFLOW_MISSING")
    else:
        ephemeral_source = EPHEMERAL_CI_WORKFLOW.read_text(encoding="utf-8")
        if "repository_dispatch" in ephemeral_source or "schedule:" in ephemeral_source:
            errors.append("GITHUB_ACTIONS_MUST_NOT_BE_A_SCHEDULED_OR_REMOTE_RUNTIME_NODE")
        if "Ephemeral CI build and runtime qualification" not in ephemeral_source:
            errors.append("GITHUB_ACTIONS_WORKFLOW_MUST_BE_EXPLICITLY_CI_ONLY")
    for path in (PAGES_WORKFLOW, CHAT_CONTRACT_WORKFLOW):
        if not path.is_file():
            errors.append(f"STATIC_CLIENT_WORKFLOW_MISSING:{path.relative_to(ROOT)}")
            continue
        workflow_source = path.read_text(encoding="utf-8")
        for marker in ("configure_pages_api.py", "network_pulse.py", "IAO_API_BASE_URL", "MIRROR_BASE"):
            if marker in workflow_source:
                errors.append(f"CENTRAL_STATIC_CLIENT_DEPENDENCY_REINTRODUCED:{path.relative_to(ROOT)}:{marker}")
    if PAGES_WORKFLOW.is_file():
        pages_source = PAGES_WORKFLOW.read_text(encoding="utf-8")
        if "Validate peer-hosted browser client (CI only)" not in pages_source:
            errors.append("PEER_HOSTED_CLIENT_VALIDATION_WORKFLOW_MISSING")
        for marker in ("actions/deploy-pages", "actions/upload-pages-artifact", "pages: write"):
            if marker in pages_source:
                errors.append(f"GITHUB_PAGES_DEPLOYMENT_FORBIDDEN:{marker}")
    if not API_MAIN.is_file():
        errors.append("PEER_LOCAL_API_RUNTIME_MISSING")
    else:
        api_source = API_MAIN.read_text(encoding="utf-8")
        for marker in ("/var/lib/iao", "/etc/iao", "https://alejandrofrigo.github.io"):
            if marker in api_source:
                errors.append(f"HOSTED_OR_LINUX_SPECIFIC_API_DEFAULT_FORBIDDEN:{marker}")
        if 'IAO_ENABLE_INTERNET_PULSE", "false' not in api_source:
            errors.append("EXTERNAL_INTERNET_PULSE_MUST_BE_OPT_IN")
        if 'Path.home() / ".iao" / "state"' not in api_source:
            errors.append("PEER_LOCAL_STATE_MUST_BE_OS_NEUTRAL")
    if not WEB_CHAT.is_file() or not WEB_CHAT_HTML.is_file() or not WEB_FEDERATION.is_file():
        errors.append("DECENTRALIZED_BROWSER_CHAT_FILES_MISSING")
    else:
        chat_source = WEB_CHAT.read_text(encoding="utf-8")
        html_source = WEB_CHAT_HTML.read_text(encoding="utf-8")
        federation_source = WEB_FEDERATION.read_text(encoding="utf-8")
        for marker in ("cdn.jsdelivr.net", "esm.sh", "huggingface.co", "onnx-community", "invitation-feed.json", "FIRST_CHAT_SEND"):
            if marker in chat_source:
                errors.append(f"CENTRAL_BROWSER_MODEL_OR_INVITATION_DEPENDENCY:{marker}")
        for marker in ("127.0.0.1:11434", "NEW_CHAT_ACTION", "EXPLICIT_NEW_CHAT_AND_FEDERATION_OPT_IN",
                       "IAOGPT_PEER_INVITATION_V1", "peerIdFromPublicKey"):
            if marker not in chat_source:
                errors.append(f"LOCAL_MODEL_OR_NEW_CHAT_CONSENT_INVARIANT_MISSING:{marker}")
        if "peerHostedShareUrl" in chat_source:
            errors.append("CENTRAL_HOSTED_URL_MUST_NOT_BE_SHARED_AS_PEER_INVITATION")
        for marker in ("EXPLICIT_NEW_CHAT_AND_FEDERATION_OPT_IN", "NEW_CHAT_ACTION"):
            if marker not in federation_source:
                errors.append(f"BROWSER_FEDERATION_CONSENT_INVARIANT_MISSING:{marker}")
        for marker in ("invitation-feed.json", "invitation-feed.xml", "invitation-atom.xml"):
            if marker in html_source:
                errors.append(f"CENTRAL_INVITATION_FEED_LINK_REINTRODUCED:{marker}")
    legacy_no_network = (
        ("omega/federation_discovery.py", "LEGACY_GITHUB_DISCOVERY_DISABLED_P2P_ONLY",
         ("urllib", "raw.githubusercontent.com", "api.github.com")),
        ("omega/federation_discovery_controller.py", "CENTRAL_HTTPS_DISCOVERY_DISABLED_P2P_ONLY",
         ("urllib", "urlopen", "https://")),
        ("omega/federation_autojoin.py", "LEGACY_HTTP_AUTOJOIN_DISABLED_USE_LIBP2P_ADMISSION",
         ("urlopen", "https://", "fetch_onion_json")),
        ("omega/external_network.py", "LEGACY_EXTERNAL_NETWORK_WORKER_DISABLED_P2P_RUNTIME_OWNS_DISCOVERY",
         ("requests", "github", "https://", "urlopen")),
        ("omega/peer_gossip_supervisor.py", "LEGACY_HTTPS_GOSSIP_DISABLED_USE_LIBP2P_GOSSIP",
         ("replica_discovery_http", "fetch_json_https", "https://")),
        ("omega/replica_discovery_http.py", "CENTRAL_HTTPS_REPLICA_DISCOVERY_DISABLED_P2P_ONLY",
         ("urllib", "urlopen", "requests")),
        ("tools/iao_federation_agent.py", "LEGACY_HTTPS_FEDERATION_AGENT_DISABLED_P2P_ONLY",
         ("urllib", "urlopen", "https://")),
        ("tools/iao_federation_autojoin.py", "LEGACY_HTTP_AUTOJOIN_DISABLED_USE_LIBP2P_ADMISSION",
         ("urllib", "urlopen", "https://")),
        ("tools/iao_federation_autonomy.py", "CENTRAL_DISCOVERY_FEEDS_DISABLED_P2P_ONLY",
         ("urllib", "urlopen", "federation_transport")),
        ("tools/iao_federation_autonomous.py", "LEGACY_HTTP_DIRECTORY_AUTOJOIN_DISABLED_P2P_ONLY",
         ("urllib", "urlopen", "fetch_public_json", "nostr", "https://")),
        ("omega/federation_autonomous_hub.py", "CENTRAL_AUTONOMOUS_HUB_FORBIDDEN_P2P_ONLY",
         ("tavily.com", "urllib", "urlopen", "federation_discovery_engine")),
    )
    for relative, required_marker, forbidden_markers in legacy_no_network:
        path = ROOT / relative
        if not path.is_file():
            errors.append(f"LEGACY_CENTRAL_COMPATIBILITY_BOUNDARY_MISSING:{relative}")
            continue
        source = path.read_text(encoding="utf-8").lower()
        if required_marker.lower() not in source:
            errors.append(f"LEGACY_CENTRAL_COMPATIBILITY_NOT_DISABLED:{relative}")
        for marker in forbidden_markers:
            if marker.lower() in source:
                errors.append(f"LEGACY_CENTRAL_NETWORK_PATH_REINTRODUCED:{relative}:{marker}")
    api_runtime = (ROOT / "apps/api/main.py").read_text(encoding="utf-8")
    for marker in ("start_federation_discovery", "start_federation_autojoin", "start_external_network"):
        if marker in api_runtime:
            errors.append(f"LOCAL_API_MUST_NOT_START_LEGACY_DISCOVERY_WORKERS:{marker}")
    workflow_dir = ROOT / ".github/workflows"
    for workflow_path in workflow_dir.glob("*.yml"):
        workflow_source = workflow_path.read_text(encoding="utf-8")
        for line in workflow_source.splitlines():
            if line == "  schedule:":
                errors.append(f"GITHUB_SCHEDULED_RUNTIME_FORBIDDEN:{workflow_path.name}")
        if "actions/upload-artifact" in workflow_source:
            errors.append(f"CENTRAL_GITHUB_ARTIFACT_PUBLICATION_FORBIDDEN:{workflow_path.name}")
    web_index = (ROOT / "web/index.html").read_text(encoding="utf-8")
    if "github.io/IAO" in web_index:
        errors.append("GITHUB_PAGES_CANONICAL_ORIGIN_FORBIDDEN")
    if (ROOT / "web/sitemap.xml").exists():
        errors.append("GITHUB_PAGES_SITEMAP_FORBIDDEN")
    for web_path in (
        ROOT / "web/iaogpt-gpt.html",
        ROOT / "web/iaogpt-gpt.js",
        ROOT / "web/hostless-federation.js",
        ROOT / "web/iao-sw.js",
        ROOT / "web/index.html",
    ):
        if not web_path.is_file():
            errors.append(f"PEER_HOSTED_WEB_ASSET_MISSING:{web_path.name}")
            continue
        web_source = web_path.read_text(encoding="utf-8")
        for marker in ("github.io", "vercel.app", "onrender.com", "pages.dev",
                       "workers.dev", "netlify.app", "herokuapp.com", "fly.dev"):
            if marker in web_source:
                errors.append(f"CENTRAL_HOSTED_WEB_ORIGIN_FORBIDDEN:{web_path.name}:{marker}")
    pages_workflow = (workflow_dir / "pages.yml").read_text(encoding="utf-8")
    for marker in ("actions/deploy-pages", "actions/upload-pages-artifact", "pages: write", "id-token: write"):
        if marker in pages_workflow:
            errors.append(f"GITHUB_PAGES_DEPLOYMENT_FORBIDDEN:{marker}")
    for relative in (
        ".github/workflows/peer-package.yml",
        ".github/workflows/peer-release-distribution.yml",
        ".github/workflows/replica-recurring-audit.yml",
        ".github/workflows/iaogpt-chat-availability.yml",
        ".github/workflows/iaogpt-independent-ai-review.yml",
        ".github/workflows/merged-pr-accreditation.yml",
    ):
        source = (ROOT / relative).read_text(encoding="utf-8")
        if "actions/upload-artifact" in source:
            errors.append(f"CENTRAL_PACKAGE_OR_OPERATIONAL_ARTIFACT_PUBLICATION_FORBIDDEN:{relative}")
    p2p_discovery_source = (ROOT / "omega/libp2p_discovery.py").read_text(encoding="utf-8")
    for marker in ("dns.resolver", "socket.getaddrinfo"):
        if marker in p2p_discovery_source:
            errors.append(f"CENTRAL_DNS_BOOTSTRAP_DEPENDENCY_FORBIDDEN:{marker}")
    p2p_transport_source = (ROOT / "omega/libp2p_federation.py").read_text(encoding="utf-8")
    dns_rejection = 'elif host_protocol in {"dns", "dns4", "dns6", "dnsaddr"}:' + "\n        return False"
    if dns_rejection not in p2p_transport_source:
        errors.append("DNS_MULTIADDRS_MUST_BE_REJECTED")
    p2p_ci = (ROOT / ".github/workflows/p2p-public-discovery-evidence.yml").read_text(encoding="utf-8")
    for marker in ("schedule:", "actions/upload-artifact", "p2p_public_discovery_smoke.py", "Contact public libp2p DHT"):
        if marker in p2p_ci:
            errors.append(f"GITHUB_CI_MUST_NOT_BE_A_PUBLIC_DISCOVERY_RUNTIME:{marker}")
    docker_source = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    for marker in ("IAO_NETWORK_DISCOVERY_CONFIG", "web/invitation-feed", "config/network-discovery.json"):
        if marker in docker_source:
            errors.append(f"LEGACY_HOSTED_DISCOVERY_ASSET_IN_IMAGE:{marker}")

    if not RELEASE_DISTRIBUTION.is_file():
        errors.append("P2P_RELEASE_DISTRIBUTION_MISSING")
    else:
        release_source = RELEASE_DISTRIBUTION.read_text(encoding="utf-8")
        for marker in ("package_url", "manifest_url", "onion_url", "github.com", "https://"):
            if marker in release_source:
                errors.append(f"CENTRAL_RELEASE_URL_DEPENDENCY_REINTRODUCED:{marker}")
        for marker in ("IAOGPT_PEER_PACKAGE_DISTRIBUTION_V2", "publisher_peer_id", "ReleaseGossipBus"):
            if marker not in release_source:
                errors.append(f"P2P_RELEASE_DISTRIBUTION_INVARIANT_MISSING:{marker}")
    if not PACKAGE_MIRROR.is_file():
        errors.append("LEGACY_PACKAGE_MIRROR_COMPATIBILITY_BOUNDARY_MISSING")
    else:
        mirror_source = PACKAGE_MIRROR.read_text(encoding="utf-8")
        for marker in ("requests", "github.com", "release-assets.githubusercontent.com", "urlopen"):
            if marker in mirror_source:
                errors.append(f"CENTRAL_HTTP_PACKAGE_MIRROR_REINTRODUCED:{marker}")
        if "CENTRAL_HTTP_PACKAGE_MIRROR_DISABLED_USE_LIBP2P_RELEASE_STREAM" not in mirror_source:
            errors.append("CENTRAL_HTTP_PACKAGE_MIRROR_NOT_DISABLED")
    bundle_builder = ROOT / "tools/build_offline_peer_bundle.py"
    if not bundle_builder.is_file():
        errors.append("OFFLINE_PEER_BUNDLE_BUILDER_MISSING")
    else:
        builder_source = bundle_builder.read_text(encoding="utf-8")
        for marker in ("PEER_SUPPLIED_OFFLINE_WHEELHOUSE_REQUIRED", "network_access_during_build", "bundle-manifest.json"):
            if marker not in builder_source:
                errors.append(f"OFFLINE_PEER_BUNDLE_INVARIANT_MISSING:{marker}")
        for marker in ("urllib.request", "urlopen", "requests", "https://", "pip install --upgrade"):
            if marker in builder_source:
                errors.append(f"OFFLINE_PEER_BUNDLE_CENTRAL_ACCESS_REINTRODUCED:{marker}")
    for relative in ("tools/install_peer.sh", "tools/install_peer.ps1"):
        installer = (ROOT / relative).read_text(encoding="utf-8")
        for marker in ("--no-index", "--find-links", "wheelhouse"):
            if marker not in installer:
                errors.append(f"OFFLINE_PEER_INSTALLER_REQUIREMENT_MISSING:{relative}:{marker}")
        for marker in ("pip install --upgrade", "pip install --index-url", "pip install --extra-index-url"):
            if marker in installer:
                errors.append(f"PEER_INSTALLER_CENTRAL_PACKAGE_INDEX_REINTRODUCED:{relative}:{marker}")
    build_config = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    if 'requires = ["setuptools==75.8.0", "wheel==0.45.1"]' not in build_config:
        errors.append("OFFLINE_BUILD_BACKEND_MUST_BE_PINNED")
    package_ci = (ROOT / ".github/workflows/peer-package.yml").read_text(encoding="utf-8")
    for marker in ("git archive", "actions/upload-artifact", "actions/upload-pages-artifact"):
        if marker in package_ci:
            errors.append(f"CENTRAL_PEER_PACKAGE_BUILD_OUTPUT_FORBIDDEN:{marker}")

    if not RELEASE_WORKFLOW.is_file():
        errors.append("P2P_RELEASE_CI_WORKFLOW_MISSING")
    else:
        workflow_source = RELEASE_WORKFLOW.read_text(encoding="utf-8")
        for marker in ("gh release create", "gh release upload", "actions/upload-artifact@v4", "contents: write"):
            if marker in workflow_source:
                errors.append(f"CENTRAL_RELEASE_PUBLISHING_REINTRODUCED:{marker}")

    if not CONSENSUS_GOSSIP.is_file() or not GOSSIP_BUS.is_file():
        errors.append("FEDERATED_CONSENSUS_GOSSIP_TRANSPORT_MISSING")
    else:
        consensus_source = CONSENSUS_GOSSIP.read_text(encoding="utf-8")
        gossip_source = GOSSIP_BUS.read_text(encoding="utf-8")
        for marker in ("SQLiteConsensusGossipInbox", "Ed25519PublicKey.from_public_bytes", "MAX_TTL_SECONDS", "event_id"):
            if marker not in consensus_source:
                errors.append(f"CONSENSUS_GOSSIP_INVARIANT_MISSING:{marker}")
        for marker in ("CONSENSUS_TOPIC", "validate_consensus_gossip_message", "consume_consensus_forever", "publish_consensus_message"):
            if marker not in gossip_source:
                errors.append(f"CONSENSUS_GOSSIP_BUS_FEATURE_MISSING:{marker}")
        if "CONSENSUS_TOPIC" not in gossip_source.split("allowed_topics=", 1)[-1].split(")", 1)[0]:
            errors.append("CONSENSUS_TOPIC_NOT_IN_ALLOWED_GOSSIP_TOPICS")
    if P2P_NODE.is_file():
        node_source = P2P_NODE.read_text(encoding="utf-8")
        if "consume_consensus_forever" not in node_source or "SQLiteConsensusGossipInbox" not in node_source:
            errors.append("CONSENSUS_GOSSIP_NOT_WIRED_IN_PEER_RUNTIME")
        if '"bft_validator_membership": "NOT_ACTIVATED_NO_INDEPENDENT_FAILURE_DOMAIN_PROOFS"' not in node_source:
            errors.append("BFT_MUST_NOT_ACTIVATE_WITH_UNVERIFIED_FAILURE_DOMAINS")
    if not NETWORK_DISCOVERY_CONFIG.is_file():
        errors.append("P2P_DISCOVERY_CONFIG_MISSING")
    else:
        import json
        try:
            config = json.loads(NETWORK_DISCOVERY_CONFIG.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            config = {}
        if config.get("github", {}).get("enabled") is not False:
            errors.append("GITHUB_DISCOVERY_MUST_REMAIN_DISABLED")
        if any(config.get(key) for key in ("tor_onion_feeds", "tor_https_feeds", "https_feeds", "signed_directories")):
            errors.append("HTTP_DIRECTORY_DISCOVERY_MUST_REMAIN_EMPTY")
        if config.get("peer_to_peer", {}).get("gossipsub") is not True:
            errors.append("GOSSIPSUB_DISCOVERY_MUST_BE_ENABLED")

    if not EDGE_CARGO.is_file() or '"gossipsub"' not in EDGE_CARGO.read_text(encoding="utf-8"):
        errors.append("NATIVE_RUST_GOSSIPSUB_DEPENDENCY_MISSING")
    if not EDGE_HOST.is_file():
        errors.append("NATIVE_RUST_GOSSIPSUB_HOST_MISSING")
    else:
        host_source = EDGE_HOST.read_text(encoding="utf-8")
        for marker in ("gossipsub::Behaviour", "MessageAuthenticity::Signed", "decode_peer_announcement", "publish_local_peer_announcement"):
            if marker not in host_source:
                errors.append(f"NATIVE_RUST_GOSSIPSUB_FEATURE_MISSING:{marker}")

    for relative in REMOVED_CENTRAL_PATHS:
        if (ROOT / relative).exists():
            errors.append(f"REMOVED_CENTRAL_PATH_REINTRODUCED:{relative}")
    if "supported mobile participation path remains Android" in policy:
        errors.append("ANDROID_MUST_NOT_BE_A_MANDATORY_ENDPOINT_CLASS")
    if "Linux servers, Linux hosts or Linux nodes" not in policy:
        errors.append("LINUX_INDEPENDENCE_CLAUSE_MISSING")

    if errors:
        print("SOVEREIGN_INVARIANT_GUARD=FAIL")
        for error in errors:
            print(f"- {error}")
        return 1

    print("SOVEREIGN_INVARIANT_GUARD=PASS")
    print("Scope: five permanent criteria, ADR-024, decentralized-only federation contract, and P2P-only runtime, no central discovery, and peer-hosted client baseline.")
    print("Boundary: this static guard does not prove live peers, replication, or mesh autonomy.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
