"""Contract tests for the hardened, persistent single-host production package."""
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_production_compose_is_private_and_persistent():
    compose = (ROOT / "compose.production.yaml").read_text(encoding="utf-8")
    assert 'APP_ENV: production' in compose
    assert '"127.0.0.1:8080:8080"' in compose
    assert 'IAO_SESSION_SIGNING_KEY: ${IAO_SESSION_SIGNING_KEY:?Set IAO_SESSION_SIGNING_KEY}' in compose
    assert 'IAO_OIDC_ISSUER: ${IAO_OIDC_ISSUER:?Set IAO_OIDC_ISSUER}' in compose
    assert 'IAO_OIDC_CLIENT_ID: ${IAO_OIDC_CLIENT_ID:?Set IAO_OIDC_CLIENT_ID}' in compose
    assert 'AUDIT_HMAC_KEY: ${AUDIT_HMAC_KEY:?Set AUDIT_HMAC_KEY}' in compose
    assert 'IAO_CORS_ORIGINS: ${IAO_CORS_ORIGINS:?Set IAO_CORS_ORIGINS' in compose
    assert 'iao-state:/var/lib/iao' in compose
    assert 'restart: unless-stopped' in compose
    assert 'read_only: true' in compose
    assert 'no-new-privileges:true' in compose
    assert 'cap_drop:' in compose and '      - ALL' in compose


def test_production_compose_requires_explicit_model_provider_secret():
    compose = (ROOT / "compose.production.yaml").read_text(encoding="utf-8")
    assert "MODEL_PROVIDER: ${MODEL_PROVIDER:?Set MODEL_PROVIDER" in compose
    assert "MODEL_ID: ${MODEL_ID:?Set MODEL_ID" in compose
    assert "MODEL_API_KEY: ${MODEL_API_KEY:?Set MODEL_API_KEY" in compose
    assert "MODEL_PROVIDER:-disabled" not in compose
    assert "MODEL_API_KEY:-" not in compose
    assert "IAO_LLM_ROUTER" not in compose
    assert "ANTHROPIC_API_KEY" not in compose
    assert "GEMINI_API_KEY" not in compose
    assert "GROQ_API_KEY" not in compose


def test_production_docs_state_single_instance_and_unverified_infrastructure():
    docs = (ROOT / "docs" / "production-host.md").read_text(encoding="utf-8")
    assert "single API instance" in docs
    assert "do not scale replicas" in docs.lower()
    assert "independent remote IAO node" in docs
    assert "24/7 service are not claimed" in docs


def test_construction_worker_is_independent_and_has_heartbeat_healthcheck():
    compose = (ROOT / "compose.production.yaml").read_text(encoding="utf-8")
    worker = compose.split("  iao-construction-worker:", 1)[1].split("\nvolumes:", 1)[0]
    assert "depends_on:" not in worker
    assert "worker-status.json" in worker
    assert "heartbeat_epoch" in worker
    assert "restart: unless-stopped" in worker
    assert "iao-state:/var/lib/iao" in worker


def test_production_compose_has_private_tor_and_open_ipfs_swarm():
    compose = (ROOT / "compose.production.yaml").read_text(encoding="utf-8")
    torrc = (ROOT / "deploy" / "tor" / "torrc").read_text(encoding="utf-8")
    ipfs_dockerfile = (ROOT / "deploy" / "ipfs" / "Dockerfile").read_text(
        encoding="utf-8"
    )
    ipfs_init = (ROOT / "deploy" / "ipfs" / "001-network.sh").read_text(
        encoding="utf-8"
    )
    discovery = (ROOT / "config" / "network-discovery.production.json").read_text(
        encoding="utf-8"
    )
    assert 'IAO_TOR_SOCKS_HOST: 127.0.0.1' in compose
    assert 'IAO_TOR_SOCKS_PORT: "9050"' in compose
    assert 'IAO_FEDERATION_PUBLIC_PEERING: "true"' in compose
    assert 'IAO_EXTERNAL_NETWORK_INTERVAL: "300"' in compose
    assert 'IAO_TOR_HIDDEN_SERVICE_HOSTNAME_FILE: /run/iao-onion/hostname' in compose
    assert 'network_mode: "service:iao"' in compose
    assert 'dockerfile: deploy/ipfs/Dockerfile' in compose
    assert 'FROM ipfs/kubo:v0.42.0' in ipfs_dockerfile
    assert 'ipfs config Addresses.API /ip4/127.0.0.1/tcp/5001' in ipfs_init
    assert 'ipfs config Addresses.Gateway /ip4/127.0.0.1/tcp/8181' in ipfs_init
    assert 'Gateway.NoFetch true' in ipfs_init
    assert '"4001:4001/tcp"' in compose
    assert '"4001:4001/udp"' in compose
    assert '"127.0.0.1:5001:5001"' not in compose
    assert 'tor-state:/var/lib/tor' in compose
    assert 'ipfs-data:/data/ipfs' in compose
    assert 'onion-published:/run/iao-onion:ro' in compose
    assert 'HiddenServiceVersion 3' in torrc
    assert 'HiddenServicePort 80 127.0.0.1:8080' in torrc
    assert 'SocksPort 127.0.0.1:9050' in torrc
    assert 'ExitPolicy reject *:*' in torrc
    assert 'User debian-tor' in torrc
    assert 'cap_add:' in compose and '      - SETUID' in compose and '      - SETGID' in compose
    assert '      - DAC_READ_SEARCH' in compose
    assert '"enabled": true' in discovery
    assert '"api": "http://127.0.0.1:5001"' in discovery
    assert '"libp2p"' in discovery


def test_production_compose_does_not_publish_tor_socks_or_ipfs_api():
    compose = (ROOT / "compose.production.yaml").read_text(encoding="utf-8")
    assert '"9050:9050' not in compose
    assert '"5001:5001' not in compose
    assert '"8181:8181' not in compose


def test_live_network_acceptance_probe_is_in_production_image():
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    probe = (ROOT / "scripts" / "iao_network_acceptance.py").read_text(
        encoding="utf-8"
    )
    assert "COPY scripts ./scripts" in dockerfile
    assert "independent_iao_peers_verified" in probe
    assert "NO_CONNECTED_SWARM_PEERS" in probe
    assert "INDEPENDENT_P2P_CONFIRMED" in probe
