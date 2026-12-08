from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_tor_hidden_service_exposes_only_loopback_backends():
    config = (ROOT / "deploy/tor/torrc.d/iaogpt.conf").read_text()
    assert "HiddenServiceVersion 3" in config
    assert "HiddenServicePort 80 127.0.0.1:8080" in config
    assert "HiddenServicePort 4001 127.0.0.1:4001" in config
    assert "HiddenServicePort 8081 127.0.0.1:8081" in config
    assert "0.0.0.0" not in config


def test_systemd_api_worker_and_p2p_share_persistent_state_contract():
    api = (ROOT / "deploy/systemd/iaogpt-api.service").read_text()
    worker = (ROOT / "deploy/systemd/iaogpt-worker.service").read_text()
    edge = (ROOT / "deploy/systemd/iaogpt-edge-node.service").read_text()
    onion_publish = (ROOT / "deploy/systemd/iaogpt-onion-publish.service").read_text()
    assert "IAO_STATE_DIR=/var/lib/iao" in api
    assert "IAO_STATE_DIR=/var/lib/iao" in worker
    assert "IAO_STATE_DIR=/var/lib/iao-edge" in edge
    assert "IAO_FEDERATION_TOR_ONLY=true" in api
    assert "IAO_EXTERNAL_NETWORK_ENABLED=false" in api
    assert "IAO_NETWORK_DISCOVERY_CONFIG=/etc/iaogpt/network-discovery.json" in api
    assert "After=network-online.target tor@default.service" in api
    assert "IAO_P2P_TCP_LISTEN=/ip4/127.0.0.1/tcp/4001" in edge
    assert "IAO_HEALTH_BIND=127.0.0.1" in edge
    assert "tor@default.service" in edge
    assert "IAO_TOR_ONION_HOSTNAME_FILE=/etc/iaogpt/onion-hostname" in edge
    assert "install -o root -g iao -m 0640 /var/lib/tor/iaogpt/hostname" in onion_publish


def test_install_script_does_not_start_services_or_generate_secrets():
    script = (ROOT / "deploy/tor/install.sh").read_text()
    assert "systemctl enable" not in script
    assert "%include /etc/tor/torrc.d/iaogpt.conf" in script
    assert "install -d -o root -g iao -m 0750 /etc/iaogpt" in script
    assert "install -o root -g iao -m 0640 /opt/iaogpt/deploy/tor/network-discovery.json.example" in script
    assert "systemctl start" not in script
    assert "IAO_TOR_RUNTIME_INSTALLED_SERVICES_DISABLED_NOT_STARTED" in script
    assert "openssl rand" not in script
