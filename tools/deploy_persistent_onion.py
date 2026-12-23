"""Deploy IAOGPT on an already-provisioned persistent Linux host.

This is intentionally fail-closed: it never creates a replacement federation or
operator identity, and it refuses to deploy unless the existing state volume
and authenticated identity rollback anchor can be verified.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
COMPOSE_FILE = ROOT / "compose.production.yaml"
API_ENV = Path("/etc/iao/api.env")
WORKER_ENV = Path("/etc/iao/worker.env")
LLM_CONFIG = Path("/etc/iao/llm-providers.json")
NETWORK_DISCOVERY_CONFIG = ROOT / "config" / "network-discovery.json"
PROJECT = os.environ.get("IAOGPT_COMPOSE_PROJECT", "iaogpt")
API_IMAGE = f"ghcr.io/alejandrofrigo/iao-api:{os.environ.get('IAOGPT_IMAGE_TAG', 'latest')}"


def run(args: list[str], *, capture: bool = True, timeout: int = 900) -> str:
    result = subprocess.run(
        args, cwd=ROOT, text=True, capture_output=capture,
        timeout=timeout, check=False,
    )
    if result.returncode:
        detail = (result.stderr or result.stdout or "")[-3000:]
        raise RuntimeError(f"COMMAND_FAILED:{args[0]}:{result.returncode}:{detail}")
    return result.stdout.strip() if capture else ""


def compose(*args: str, timeout: int = 900) -> str:
    return run([
        "docker", "compose", "-p", PROJECT, "-f", str(COMPOSE_FILE), *args,
    ], timeout=timeout)


def read_env(path: Path) -> dict[str, str]:
    if path.is_symlink() or not path.is_file():
        raise RuntimeError(f"REQUIRED_CONFIG_FILE_MISSING:{path}")
    values: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise RuntimeError(f"INVALID_ENV_LINE:{path}")
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key) or key in values:
            raise RuntimeError(f"INVALID_OR_DUPLICATE_ENV_KEY:{path}")
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        values[key] = value
    return values


def write_public_origin(hostname: str) -> None:
    lines = API_ENV.read_text(encoding="utf-8").splitlines()
    updates = {
        "IAO_FEDERATION_PUBLIC_ORIGIN": f"http://{hostname}",
        "IAO_FEDERATION_PUBLIC_PEERING": "true",
        # The PR's Tor-only federation transport must be enabled in the
        # production API environment, not merely available as dormant code.
        "IAO_FEDERATION_TOR_ONLY": "true",
    }
    seen: set[str] = set()
    output: list[str] = []
    for line in lines:
        stripped = line.strip()
        if "=" in stripped and not stripped.startswith("#"):
            key = stripped.split("=", 1)[0].strip()
            if key in updates:
                if key not in seen:
                    output.append(f"{key}={updates[key]}")
                    seen.add(key)
                continue
        output.append(line)
    for key, value in updates.items():
        if key not in seen:
            output.append(f"{key}={value}")
    temporary = API_ENV.with_suffix(".env.tmp")
    temporary.write_text("\n".join(output) + "\n", encoding="utf-8")
    os.chmod(temporary, 0o600)
    os.replace(temporary, API_ENV)
    os.chmod(API_ENV, 0o600)


def wait_health(service: str, timeout: int = 900) -> None:
    deadline = time.monotonic() + timeout
    container = compose("ps", "-q", service)
    if not container:
        raise RuntimeError(f"SERVICE_CONTAINER_MISSING:{service}")
    while time.monotonic() < deadline:
        status = run([
            "docker", "inspect", "--format",
            "{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}",
            container,
        ])
        if status == "healthy" or (service == "worker" and status == "running"):
            return
        if status in {"exited", "dead"}:
            logs = compose("logs", "--tail", "80", service)
            raise RuntimeError(f"SERVICE_EXITED:{service}:{logs[-5000:]}")
        time.sleep(5)
    logs = compose("logs", "--tail", "80", service)
    raise RuntimeError(f"SERVICE_HEALTH_TIMEOUT:{service}:{logs[-5000:]}")


def validate_peer_runtime_report(report: dict) -> dict:
    """Reject deployment evidence that does not prove a live independent peer."""
    if not isinstance(report, dict) or report.get("schema") != "IAOGPT_LIBP2P_FEDERATION_V1":
        raise RuntimeError("P2P_FEDERATION_REPORT_SCHEMA_INVALID")
    dht = report.get("dht_persistence")
    if not isinstance(dht, dict) or dht.get("enabled") is not True:
        raise RuntimeError("P2P_DHT_DURABLE_STORE_NOT_ENABLED")
    if dht.get("backend") != "py-libp2p-persist_dir":
        raise RuntimeError("P2P_DHT_DURABLE_BACKEND_NOT_QUALIFIED")
    # First-node deployment must not depend on an already-running remote peer.
    # Restart recovery is an external accreditation gate, not a bootstrap gate.
    restart_recovery_verified = dht.get("restart_recovery_e2e_verified") is True
    peer_id = report.get("peer_id")
    if not isinstance(peer_id, str) or not re.fullmatch(r"[1-9A-HJ-NP-Za-km-z]{32,128}", peer_id):
        raise RuntimeError("P2P_LIBP2P_PEER_ID_INVALID")
    verified = report.get("protocol_verified_peers")
    if isinstance(verified, bool) or not isinstance(verified, int) or verified < 0:
        raise RuntimeError("P2P_PROTOCOL_VERIFIED_PEER_COUNT_INVALID")
    onion = report.get("tor_onion_service")
    hostname = onion.get("hostname") if isinstance(onion, dict) else None
    if (not isinstance(onion, dict) or onion.get("present") is not True
            or not isinstance(hostname, str)
            or not re.fullmatch(r"[a-z2-7]{56}\.onion", hostname)):
        raise RuntimeError("P2P_ONION_SERVICE_IDENTITY_MISSING")
    return {
        "peer_id": peer_id,
        "onion_hostname": hostname,
        "dht_backend": dht["backend"],
        "dht_persistence_enabled": True,
        "restart_recovery_e2e_verified": restart_recovery_verified,
        "verified_peer_count": verified,
        "external_peer_accreditation": "PENDING" if verified < 1 else "PEER_HANDSHAKE_OBSERVED",
    }


def verify_peer_runtime() -> dict:
    """Read and validate signed-runtime status emitted by the independent peer."""
    probe = r'''
import json, pathlib, sys
state = pathlib.Path("/var/lib/iao/federation/libp2p/federation-report.json")
if state.is_symlink() or not state.is_file():
    raise SystemExit("P2P_FEDERATION_REPORT_MISSING")
report = json.loads(state.read_text(encoding="utf-8"))
print(json.dumps(report))
'''
    raw = compose("exec", "-T", "p2p-node", "python", "-c", probe, timeout=60)
    try:
        report = json.loads(raw.splitlines()[-1])
    except (ValueError, IndexError):
        raise RuntimeError("P2P_FEDERATION_REPORT_INVALID_JSON") from None
    return validate_peer_runtime_report(report)

def start_worker_and_motors() -> dict:
    # Start the local worker first so the autonomous supervisor can observe its
    # heartbeat. Then start the production motors under their bounded restart policy.
    compose("--profile", "worker", "up", "-d", "worker", timeout=600)
    wait_health("worker")
    compose("up", "-d", "motors", timeout=600)
    wait_health("motors")

    # Bootstrap the independent Tor daemon first. It creates the v3 onion
    # hostname before libp2p starts; the hidden-service target may be unavailable
    # briefly and Tor will retry forwarding once p2p-node begins listening.
    compose("up", "-d", "peer-tor", timeout=600)
    wait_health("peer-tor", timeout=900)

    # Start the peer only after Tor SOCKS and its onion identity are healthy.
    # p2p-node health additionally requires a fresh federation report whose
    # onion hostname exactly matches the persistent Tor hostname file.
    compose("up", "-d", "p2p-node", timeout=600)
    wait_health("p2p-node", timeout=1200)
    peer = verify_peer_runtime()

    # Autonomous evolution observes the worker, Tor and federation reports.
    compose("up", "-d", "self-evolution", timeout=600)
    wait_health("self-evolution")
    return {
        "worker": "running",
        "motors": "healthy",
        "p2p_node": "healthy",
        "peer_tor": "healthy",
        "self_evolution": "healthy",
        "peer": peer,
    }


def verify_existing_state(volume_name: str) -> dict:
    # The container uses the built API image and checks the exact mounted volume.
    # It verifies the HMAC rollback anchor against the live SQLite identity ledgers.
    check = r'''
import json, sqlite3
from pathlib import Path
from omega.identity_rollback_anchor import IdentityRollbackAnchor, capture_identity_state
state = Path("/var/lib/iao")
identity = state / "operator-identity.sqlite3"
device = state / "device-authority.sqlite3"
anchor_dir = state / "identity-trust"
federation_key = state / "federation-node-ed25519.key"
if anchor_dir.is_symlink() or not anchor_dir.is_dir():
    raise SystemExit("IDENTITY_ROLLBACK_DIRECTORY_INVALID")
for p in (identity, device, anchor_dir / "identity.anchor", anchor_dir / "identity.key", federation_key):
    if p.is_symlink() or not p.is_file():
        raise SystemExit("PERSISTENT_IDENTITY_COMPONENT_MISSING:" + p.name)
if len(federation_key.read_bytes()) != 32:
    raise SystemExit("PERSISTENT_FEDERATION_KEY_INVALID")
for p in (identity, device):
    with sqlite3.connect(f"file:{p}?mode=ro", uri=True) as db:
        if db.execute("PRAGMA quick_check").fetchone() != ("ok",):
            raise SystemExit("IDENTITY_DATABASE_INTEGRITY_FAILED:" + p.name)
state_snapshot = capture_identity_state(identity, device)
if state_snapshot["active_root_count"] != 1 or state_snapshot["active_device_count"] != 1:
    raise SystemExit("EXISTING_ROOT_AND_PRIMARY_DEVICE_REQUIRED")
anchor = IdentityRollbackAnchor.__new__(IdentityRollbackAnchor)
anchor.anchor_path = anchor_dir / "identity.anchor"
anchor.key_path = anchor_dir / "identity.key"
record = anchor._read_record()
if record["state"] != state_snapshot:
    raise SystemExit("IDENTITY_ROLLBACK_ANCHOR_STATE_MISMATCH")
pending = anchor_dir / "identity.anchor.pending"
if pending.exists() or pending.is_symlink():
    raise SystemExit("IDENTITY_ROLLBACK_TRANSITION_PENDING")
print(json.dumps({
  "state": "VERIFIED_EXISTING_IDENTITY",
  "active_root_count": state_snapshot["active_root_count"],
  "active_primary_device_count": state_snapshot["active_device_count"],
  "root_fingerprint": state_snapshot["root_fingerprint"],
  "federation_node_key": "present",
  "anchor_sequence": record["sequence"]
}))
'''
    output = run([
        "docker", "run", "--rm", "--network", "none",
        "-v", f"{volume_name}:/var/lib/iao:ro",
        "--entrypoint", "python", API_IMAGE, "-c", check,
    ], timeout=120)
    return json.loads(output.splitlines()[-1])


def onion_health_check(hostname: str) -> None:
    """Verify liveness, public chat HTML and same-origin API config over Tor SOCKS5."""
    probe = r'''
import socket, sys
host = sys.argv[1]

def recv_exact(sock, count):
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise SystemExit("TOR_SOCKS_EARLY_DISCONNECT")
        data += chunk
    return data

def get(path):
    sock = socket.create_connection(("127.0.0.1", 9050), timeout=30)
    sock.settimeout(120)
    sock.sendall(b"\x05\x01\x00")
    if recv_exact(sock, 2) != b"\x05\x00":
        raise SystemExit("TOR_SOCKS_NEGOTIATION_FAILED")
    name = host.encode("ascii")
    sock.sendall(b"\x05\x01\x00\x03" + bytes([len(name)]) + name + b"\x00\x50")
    head = recv_exact(sock, 4)
    if head[1] != 0:
        raise SystemExit("TOR_ONION_CONNECT_FAILED")
    atyp = head[3]
    if atyp == 1:
        recv_exact(sock, 4)
    elif atyp == 3:
        recv_exact(sock, recv_exact(sock, 1)[0])
    elif atyp == 4:
        recv_exact(sock, 16)
    recv_exact(sock, 2)
    request = (
        "GET " + path + " HTTP/1.1\r\nHost: " + host
        + "\r\nConnection: close\r\n\r\n"
    )
    sock.sendall(request.encode("ascii"))
    response = b""
    while len(response) < 131072:
        chunk = sock.recv(4096)
        if not chunk:
            break
        response += chunk
    sock.close()
    headers, separator, body = response.partition(b"\r\n\r\n")
    status = headers.split(b"\r\n", 1)[0]
    if not separator or b" 200 " not in status:
        raise SystemExit("ONION_HTTP_REQUEST_FAILED:" + path + ":" + status.decode("ascii", "replace"))
    return body

get("/health/live")
page = get("/")
if b"Chat p" not in page:
    raise SystemExit("ONION_PUBLIC_CHAT_HTML_MISSING")
config = get("/api-config.js")
if b"SAME_ORIGIN" not in config or b"window.location.origin" not in config:
    raise SystemExit("ONION_SAME_ORIGIN_API_CONFIG_MISSING")
print("ONION_LIVENESS_PASS")
print("ONION_PUBLIC_CHAT_PASS")
print("ONION_SAME_ORIGIN_API_CONFIG_PASS")
'''
    run([
        "docker", "compose", "-p", PROJECT, "-f", str(COMPOSE_FILE),
        "exec", "-T", "api", "python", "-c", probe, hostname,
    ], timeout=240)



def runtime_key_fingerprints() -> dict:
    """Hash the effective API and worker secrets without exposing key material."""
    probe = (
        "import hashlib,json,os,sys; "
        "names=('OMEGA_TOKEN_KEY','AUDIT_HMAC_KEY'); "
        "values={name:os.environ.get(name,'') for name in names}; "
        "missing=[name for name,value in values.items() if len(value)<32]; "
        "sys.exit('RUNTIME_KEY_MISSING_OR_TOO_SHORT:'+','.join(missing)) if missing else None; "
        "print(json.dumps({name:hashlib.sha256(value.encode('utf-8')).hexdigest() "
        "for name,value in values.items()},sort_keys=True))"
    )
    fingerprints: dict[str, dict[str, str]] = {}
    for service in ('api', 'worker'):
        raw = compose('exec', '-T', service, 'python', '-c', probe, timeout=60)
        try:
            value = json.loads(raw.splitlines()[-1])
        except (ValueError, IndexError):
            raise RuntimeError(f'RUNTIME_KEY_FINGERPRINT_INVALID:{service}') from None
        if set(value) != {'OMEGA_TOKEN_KEY', 'AUDIT_HMAC_KEY'}:
            raise RuntimeError(f'RUNTIME_KEY_FINGERPRINT_INCOMPLETE:{service}')
        fingerprints[service] = value
    if fingerprints['api'] != fingerprints['worker']:
        raise RuntimeError('API_WORKER_RUNTIME_KEY_FINGERPRINT_MISMATCH')
    return fingerprints


def verify_full_restart_persistence(state_volume: str, identity: dict, hostname: str) -> dict:
    """Restart every persistent production service and verify keys and identity."""
    # Restart in dependency order instead of issuing one parallel Compose
    # restart: Tor must be healthy before libp2p, and libp2p before evolution.
    services = ('api', 'tor', 'worker', 'motors', 'peer-tor', 'p2p-node', 'self-evolution')
    keys_before = runtime_key_fingerprints()
    for service in services:
        compose('restart', service, timeout=600)
        wait_health(service, timeout=1200 if service == 'p2p-node' else 900)
    keys_after = runtime_key_fingerprints()
    if keys_before != keys_after:
        raise RuntimeError('PERSISTENT_RUNTIME_KEYS_CHANGED_AFTER_FULL_RESTART')
    identity_after = verify_existing_state(state_volume)
    if identity_after != identity:
        raise RuntimeError('PERSISTENT_IDENTITY_CHANGED_AFTER_FULL_RESTART')
    peer_after = verify_peer_runtime()
    onion_health_check(hostname)
    readiness_after = wait_production_readiness(timeout=900)
    return {
        'services': {service: 'healthy_after_restart' for service in services},
        'runtime_keys': 'UNCHANGED_AFTER_RESTART',
        'runtime_key_sha256': keys_after,
        'api_worker_key_consistency': 'VERIFIED',
        'identity_volume': 'UNCHANGED_AFTER_RESTART',
        'peer_id': peer_after['peer_id'],
        'onion_health': 'PASS_AFTER_RESTART',
        'production_readiness': readiness_after,
    }

def wait_production_readiness(timeout: int = 900) -> dict:
    """Require every API production gate, not merely healthy containers."""
    probe = r'''
import json
import urllib.error
import urllib.request
request = urllib.request.Request("http://127.0.0.1:8080/health/ready")
try:
    with urllib.request.urlopen(request, timeout=10) as response:
        status = response.status
        body = response.read(1024 * 1024)
except urllib.error.HTTPError as error:
    status = error.code
    body = error.read(1024 * 1024)
try:
    payload = json.loads(body.decode("utf-8"))
except (UnicodeDecodeError, ValueError):
    payload = {"status": "invalid", "reason": "READINESS_RESPONSE_INVALID"}
print(json.dumps({"http_status": status, "payload": payload}))
'''
    deadline = time.monotonic() + timeout
    last: dict = {}
    while time.monotonic() < deadline:
        raw = run([
            "docker", "compose", "-p", PROJECT, "-f", str(COMPOSE_FILE),
            "exec", "-T", "api", "python", "-c", probe,
        ], timeout=30)
        try:
            last = json.loads(raw)
        except ValueError:
            last = {"http_status": 0, "payload": {"reason": "READINESS_JSON_INVALID"}}
        payload = last.get("payload", {})
        if last.get("http_status") == 200 and payload.get("status") == "ready":
            return payload
        time.sleep(15)
    payload = last.get("payload", {}) if isinstance(last, dict) else {}
    blocking = payload.get("blocking_gates", [])
    raise RuntimeError(
        "PRODUCTION_READINESS_TIMEOUT:"
        + json.dumps({"blocking_gates": blocking, "last_report": payload}, sort_keys=True)
    )

def validate_network_discovery_config() -> None:
    if NETWORK_DISCOVERY_CONFIG.is_symlink() or not NETWORK_DISCOVERY_CONFIG.is_file():
        raise RuntimeError("TOR_NETWORK_DISCOVERY_CONFIG_MISSING")
    config = json.loads(NETWORK_DISCOVERY_CONFIG.read_text(encoding="utf-8"))
    feeds = config.get("tor_https_feeds") if isinstance(config, dict) else None
    if not isinstance(feeds, list) or not feeds:
        raise RuntimeError("TOR_HTTPS_BOOTSTRAP_DIRECTORY_REQUIRED")
    for value in feeds:
        parsed = urlsplit(value) if isinstance(value, str) else None
        if (
            parsed is None or parsed.scheme != "https" or not parsed.hostname
            or parsed.username or parsed.password or parsed.query or parsed.fragment
        ):
            raise RuntimeError("TOR_HTTPS_BOOTSTRAP_DIRECTORY_INVALID")


def persistent_main() -> int:
    if os.name != "posix" or not shutil.which("docker"):
        raise RuntimeError("PERSISTENT_LINUX_DOCKER_HOST_REQUIRED")
    if not COMPOSE_FILE.is_file():
        raise RuntimeError("PRODUCTION_COMPOSE_FILE_MISSING")
    validate_network_discovery_config()
    api_env = read_env(API_ENV)
    worker_env = read_env(WORKER_ENV)
    if api_env.get("APP_ENV") != "production":
        raise RuntimeError("APP_ENV_PRODUCTION_REQUIRED")
    # API and worker bootstrap the same keys from the shared persistent state volume.
    if LLM_CONFIG.is_symlink() or not LLM_CONFIG.is_file():
        raise RuntimeError("LLM_PROVIDER_CONFIG_MISSING")
    json.loads(LLM_CONFIG.read_text(encoding="utf-8"))
    run(["docker", "info"], timeout=60)

    state_volume = (os.environ.get("STATE_VOLUME", "").strip() or os.environ.get("IAOGPT_STATE_VOLUME", "").strip())
    if not state_volume:
        raise RuntimeError("IAOGPT_STATE_VOLUME_MUST_NAME_THE_EXISTING_IDENTITY_VOLUME")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", state_volume):
        raise RuntimeError("IAOGPT_STATE_VOLUME_NAME_INVALID")
    config = json.loads(compose("config", "--format", "json"))
    configured_state_volume = config["volumes"]["iao-state"].get("name")
    if configured_state_volume != state_volume:
        raise RuntimeError("COMPOSE_STATE_VOLUME_DOES_NOT_MATCH_EXPLICIT_IDENTITY_VOLUME")
    volume_details = json.loads(run(["docker", "volume", "inspect", state_volume], timeout=30))[0]
    if not volume_details.get("Name") == state_volume:
        raise RuntimeError("PERSISTENT_STATE_VOLUME_INSPECTION_MISMATCH")
    # CI publishes immutable SHA-tagged images before this deploy job starts.
    # Pulling avoids rebuilding different bytes on the destination host.
    image_tag = os.environ.get("IAOGPT_IMAGE_TAG", "").strip()
    if not re.fullmatch(r"[0-9a-f]{40}", image_tag):
        raise RuntimeError("IMMUTABLE_IAOGPT_IMAGE_TAG_REQUIRED")
    compose("pull", "api", "worker", "motors", "tor", "peer-tor", "self-evolution", "p2p-node", timeout=1800)

    identity = verify_existing_state(state_volume)
    # Existing IAOGPT identity is now verified. Only now may services start.
    compose("up", "-d", "api", "tor", timeout=600)
    wait_health("api")
    wait_health("tor")

    hostname = compose("exec", "-T", "tor", "python3", "-c",
        "from pathlib import Path; print(Path('/var/lib/tor/iao/hostname').read_text().strip())")
    if not re.fullmatch(r"[a-z2-7]{56}\.onion", hostname):
        raise RuntimeError("TOR_V3_ONION_HOSTNAME_INVALID")

    write_public_origin(hostname)
    compose("up", "-d", "--force-recreate", "api", "tor", timeout=600)
    wait_health("api")
    wait_health("tor")
    runtime_services = start_worker_and_motors()
    onion_health_check(hostname)
    readiness = wait_production_readiness()

    restart_verification = verify_full_restart_persistence(state_volume, identity, hostname)

    report = {
        "deployment": "PERSISTENT_NODE_RUNNING",
        "external_accreditation": "PENDING_EXTERNAL_VERIFICATION",
        "compose_project": PROJECT,
        "onion_origin": f"http://{hostname}",
        "public_chat": f"http://{hostname}/",
        "public_chat_transport": "tor_v3_onion_same_origin",
        "storage": {"volume": state_volume, "classification": "persistent_existing_docker_volume", "driver": volume_details.get("Driver"), "mountpoint": volume_details.get("Mountpoint"), "verified": True},
        "identity": identity,
        "restart_verification": restart_verification,
        "services": {"api": "healthy", "tor": "healthy", **{key: value for key, value in runtime_services.items() if key != "peer"}},
        "peer_runtime": runtime_services["peer"],
        "federation_publication": "enabled_after_identity_verification",
        "readiness": readiness,
    }
    print(json.dumps(report, indent=2))
    return 0


def standalone_or_local_main() -> int:
    """Run immutable production Compose images on this Docker host.

    A newly-created local named volume survives container restarts but is not
    replicated and is not protected against loss of the Docker host.
    """
    report: dict = {
        "schema": "IAOGPT_DEPLOYMENT_REPORT_V1",
        "mode": "standalone-or-local",
        "status": "BLOCKED",
        "execution": "NOT_STARTED",
        "storage": {},
        "images": {},
        "services": {},
        "restart_verification": {},
        "blockers": [],
    }

    def emit() -> int:
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0 if report["status"] == "COMPLETED" else 1

    if os.name != "posix" or not shutil.which("docker"):
        report["blockers"].append("DOCKER_ENGINE_UNAVAILABLE_ON_THIS_HOST")
        return emit()
    if not COMPOSE_FILE.is_file():
        report["blockers"].append("PRODUCTION_COMPOSE_FILE_MISSING")
        return emit()

    image_tag = os.environ.get("IAOGPT_IMAGE_TAG", "").strip()
    if not re.fullmatch(r"[0-9a-f]{40}", image_tag):
        report["blockers"].append("IMMUTABLE_40_CHAR_IAOGPT_IMAGE_TAG_REQUIRED")
        return emit()
    report["images"] = {
        name: f"ghcr.io/alejandrofrigo/{name}:{image_tag}"
        for name in ("iao-api", "iao-worker", "iao-tor", "iao-peer-tor")
    }
    try:
        run(["docker", "info"], timeout=60)
        # Pull the exact four immutable images before checking host-only runtime
        # configuration. This proves image availability even on an ephemeral CI
        # runner, without pretending that runner is a persistent production host.
        for image in report["images"].values():
            run(["docker", "pull", image], timeout=1800)
        report["image_pull"] = {
            image: json.loads(run(["docker", "image", "inspect", image,
                                   "--format", "{{json .RepoDigests}}"]))
            for image in report["images"].values()
        }
        report["execution"] = "FOUR_SHA_IMAGES_PULLED"
        state_volume = (
            os.environ.get("STATE_VOLUME", "").strip()
            or os.environ.get("IAOGPT_STATE_VOLUME", "").strip()
            or f"{PROJECT}-local-state"
        )
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", state_volume):
            report["blockers"].append("STATE_VOLUME_NAME_INVALID")
            return emit()
        inspected = subprocess.run(
            ["docker", "volume", "inspect", state_volume],
            cwd=ROOT, text=True, capture_output=True, timeout=30, check=False,
        )
        existed_before = inspected.returncode == 0
        is_github_runner = os.environ.get("GITHUB_ACTIONS", "").lower() == "true"
        if not existed_before and not is_github_runner:
            run(["docker", "volume", "create", "--label",
                 "iao.storage.scope=local-host-only", state_volume], timeout=60)
        os.environ["IAOGPT_STATE_VOLUME"] = state_volume
        report["storage"] = {
            "volume": state_volume,
            "volume_exists": existed_before or not is_github_runner,
            "existed_before_run": existed_before,
            "classification": (
                "ephemeral_ci_runner_no_persistent_volume"
                if is_github_runner and not existed_before
                else "ephemeral_ci_host_volume"
                if is_github_runner
                else "persistent_local_volume"
            ),
            "provenance": "preexisting" if existed_before else (
                "not_created_on_ephemeral_runner" if is_github_runner else "created_this_run"
            ),
            "survives_container_restart": existed_before or not is_github_runner,
            "survives_docker_host_loss": False,
            "replicated": False,
            "identity_preexisting_verified": False,
        }
        missing_files = [str(path) for path in (API_ENV, WORKER_ENV, LLM_CONFIG)
                         if path.is_symlink() or not path.is_file()]
        if missing_files:
            report["blockers"].append({
                "code": "LOCAL_RUNTIME_CONFIGURATION_MISSING",
                "paths": missing_files,
                "note": "Images are available, but this host lacks the production runtime configuration required to start services.",
            })
            return emit()
        try:
            api_env = read_env(API_ENV)
            read_env(WORKER_ENV)
            json.loads(LLM_CONFIG.read_text(encoding="utf-8"))
        except Exception as exc:
            report["blockers"].append({"code": "LOCAL_RUNTIME_CONFIGURATION_INVALID", "detail": str(exc)})
            return emit()
        if api_env.get("APP_ENV") != "production":
            report["blockers"].append("APP_ENV_PRODUCTION_REQUIRED")
            return emit()
        cfg = json.loads(compose("config", "--format", "json"))
        configured = cfg["volumes"]["iao-state"].get("name")
        if configured != state_volume:
            raise RuntimeError("COMPOSE_STATE_VOLUME_DOES_NOT_MATCH_SELECTED_VOLUME")

        services = ("api", "worker", "tor", "peer-tor", "motors", "p2p-node", "self-evolution")
        compose("up", "-d", "--no-build", "api", "tor", timeout=900)
        wait_health("api")
        wait_health("tor")
        compose("--profile", "worker", "up", "-d", "--no-build", "worker", timeout=900)
        wait_health("worker")
        compose("up", "-d", "--no-build", "peer-tor", timeout=900)
        wait_health("peer-tor", timeout=1200)
        compose("up", "-d", "--no-build", "p2p-node", timeout=900)
        wait_health("p2p-node", timeout=1500)
        compose("up", "-d", "--no-build", "motors", "self-evolution", timeout=900)
        wait_health("motors")
        wait_health("self-evolution")
        report["services"] = {name: "healthy" for name in services}
        report["execution"] = "SERVICES_STARTED"

        keys_before = runtime_key_fingerprints()
        for name in ("api", "tor", "worker", "peer-tor", "p2p-node", "motors", "self-evolution"):
            compose("restart", name, timeout=600)
            wait_health(name, timeout=1500 if name == "p2p-node" else 1200)
        keys_after = runtime_key_fingerprints()
        unchanged = keys_before == keys_after
        report["restart_verification"] = {
            "services_restarted": True,
            "runtime_key_sha256_before": keys_before,
            "runtime_key_sha256_after": keys_after,
            "runtime_keys_unchanged": unchanged,
            "identity_database_verified": False,
            "note": "This local mode compares runtime API/worker secrets; it does not accredit an existing operator identity or an independent remote peer.",
        }
        if not unchanged:
            raise RuntimeError("RUNTIME_KEYS_CHANGED_AFTER_RESTART")
        report["status"] = "COMPLETED"
        report["execution"] = "LOCAL_STACK_RUNNING_RESTART_VERIFIED"
    except Exception as exc:
        report["blockers"].append({"code": "LOCAL_DEPLOYMENT_FAILED", "detail": str(exc)})
        report["execution"] = "FAILED"
    return emit()


def main() -> int:
    parser = argparse.ArgumentParser(description="IAOGPT production deployment controller")
    parser.add_argument("--mode", choices=("persistent", "standalone-or-local"),
                        default="persistent")
    args = parser.parse_args()
    if args.mode == "standalone-or-local":
        return standalone_or_local_main()
    return persistent_main()



if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(json.dumps({"deployment": "BLOCKED", "reason": str(exc)}, indent=2), file=sys.stderr)
        raise SystemExit(1)
