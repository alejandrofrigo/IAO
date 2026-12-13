#!/usr/bin/env python3
"""Install the IAOGPT Linux libp2p node as a persistent Tor v3 onion service.

Run as root from a checked-out IAO repository on a Debian/Ubuntu host that
already has Tor and Python 3.12 installed. This configures only this host.
"""
from __future__ import annotations

import os
import pwd
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INSTALL_ROOT = Path("/opt/iao")
STATE_ROOT = Path("/var/lib/iao")
TOR_DIR = Path("/var/lib/tor/iao")
TOR_INCLUDE_DIR = Path("/etc/tor/torrc.d")
TOR_INCLUDE = TOR_INCLUDE_DIR / "iao.conf"
TORRC = Path("/etc/tor/torrc")
SERVICE = Path("/etc/systemd/system/iaogpt-p2p-node.service")
HELPER = Path("/usr/local/libexec/iaogpt-copy-onion-hostname")
TOR_INCLUDE_LINE = "%include /etc/tor/torrc.d/iao.conf"

def run(*args: str) -> None:
    subprocess.run(args, check=True)

def require_root() -> None:
    if os.geteuid() != 0:
        raise SystemExit("INSTALL_REQUIRES_ROOT")
    if sys.version_info < (3, 12):
        raise SystemExit("PYTHON_312_REQUIRED")
    for command in ("tor", "systemctl", "useradd"):
        if shutil.which(command) is None:
            raise SystemExit(f"REQUIRED_COMMAND_MISSING:{command}")
    if not (ROOT / "tools/iao_libp2p_federation_node.py").is_file():
        raise SystemExit("RUN_FROM_IAO_REPOSITORY_ROOT")

def ensure_user() -> None:
    try:
        pwd.getpwnam("iaogpt")
    except KeyError:
        run("useradd", "--system", "--home-dir", str(STATE_ROOT),
            "--no-create-home", "--shell", "/usr/sbin/nologin", "iaogpt")

def install_source() -> None:
    source = ROOT.resolve()
    destination = INSTALL_ROOT.resolve()
    if destination in source.parents:
        raise SystemExit("SOURCE_MUST_NOT_BE_NESTED_INSIDE_INSTALL_ROOT")
    if source != destination:
        if INSTALL_ROOT.is_symlink():
            raise SystemExit("INSTALL_ROOT_MUST_NOT_BE_SYMLINK")
        if INSTALL_ROOT.exists():
            shutil.rmtree(INSTALL_ROOT)
        shutil.copytree(source, INSTALL_ROOT, ignore=shutil.ignore_patterns(
            ".git", ".venv", "__pycache__", ".pytest_cache", ".mypy_cache"
        ))
    venv_python = INSTALL_ROOT / ".venv/bin/python"
    run(sys.executable, "-m", "venv", str(INSTALL_ROOT / ".venv"))
    run(str(venv_python), "-m", "pip", "install", "--no-cache-dir", "-e",
        str(INSTALL_ROOT) + "[p2p]")

def configure_tor() -> None:
    TOR_INCLUDE_DIR.mkdir(parents=True, exist_ok=True)
    TOR_DIR.mkdir(parents=True, exist_ok=True)
    tor_user = pwd.getpwnam("debian-tor")
    os.chown(TOR_DIR, tor_user.pw_uid, tor_user.pw_gid)
    os.chmod(TOR_DIR, 0o700)
    TOR_INCLUDE.write_text(
        "HiddenServiceDir /var/lib/tor/iao\n"
        "HiddenServiceVersion 3\n"
        "HiddenServicePort 4001 127.0.0.1:4001\n",
        encoding="ascii",
    )
    os.chmod(TOR_INCLUDE, 0o644)
    current = TORRC.read_text(encoding="utf-8") if TORRC.exists() else ""
    if TOR_INCLUDE_LINE not in current.splitlines():
        TORRC.write_text(current.rstrip() + "\n" + TOR_INCLUDE_LINE + "\n",
                         encoding="utf-8")
    run("tor", "--verify-config", "-f", str(TORRC))

def install_hostname_helper() -> None:
    HELPER.parent.mkdir(parents=True, exist_ok=True)
    HELPER.write_text(
        "#!/usr/bin/python3\n"
        "from pathlib import Path\n"
        "import os\n"
        "src = Path('/var/lib/tor/iao/hostname')\n"
        "dst = Path('/var/lib/iao/federation/libp2p/tor-onion-hostname')\n"
        "name = src.read_text(encoding='ascii').strip()\n"
        "if len(name) != 62 or not name.endswith('.onion'):\n"
        "    raise SystemExit('TOR_V3_HOSTNAME_INVALID')\n"
        "dst.parent.mkdir(parents=True, exist_ok=True)\n"
        "tmp = dst.with_suffix('.tmp')\n"
        "tmp.write_text(name + '\\n', encoding='ascii')\n"
        "os.chmod(tmp, 0o644)\n"
        "os.replace(tmp, dst)\n",
        encoding="utf-8",
    )
    os.chmod(HELPER, 0o755)

def install_service() -> None:
    SERVICE.write_text(
        "[Unit]\n"
        "Description=IAOGPT persistent decentralized P2P node\n"
        "Wants=network-online.target tor@default.service\n"
        "After=network-online.target tor@default.service\n"
        "Requires=tor@default.service\n"
        "StartLimitIntervalSec=0\n\n"
        "[Service]\n"
        "Type=simple\n"
        "User=iaogpt\n"
        "Group=iaogpt\n"
        "Environment=PYTHONUNBUFFERED=1\n"
        "Environment=IAO_STATE_DIR=/var/lib/iao\n"
        "Environment=IAO_LIBP2P_PORT=4001\n"
        # The onion hostname is copied by the root installer before the unit starts.
        f"ExecStart={INSTALL_ROOT}/.venv/bin/python {INSTALL_ROOT}/tools/iao_libp2p_federation_node.py\n"
        "Restart=always\n"
        "RestartSec=10\n"
        "NoNewPrivileges=true\n"
        "PrivateTmp=true\n"
        "ProtectSystem=strict\n"
        "ProtectHome=true\n"
        "ReadWritePaths=/var/lib/iao\n"
        "RestrictSUIDSGID=true\n"
        "LockPersonality=true\n\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n",
        encoding="utf-8",
    )
    os.chmod(SERVICE, 0o644)

def main() -> int:
    require_root()
    ensure_user()
    STATE_ROOT.mkdir(parents=True, exist_ok=True)
    shutil.chown(STATE_ROOT, user="iaogpt", group="iaogpt")
    os.chmod(STATE_ROOT, 0o750)
    install_source()
    configure_tor()
    install_hostname_helper()
    install_service()
    run("systemctl", "daemon-reload")
    tor_unit = "tor@default.service"
    tor_status = subprocess.run(["systemctl", "enable", "--now", tor_unit],
                                check=False, capture_output=True)
    if tor_status.returncode:
        tor_unit = "tor.service"
        run("systemctl", "enable", "--now", tor_unit)
        service_text = SERVICE.read_text(encoding="utf-8").replace(
            "tor@default.service", tor_unit
        )
        SERVICE.write_text(service_text, encoding="utf-8")
        run("systemctl", "daemon-reload")
    hostname = TOR_DIR / "hostname"
    for _ in range(30):
        if hostname.is_file():
            break
        time.sleep(1)
    if not hostname.is_file():
        raise SystemExit("TOR_ONION_HOSTNAME_NOT_CREATED")
    install_hostname_helper()
    run(str(HELPER))
    run("systemctl", "enable", "--now", "iaogpt-p2p-node.service")
    print("IAOGPT_NODE_SERVICE=enabled")
    print("TOR_ONION_HOSTNAME=" + hostname.read_text(encoding="ascii").strip())
    print("NOTE=onion hostname provisioned; independent external reachability is not yet verified")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
