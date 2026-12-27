#!/data/data/com.termux/files/usr/bin/bash
set -o pipefail

REPO="alejandrofrigo/IAO"
BASE="$HOME/.local/share/iaogpt-peer"
STATE_DIR="$BASE/state"
SOURCE_DIR="$BASE/source"
VENV_DIR="$BASE/venv"
SERVICE_DIR="$PREFIX/var/service/iaogpt-peer"

if [ "$(uname -m)" != "aarch64" ]; then
  echo "TERMUX_ANDROID_AARCH64_REQUIRED"
  exit 1
fi

printf '%s\n' "IAOGPT Android federation peer (Termux)"
printf '%s\n' "This installs the full Python federation runtime with public DHT discovery."
printf '%s\n' "It does not grant storage, relay, remote execution, memory sync, or private-data access."
read -r -p "Authorize this device to participate in the IAOGPT network? [y/N] " answer
case "$answer" in
  y|Y|yes|YES) ;;
  *) printf '%s\n' "LOCAL_NETWORK_CONSENT_NOT_GRANTED"; exit 0 ;;
esac

pkg install -y python rust clang pkg-config openssl libffi libsodium termux-services
mkdir -p "$BASE" "$STATE_DIR" "$HOME/.termux/boot"

python3 - "$REPO" "$BASE" "$SOURCE_DIR" <<'PY'
import hashlib, json, pathlib, sys, urllib.request, zipfile
repo, base, source = sys.argv[1], pathlib.Path(sys.argv[2]), pathlib.Path(sys.argv[3])
api = f"https://api.github.com/repos/{repo}/releases/latest"
headers = {"Accept":"application/vnd.github+json","User-Agent":"IAOGPT-Termux-Bootstrap"}
with urllib.request.urlopen(urllib.request.Request(api, headers=headers), timeout=30) as response:
    release = json.load(response)
assets = {item["name"]: item["browser_download_url"] for item in release.get("assets", [])}
archive_name = "iaogpt-peer-portable.zip"
checksum_name = archive_name + ".sha256"
if archive_name not in assets or checksum_name not in assets:
    raise SystemExit("IAOGPT_SOURCE_RELEASE_ASSET_MISSING")
for name in (archive_name, checksum_name):
    with urllib.request.urlopen(urllib.request.Request(assets[name], headers={"User-Agent":"IAOGPT-Termux-Bootstrap"}), timeout=180) as response:
        (base / name).write_bytes(response.read())
expected = (base / checksum_name).read_text().split()[0].lower()
actual = hashlib.sha256((base / archive_name).read_bytes()).hexdigest()
if actual != expected:
    (base / archive_name).unlink(missing_ok=True)
    raise SystemExit("IAOGPT_SOURCE_SHA256_MISMATCH")
if source.exists():
    import shutil
    shutil.rmtree(source)
source.mkdir(parents=True)
root = source.resolve()
with zipfile.ZipFile(base / archive_name) as archive:
    for member in archive.infolist():
        target = (source / member.filename).resolve()
        if target != root and root not in target.parents:
            raise SystemExit("SOURCE_ARCHIVE_PATH_TRAVERSAL_REJECTED")
    archive.extractall(source)
(base / "release-tag").write_text(release.get("tag_name", "unknown"))
print("IAOGPT_SOURCE_SHA256_VERIFIED=true")
PY
if [ "$?" -ne 0 ]; then
  printf '%s\n' "IAOGPT_SOURCE_DOWNLOAD_OR_INTEGRITY_FAILED"
  exit 1
fi

python3 -m venv "$VENV_DIR"
if [ "$?" -ne 0 ]; then
  printf '%s\n' "TERMUX_VENV_CREATION_FAILED"
  exit 1
fi
"$VENV_DIR/bin/python" -m pip install --upgrade pip setuptools wheel
if [ "$?" -ne 0 ]; then
  printf '%s\n' "TERMUX_PIP_BOOTSTRAP_FAILED"
  exit 1
fi
"$VENV_DIR/bin/python" -m pip install -r "$SOURCE_DIR/requirements-termux.txt"
if [ "$?" -ne 0 ]; then
  printf '%s\n' "TERMUX_FEDERATION_DEPENDENCIES_FAILED"
  exit 1
fi

"$VENV_DIR/bin/python" "$SOURCE_DIR/tools/iao_peer_runtime.py" --state-dir "$STATE_DIR" --port 4001 --websocket-port 4002
if [ "$?" -ne 0 ]; then
  printf '%s\n' "TERMUX_LOCAL_PREFLIGHT_FAILED"
  exit 1
fi

mkdir -p "$SERVICE_DIR/log" "$STATE_DIR/logs"
cat > "$SERVICE_DIR/run" <<RUN
#!/data/data/com.termux/files/usr/bin/sh
exec env \
  IAO_STATE_DIR="$STATE_DIR" \
  OMEGA_STATE_DIR="$STATE_DIR" \
  IAO_LIBP2P_PORT=4001 \
  IAO_LIBP2P_WEBSOCKET_PORT=4002 \
  IAO_LIBP2P_CONSENT=false \
  IAO_LIBP2P_FEDERATION_CONSENT=true \
  IAO_LIBP2P_AUTO_ADMIT_BASIC=true \
  IAO_LIBP2P_RELAY_HOP_OPT_IN=false \
  IAO_PEER_BRIDGE_AUTO_ACCEPT=false \
  IAO_EDGE_ADMISSION_ENABLED=false \
  IAO_EDGE_REPLICATION_ENABLED=false \
  IAO_EDGE_STORAGE_OFFER_BYTES=0 \
  IAO_EDGE_STORAGE_CONSENT=false \
  IAO_PEER_INSTALL_ENABLED=false \
  IAO_REMOTE_TASK_EXECUTION_OPT_IN=false \
  IAO_FEDERATED_MEMORY_SYNC=false \
  "$VENV_DIR/bin/python" "$SOURCE_DIR/tools/iao_libp2p_federation_node.py"
RUN
cat > "$SERVICE_DIR/log/run" <<LOG
#!/data/data/com.termux/files/usr/bin/sh
exec svlogd -tt "$STATE_DIR/logs"
LOG
chmod 700 "$SERVICE_DIR/run" "$SERVICE_DIR/log/run"

cat > "$HOME/.termux/boot/start-iaogpt-peer" <<'BOOT'
#!/data/data/com.termux/files/usr/bin/sh
if [ -f "$PREFIX/etc/profile.d/start-services.sh" ]; then
  . "$PREFIX/etc/profile.d/start-services.sh"
fi
sv up iaogpt-peer
BOOT
chmod 700 "$HOME/.termux/boot/start-iaogpt-peer"

if [ -f "$PREFIX/etc/profile.d/start-services.sh" ]; then
  . "$PREFIX/etc/profile.d/start-services.sh"
fi
if command -v sv-enable >/dev/null 2>&1; then
  sv-enable iaogpt-peer
fi
sv up iaogpt-peer

sleep 5
if sv status iaogpt-peer 2>&1 | grep -q '^run:'; then
  printf '%s\n' "LOCAL_PEER_PROCESS_RUNNING=true"
  printf '%s\n' "PUBLIC_DHT_DISCOVERY=ENABLED"
  printf '%s\n' "BASIC_ADMISSION=AUTOMATIC_BILATERAL_SIGNATURE_REQUIRED"
  printf '%s\n' "LOCAL_STORAGE_CONSENT=false"
  printf '%s\n' "REMOTE_PEER_ADMISSION=NOT_YET_VERIFIED"
  printf '%s\n' "STATE_DIR=$STATE_DIR"
  printf '%s\n' "LOG_DIR=$STATE_DIR/logs"
else
  printf '%s\n' "LOCAL_PEER_PROCESS_RUNNING=false"
  printf '%s\n' "Inspect service: sv status iaogpt-peer"
  printf '%s\n' "Logs: svlogtail iaogpt-peer"
  exit 1
fi
