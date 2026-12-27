#!/data/data/com.termux/files/usr/bin/bash
set -o pipefail

REPO="alejandrofrigo/IAO"
STATE_DIR="$HOME/.local/share/iaogpt-peer"
SERVICE_DIR="$PREFIX/var/service/iaogpt-peer"

printf '%s\n' "IAOGPT Android peer bootstrap"
printf '%s\n' "This enables a network peer on this Android device."
printf '%s\n' "Storage contribution, remote execution and private-data access remain disabled."
read -r -p "Authorize this device to join the IAOGPT peer network? [y/N] " answer
case "$answer" in
  y|Y|yes|YES) ;;
  *) printf '%s\n' "LOCAL_NETWORK_CONSENT_NOT_GRANTED"; exit 0 ;;
esac

pkg install -y python termux-services
mkdir -p "$STATE_DIR" "$SERVICE_DIR" "$HOME/.termux/boot"

python - "$REPO" "$STATE_DIR" <<'PY'
import hashlib, json, pathlib, sys, urllib.request
repo, state = sys.argv[1], pathlib.Path(sys.argv[2])
api = f"https://api.github.com/repos/{repo}/releases/latest"
request = urllib.request.Request(api, headers={"Accept":"application/vnd.github+json","User-Agent":"IAOGPT-Termux-Bootstrap"})
with urllib.request.urlopen(request, timeout=30) as response:
    release = json.load(response)
assets = {item["name"]: item["browser_download_url"] for item in release.get("assets", [])}
binary_name = "iaogpt-edge-node-android-aarch64"
checksum_name = binary_name + ".sha256"
if binary_name not in assets or checksum_name not in assets:
    raise SystemExit("ANDROID_PEER_RELEASE_ASSET_MISSING")
for name in (binary_name, checksum_name):
    request = urllib.request.Request(assets[name], headers={"User-Agent":"IAOGPT-Termux-Bootstrap"})
    with urllib.request.urlopen(request, timeout=120) as response:
        (state / name).write_bytes(response.read())
expected = (state / checksum_name).read_text().split()[0].lower()
actual = hashlib.sha256((state / binary_name).read_bytes()).hexdigest()
if actual != expected:
    (state / binary_name).unlink(missing_ok=True)
    raise SystemExit("ANDROID_PEER_SHA256_MISMATCH")
(state / "release-tag").write_text(release.get("tag_name", "unknown"))
print("ANDROID_PEER_SHA256_VERIFIED=true")
PY
if [ "$?" -ne 0 ]; then
  printf '%s\n' "ANDROID_PEER_DOWNLOAD_OR_INTEGRITY_FAILED"
  exit 1
fi

chmod 700 "$STATE_DIR/iaogpt-edge-node-android-aarch64"
cat > "$SERVICE_DIR/run" <<'RUN'
#!/data/data/com.termux/files/usr/bin/sh
STATE_DIR="$HOME/.local/share/iaogpt-peer"
exec env IAO_STATE_DIR="$STATE_DIR/state" IAO_EDGE_NETWORK_CONSENT=true IAO_EDGE_STORAGE_CONSENT=false PORT=18080 IAO_HEALTH_BIND=127.0.0.1 "$STATE_DIR/iaogpt-edge-node-android-aarch64"
RUN
chmod 700 "$SERVICE_DIR/run"

cat > "$HOME/.termux/boot/start-iaogpt-peer" <<'BOOT'
#!/data/data/com.termux/files/usr/bin/sh
if [ -f "$PREFIX/etc/profile.d/start-services.sh" ]; then
  . "$PREFIX/etc/profile.d/start-services.sh"
fi
sv up iaogpt-peer
BOOT
chmod 700 "$HOME/.termux/boot/start-iaogpt-peer"

# Start the runit supervisor in this shell if termux-services installed its hook.
if [ -f "$PREFIX/etc/profile.d/start-services.sh" ]; then
  . "$PREFIX/etc/profile.d/start-services.sh"
fi

if command -v sv-enable >/dev/null 2>&1; then
  sv-enable iaogpt-peer
fi
sv up iaogpt-peer
sleep 3
if curl --fail --silent http://127.0.0.1:18080/health/ready | grep -q '"ready":true'; then
  printf '%s\n' "LOCAL_PEER_READY=true"
  printf '%s\n' "LOCAL_STORAGE_CONSENT=false"
  printf '%s\n' "REMOTE_PEER_ADMISSION=NOT_YET_VERIFIED"
  printf '%s\n' "STATE_DIR=$STATE_DIR/state"
else
  printf '%s\n' "LOCAL_PEER_READY=false"
  printf '%s\n' "Inspect service logs with: svlogtail iaogpt-peer"
  exit 1
fi
