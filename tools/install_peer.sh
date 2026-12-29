#!/usr/bin/env sh
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
PYTHON=${PYTHON:-python3}
if ! command -v "$PYTHON" >/dev/null 2>&1; then echo "Python 3.12+ is required." >&2; exit 2; fi
"$PYTHON" -c 'import sys; raise SystemExit(0 if (3,12) <= sys.version_info[:2] < (3,14) else 2)'
if [ "$?" -ne 0 ]; then echo "Python 3.12 or 3.13 is required." >&2; exit 2; fi
STATE_DIR=${IAO_STATE_DIR:-"$HOME/.local/share/iaogpt"}
VENV_DIR=${IAO_VENV_DIR:-"$HOME/.local/share/iaogpt-venv"}
PORT=${IAO_LIBP2P_PORT:-4001}
WS_PORT=${IAO_LIBP2P_WEBSOCKET_PORT:-4002}
"$PYTHON" -m venv "$VENV_DIR"
if [ "$?" -ne 0 ]; then echo "Could not create the virtual environment." >&2; exit 2; fi
WHEELHOUSE_DIR=${IAO_WHEELHOUSE_DIR:-"$ROOT/wheelhouse"}
if [ ! -d "$WHEELHOUSE_DIR" ] || ! find "$WHEELHOUSE_DIR" -maxdepth 1 -type f -name '*.whl' -print -quit | grep -q .; then
  echo "Peer-supplied offline wheelhouse is missing; no package-registry fallback is permitted." >&2
  exit 2
fi
"$VENV_DIR/bin/python" -m pip install --no-index --find-links "$WHEELHOUSE_DIR" setuptools==75.8.0 wheel==0.45.1
if [ "$?" -ne 0 ]; then echo "Offline build tools are missing from the peer bundle." >&2; exit 2; fi
"$VENV_DIR/bin/python" -m pip install --no-index --no-build-isolation --find-links "$WHEELHOUSE_DIR" "$ROOT[p2p]"
if [ "$?" -ne 0 ]; then echo "Offline P2P dependency closure is incomplete; no network fallback was attempted." >&2; exit 2; fi
"$VENV_DIR/bin/python" -m pip check
if [ "$?" -ne 0 ]; then echo "Offline peer dependency verification failed." >&2; exit 2; fi
echo "Running local prerequisite checks (no federation membership is granted)..."
"$VENV_DIR/bin/python" "$ROOT/tools/iao_peer_runtime.py" --state-dir "$STATE_DIR" --port "$PORT" --websocket-port "$WS_PORT"
if [ "$?" -ne 0 ]; then echo "Local prerequisites are not ready; no peer was started." >&2; exit 2; fi
printf "Start this device as an independently operated IAOGPT peer? [y/N] "
IFS= read -r ANSWER
case "$ANSWER" in
  y|Y|yes|YES) echo "Starting persistent peer. Stop it with Ctrl+C."; "$VENV_DIR/bin/python" "$ROOT/tools/iao_peer_runtime.py" --state-dir "$STATE_DIR" --port "$PORT" --websocket-port "$WS_PORT" --run --consent ;;
  *) echo "Installed and checked. Peer remains stopped; no consent was granted." ;;
esac
