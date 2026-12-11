#!/usr/bin/env bash
set -euo pipefail

: "${IAOGPT_RUNNER_VERSION:?Set a pinned runner version}"
: "${IAOGPT_RUNNER_SHA256:?Set the official archive SHA-256}"
: "${IAOGPT_RUNNER_URL:?Set https://github.com/OWNER/REPO}"
: "${IAOGPT_RUNNER_TOKEN:?Set a short-lived repository runner registration token}"

INSTALL_DIR="${IAOGPT_RUNNER_DIR:-/opt/iaogpt-runner}"
ARCHIVE="actions-runner-linux-x64-${IAOGPT_RUNNER_VERSION}.tar.gz"
URL="https://github.com/actions/runner/releases/download/v${IAOGPT_RUNNER_VERSION}/${ARCHIVE}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

[[ "$IAOGPT_RUNNER_SHA256" =~ ^[a-fA-F0-9]{64}$ ]] || {
  echo "Invalid SHA-256 digest" >&2
  exit 2
}

mkdir -p "$INSTALL_DIR"
curl --fail --location --retry 3 --proxy http://127.0.0.1:8118 "$URL" -o "$TMP/$ARCHIVE"
printf '%s  %s\n' "$IAOGPT_RUNNER_SHA256" "$TMP/$ARCHIVE" | sha256sum --check -
tar -xzf "$TMP/$ARCHIVE" -C "$INSTALL_DIR"
chown -R iaogpt-runner:iaogpt-runner "$INSTALL_DIR"

sudo -u iaogpt-runner "$INSTALL_DIR/config.sh" \
  --unattended \
  --url "$IAOGPT_RUNNER_URL" \
  --token "$IAOGPT_RUNNER_TOKEN" \
  --name "${IAOGPT_RUNNER_NAME:-iaogpt-dark-p2p-01}" \
  --labels "iaogpt-dark-p2p,tor,onion,p2p" \
  --work "_work" \
  --replace

unset IAOGPT_RUNNER_TOKEN
