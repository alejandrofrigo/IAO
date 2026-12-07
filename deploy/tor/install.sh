#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
if [ "$(id -u)" -ne 0 ]; then
  echo "IAO_INSTALL_REQUIRES_ROOT" >&2
  exit 1
fi
if [ "$ROOT" != "/opt/iaogpt" ]; then
  echo "IAO_REPOSITORY_MUST_BE_INSTALLED_AT_OPT_IAOGPT" >&2
  exit 1
fi
for tool in python3 cargo tor systemctl; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "IAO_REQUIRED_TOOL_MISSING:$tool" >&2
    exit 1
  }
done

getent group iao >/dev/null 2>&1 || groupadd --system iao
id iao >/dev/null 2>&1 || useradd --system --gid iao --home-dir /var/lib/iao --create-home iao
install -d -o iao -g iao -m 0700 /var/lib/iao /var/lib/iao-edge
install -d -o root -g root -m 0700 /etc/iaogpt
install -d -o root -g root -m 0755 /etc/tor/torrc.d

python3 -m venv /opt/iaogpt/.venv
/opt/iaogpt/.venv/bin/pip install --no-cache-dir --upgrade pip
/opt/iaogpt/.venv/bin/pip install --no-cache-dir '/opt/iaogpt[p2p,tor]'
cargo build --manifest-path /opt/iaogpt/mobile/rust/edge-core/Cargo.toml --release --features server-node --bin iaogpt-edge-node
install -d -o root -g root -m 0755 /opt/iaogpt/bin
install -o root -g root -m 0755 /opt/iaogpt/mobile/rust/edge-core/target/release/iaogpt-edge-node /opt/iaogpt/bin/iaogpt-edge-node

if [ ! -f /etc/iaogpt/runtime.env ]; then
  install -o root -g root -m 0600 /opt/iaogpt/deploy/tor/runtime.env.example /etc/iaogpt/runtime.env
fi
if [ ! -f /etc/iaogpt/edge-node.env ]; then
  install -o root -g root -m 0600 /opt/iaogpt/deploy/tor/edge-node.env.example /etc/iaogpt/edge-node.env
fi
if [ ! -f /etc/iaogpt/network-discovery.json ]; then
  install -o root -g root -m 0600 /opt/iaogpt/deploy/tor/network-discovery.json.example /etc/iaogpt/network-discovery.json
fi

install -o root -g root -m 0644 /opt/iaogpt/deploy/tor/torrc.d/iaogpt.conf /etc/tor/torrc.d/iaogpt.conf
if ! grep -Fqx '%include /etc/tor/torrc.d/iaogpt.conf' /etc/tor/torrc; then
  printf '\n%include /etc/tor/torrc.d/iaogpt.conf\n' >> /etc/tor/torrc
fi
if id debian-tor >/dev/null 2>&1; then
  install -d -o debian-tor -g debian-tor -m 0700 /var/lib/tor/iaogpt
else
  echo "IAO_TOR_SERVICE_USER_MISSING" >&2
  exit 1
fi

for unit in iaogpt-api.service iaogpt-worker.service iaogpt-edge-node.service; do
  install -o root -g root -m 0644 "/opt/iaogpt/deploy/systemd/$unit" "/etc/systemd/system/$unit"
done
tor --verify-config -f /etc/tor/torrc
systemctl daemon-reload
systemctl enable tor@default.service iaogpt-api.service iaogpt-worker.service iaogpt-edge-node.service

echo "IAOGPT_TOR_RUNTIME_INSTALLED_SERVICES_ENABLED_NOT_STARTED"
echo "Configure both /etc/iaogpt/*.env files with owner-approved secrets and consent, then start the services."
