"""Static validation for the authorized-host worker runtime contract.

This check is intentionally finite and does not start containers or contact hosts.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
compose = (ROOT / "deploy/worker/compose.yaml").read_text()
env_example = (ROOT / "deploy/worker/.env.runtime.example").read_text()

required_compose = (
    "restart: unless-stopped",
    "read_only: true",
    "no-new-privileges:true",
    "cap_drop:",
    "healthcheck:",
    "iao_state:/var/lib/iao",
)
missing = [item for item in required_compose if item not in compose]
if missing:
    raise SystemExit(f"compose contract missing: {missing}")

for forbidden in ("privileged: true", "network_mode: host", "ssh", "DEPLOY_KEY="):
    if forbidden in compose.lower() or forbidden in env_example:
        raise SystemExit(f"forbidden runtime material found: {forbidden}")

# Non-secret defaults are deliberately explicit. Secret values must remain
# placeholders so copying this example can never silently install credentials.
safe_defaults = {
    "APP_ENV": "production",
    "MODEL_ADAPTER": "disabled",
    "IAO_WORKER_ID": "worker-host-01",
    "IAO_WORKER_LEASE_SECONDS": "60",
    "IAO_WORKER_POLL_SECONDS": "1",
}
secret_keys = {"OMEGA_TOKEN_KEY", "AUDIT_HMAC_KEY"}
secret_placeholder = "replace-with-secret-manager-value"
seen = set()

for line in env_example.splitlines():
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        continue
    if "=" not in stripped:
        raise SystemExit("malformed environment example line")
    key, value = stripped.split("=", 1)
    value = value.strip()
    if key in seen:
        raise SystemExit(f"duplicate environment key: {key}")
    seen.add(key)
    if key in secret_keys:
        if value != secret_placeholder:
            raise SystemExit(f"secret must remain a placeholder: {key}")
    elif safe_defaults.get(key) != value:
        raise SystemExit(f"unexpected or non-placeholder value in env example: {key}")

missing_keys = (set(safe_defaults) | secret_keys) - seen
if missing_keys:
    raise SystemExit(f"required environment example keys missing: {sorted(missing_keys)}")

print("authorized-host worker runtime contract: PASS")
