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

for line in env_example.splitlines():
    stripped = line.strip()
    if stripped and not stripped.startswith("#") and "=" in stripped:
        key, value = stripped.split("=", 1)
        if value.strip() and value.strip() not in {"change-me", "replace-me"}:
            raise SystemExit(f"non-placeholder value in env example: {key}")

print("authorized-host worker runtime contract: PASS")
