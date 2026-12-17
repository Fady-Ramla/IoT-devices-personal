#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

python3 - <<'PY'
import os
import re
import shutil
import sys
from pathlib import Path

runtime_env = os.environ.copy()
env_file = Path(".env")

if not env_file.is_file():
    sys.exit("ERROR: .env file not found")

# Load .env as plain KEY=VALUE data. Never execute it as shell code.
configured_keys = set()
for number, raw in enumerate(env_file.read_text(encoding="utf-8").splitlines(), 1):
    line = raw.strip()

    if not line or line.startswith("#"):
        continue

    if line.startswith("export "):
        line = line[7:].lstrip()

    if "=" not in line:
        sys.exit(f"ERROR: invalid .env line {number}")

    key, value = line.split("=", 1)
    key = key.strip()
    value = value.strip()

    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
        sys.exit(f"ERROR: invalid variable name at .env line {number}")

    if value.startswith(("'", '"')):
        if len(value) < 2 or value[-1] != value[0]:
            sys.exit(f"ERROR: unmatched quote at .env line {number}")
        value = value[1:-1]

    runtime_env[key] = value
    configured_keys.add(key)

# Public endpoint URLs are configuration, not processes started by this script.
# The Web API ngrok tunnel must remain running separately and forward to :8080.
runtime_env["SECUREIOT_WEB_API_URL"] = "https://squall-wildfowl-unlaced.ngrok-free.dev"
runtime_env.setdefault(
    "SECUREIOT_AI_API_URL",
    "https://ceramics-hunger-unusable.ngrok-free.dev/predict",
)

# Mirror PacketIn-window flow observations to the configured collection path.
runtime_env["SECUREIOT_PACKETIN_COLLECTION_MIRROR"] = "1"

# Keep the Shadow API key in .env; accept either current or legacy key names.
runtime_env["SHADOW_API_URL"] = "https://finance-deity-mushy.ngrok-free.dev/analyze"
runtime_env["SHADOW_API_KEY"] = (
    runtime_env.get("SHADOW_API_KEY")
    or runtime_env.get("SHADOW_VERDICT_API_KEY", "")
)

# Requested live shadow decision/enforcement behavior.
requested_shadow_settings = {
    "SHADOW_API_LIVE": "1",
    "SHADOW_API_CONTINUOUS": "1",
    # Keep enforcement opt-in; .env can explicitly set it to 1 when intended.
    "SHADOW_ENFORCE": runtime_env.get("SHADOW_ENFORCE", "0"),
    "SHADOW_AUTO_UNBLOCK": "0",
    "SHADOW_ENFORCEMENT_IPS": "",
    "SHADOW_ENFORCEMENT_VLANS": "10,20,30,40,50",
}
for key, value in requested_shadow_settings.items():
    runtime_env[key] = value

# Preserve the project's explicit all-access setting if present in .env;
# otherwise default to restricted enforcement based on the VLAN allow-list.
if "SHADOW_ENFORCEMENT_ALL_ACCESS" not in configured_keys:
    runtime_env["SHADOW_ENFORCEMENT_ALL_ACCESS"] = "0"

# The one-command E2E demo must never send telemetry to an external AI URL.
if runtime_env.get("SECUREIOT_E2E_DEMO") == "1":
    runtime_env["SECUREIOT_AI_API_URL"] = "http://127.0.0.1:5001/predict"
    runtime_env["SECUREIOT_AI_API_KEY"] = ""

if runtime_env.get("SHADOW_API_LIVE") == "1":
    if not runtime_env["SHADOW_API_URL"].startswith(("https://", "http://127.0.0.1:", "http://localhost:")):
        sys.exit("ERROR: SHADOW_API_URL must use HTTPS or a loopback URL")
    if len(runtime_env.get("SHADOW_API_KEY", "").strip()) < 20:
        sys.exit("ERROR: SHADOW_API_KEY/SHADOW_VERDICT_API_KEY missing or too short in .env")

control_token = runtime_env.get("SECUREIOT_CONTROL_TOKEN", "").strip()
if len(control_token) < 32 or control_token.startswith("CHANGE_ME"):
    sys.exit("ERROR: SECUREIOT_CONTROL_TOKEN is missing or invalid in .env")
runtime_env["SECUREIOT_CONTROL_TOKEN"] = control_token

ryu = shutil.which("ryu-manager")
if not ryu:
    candidate = Path.home() / ".local/bin/ryu-manager"
    if candidate.is_file():
        ryu = str(candidate)

if not ryu:
    sys.exit("ERROR: ryu-manager not found")

apps_extra = []
if runtime_env.get("SECUREIOT_ENABLE_RUNTIME_API") == "1":
    if len(runtime_env.get("SECUREIOT_API_TOKEN", "")) < 32:
        sys.exit("ERROR: SECUREIOT_ENABLE_RUNTIME_API=1 needs SECUREIOT_API_TOKEN (32+ chars)")
    apps_extra.append("runtime_network_api.py")
    print("Runtime Network API enabled on configured WSGI host/port.")

print("Starting Ryu with SecureIoT applications.")
print("PacketIn collection mirror: enabled.")
print("Continuous AI telemetry: %s." % (
    "enabled" if runtime_env.get("SECUREIOT_AI_CONTINUOUS") == "1" else "disabled"
))
print("Shadow API: live + continuous; enforcement=%s; automatic unblock disabled." %
      runtime_env.get("SHADOW_ENFORCE", "0"))
print("Shadow enforcement VLAN allow-list: 10,20,30,40,50.")
print("Public Web API URL is configured; its ngrok tunnel must already be running separately.")
print("Sensitive environment values are hidden.")

os.execve(
    ryu,
    [
        ryu,
        "--ofp-tcp-listen-port", "6633",
        "--wsapi-host", runtime_env.get("SECUREIOT_WSGI_HOST", "127.0.0.1"),
        "--wsapi-port", runtime_env.get("SECUREIOT_WSGI_PORT", "8080"),
        "--observe-links",
        "topology_monitor.py",
        "traffic_monitor_merged.py",
        "resilience_engine.py",
    ] + apps_extra,
    runtime_env,
)
PY
