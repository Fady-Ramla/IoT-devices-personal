#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

python3 - <<'PY'
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

runtime_env = os.environ.copy()
env_file = Path(".env")

if not env_file.is_file():
    sys.exit("ERROR: .env file not found")

# Local API credentials are intentionally unused in this tokenless lab mode.
local_token_keys = {
    "SECUREIOT_CONTROL_TOKEN",
    "SECUREIOT_API_TOKEN",
    "SECUREIOT_AI_API_TOKEN",
    "SECUREIOT_AI_API_KEY",
}
for key in local_token_keys:
    runtime_env.pop(key, None)

# Load .env as plain KEY=VALUE data. Never execute it as shell code.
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

    # Keep Shadow API credentials, but never load local API/control tokens.
    if key not in local_token_keys:
        runtime_env[key] = value

# Preserve the external Shadow API integration; its API key remains required.
runtime_env["SHADOW_API_URL"] = runtime_env.get(
    "SHADOW_API_URL",
    runtime_env.get("SHADOW_VERDICT_URL", "https://finance-deity-mushy.ngrok-free.dev/analyze"),
)
runtime_env["SHADOW_API_KEY"] = (
    runtime_env.get("SHADOW_API_KEY")
    or runtime_env.get("SHADOW_VERDICT_API_KEY", "")
)
runtime_env["SHADOW_API_LIVE"] = "1"
runtime_env["SHADOW_API_CONTINUOUS"] = "1"
runtime_env["SHADOW_ENFORCE"] = runtime_env.get("SHADOW_ENFORCE", "0")
runtime_env["SHADOW_AUTO_UNBLOCK"] = "0"
runtime_env.setdefault("SHADOW_ENFORCEMENT_VLANS", "10,20,30,40,50")

if not runtime_env["SHADOW_API_URL"].startswith(("https://", "http://127.0.0.1:", "http://localhost:")):
    sys.exit("ERROR: SHADOW_API_URL must use HTTPS or a loopback URL")
if len(runtime_env["SHADOW_API_KEY"].strip()) < 20:
    sys.exit("ERROR: SHADOW_API_KEY/SHADOW_VERDICT_API_KEY missing or too short in .env")

# Explicitly disable authentication for local APIs in this lab configuration.
runtime_env["SECUREIOT_DISABLE_API_AUTH"] = "1"
runtime_env["SECUREIOT_DISABLE_CONTROL_AUTH"] = "1"
runtime_env["SECUREIOT_WSGI_HOST"] = "127.0.0.1"

# Public endpoint URLs are configuration, not processes started by this script.
runtime_env["SECUREIOT_WEB_API_URL"] = "https://squall-wildfowl-unlaced.ngrok-free.dev"
runtime_env.setdefault(
    "SECUREIOT_AI_API_URL",
    "https://ceramics-hunger-unusable.ngrok-free.dev/predict",
)
# Be tolerant of the common .env typo:
# SECUREIOT_AI_API_URL=SECUREIOT_AI_API_URL=https://...
ai_url = runtime_env["SECUREIOT_AI_API_URL"].strip()
ai_prefix = "SECUREIOT_AI_API_URL="
if ai_url.startswith(ai_prefix):
    ai_url = ai_url[len(ai_prefix):].strip()
    runtime_env["SECUREIOT_AI_API_URL"] = ai_url
if not ai_url.startswith(("https://", "http://127.0.0.1:", "http://localhost:")):
    sys.exit("ERROR: SECUREIOT_AI_API_URL must use HTTPS or a loopback URL")
runtime_env["SECUREIOT_PACKETIN_COLLECTION_MIRROR"] = "1"

# Optional AI ngrok tunnel. The token is loaded from .env and is never printed
# or committed; the tunnel exposes only the local AI receiver on port 5001.
ngrok_token = runtime_env.get("NGROK_AUTHTOKEN", "").strip()
ngrok_domain = runtime_env.get(
    "NGROK_AI_DOMAIN", "ceramics-hunger-unusable.ngrok-free.dev"
).strip()
ngrok_target = runtime_env.get("NGROK_AI_TARGET", "127.0.0.1:5001").strip()
ngrok_enabled = runtime_env.get("NGROK_AI_ENABLED", "1").strip() == "1"

if ngrok_token and ngrok_enabled:
    ngrok = shutil.which("ngrok")
    if not ngrok:
        sys.exit("ERROR: NGROK_AUTHTOKEN is set but ngrok was not found")
    if not ngrok_domain or not re.fullmatch(
        r"[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?", ngrok_domain
    ):
        sys.exit("ERROR: NGROK_AI_DOMAIN is invalid")
    if not ngrok_target or any(char in ngrok_target for char in "'\";&|\n"):
        sys.exit("ERROR: NGROK_AI_TARGET is invalid")

    subprocess.run(
        [ngrok, "config", "add-authtoken", ngrok_token],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    tunnel_marker = "ngrok http " + ngrok_target
    tunnel_running = subprocess.run(
        ["pgrep", "-af", tunnel_marker],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    ).returncode == 0
    if not tunnel_running:
        log_path = Path("/tmp/secureiot-ai-ngrok.log")
        pid_path = Path("/tmp/secureiot-ai-ngrok.pid")
        log_handle = log_path.open("ab")
        process = subprocess.Popen(
            [ngrok, "http", ngrok_target, "--domain", ngrok_domain],
            stdout=log_handle,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        pid_path.write_text(str(process.pid) + "\n", encoding="utf-8")
        log_handle.close()
        print("AI ngrok tunnel started: https://%s -> %s" %
              (ngrok_domain, ngrok_target))
    else:
        print("AI ngrok tunnel already running: https://%s -> %s" %
              (ngrok_domain, ngrok_target))

# The one-command E2E demo must never send telemetry to an external AI URL.
if runtime_env.get("SECUREIOT_E2E_DEMO") == "1":
    runtime_env["SECUREIOT_AI_API_URL"] = "http://127.0.0.1:5001/predict"
    runtime_env["SECUREIOT_AI_API_KEY"] = ""

ryu = shutil.which("ryu-manager")
if not ryu:
    candidate = Path.home() / ".local/bin/ryu-manager"
    if candidate.is_file():
        ryu = str(candidate)

if not ryu:
    sys.exit("ERROR: ryu-manager not found")

apps_extra = []
if runtime_env.get("SECUREIOT_ENABLE_RUNTIME_API") == "1":
    apps_extra.append("runtime_network_api.py")
    print("Runtime Network API enabled without local authentication.")

print("Starting Ryu with SecureIoT applications.")
print("Shadow API: live + continuous; enforcement=%s; automatic unblock disabled." %
      runtime_env.get("SHADOW_ENFORCE", "0"))
print("Local API/control authentication: DISABLED (unsafe; use localhost only).")
print("Sensitive values are not printed.")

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
