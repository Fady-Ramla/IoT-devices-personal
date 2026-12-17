#!/usr/bin/env bash
# Generate the privileged packet-sender configuration from the local .env.
# This file intentionally never prints or commits secret values.
set -Eeuo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENV_FILE="${1:-$PROJECT_DIR/.env}"
CONF_DIR="/etc/secureiot"
CONF_FILE="$CONF_DIR/security_sender_config.json"

if [[ ! -f "$ENV_FILE" ]]; then
  echo "ERROR: missing environment file: $ENV_FILE" >&2
  exit 1
fi

get_env() {
  python3 - "$ENV_FILE" "$1" <<'PY'
from pathlib import Path
import sys

path, wanted = sys.argv[1:]
for raw in Path(path).read_text(encoding="utf-8").splitlines():
    line = raw.strip()
    if line.startswith("export "):
        line = line[7:].lstrip()
    if not line or line.startswith("#") or "=" not in line:
        continue
    name, value = line.split("=", 1)
    if name.strip() != wanted:
        continue
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
        value = value[1:-1]
    print(value)
    break
PY
}

enabled="$(get_env SECUREIOT_PACKET_SENDER_ENABLED)"
transport="$(get_env SECUREIOT_PACKET_SENDER_TRANSPORT)"
receiver_ip="$(get_env SECUREIOT_SECURITY_TAILSCALE_IP)"
receiver_port="$(get_env SECUREIOT_SECURITY_RECEIVER_PORT)"
interfaces="$(get_env SECUREIOT_PACKET_SENDER_INTERFACES)"

: "${enabled:=0}"
: "${transport:=udp}"
: "${receiver_ip:=100.104.136.59}"
: "${receiver_port:=9000}"
: "${interfaces:=sec-mir-s1-ovs,sec-mir-s2-ovs,sec-mir-s3-ovs,sec-mir-s4-ovs,sec-mir-s5-ovs,sec-mir-s6-ovs}"

case "$transport" in
  udp|tcp) ;;
  *) echo "ERROR: SECUREIOT_PACKET_SENDER_TRANSPORT must be udp or tcp" >&2; exit 1 ;;
esac

TMP_CONF="$(mktemp)"
trap 'rm -f "$TMP_CONF"' EXIT
python3 - "$TMP_CONF" "$enabled" "$transport" "$receiver_ip" "$receiver_port" "$interfaces" <<'PY'
import json
import pathlib
import sys

path, enabled, transport, receiver_ip, receiver_port, interfaces = sys.argv[1:]
if enabled not in {"0", "1", "true", "false", "True", "False"}:
    raise SystemExit("SECUREIOT_PACKET_SENDER_ENABLED must be 0/1 or true/false")
try:
    port = int(receiver_port)
except ValueError as exc:
    raise SystemExit("SECUREIOT_SECURITY_RECEIVER_PORT must be an integer") from exc
if not 1 <= port <= 65535:
    raise SystemExit("receiver port must be between 1 and 65535")
items = [item.strip() for item in interfaces.split(",") if item.strip()]
if len(items) != 6 or len(set(items)) != 6:
    raise SystemExit("SECUREIOT_PACKET_SENDER_INTERFACES must contain six unique interfaces")
if any(not item.startswith("sec-mir-s") or not item.endswith("-ovs") for item in items):
    raise SystemExit("packet sender interfaces must use sec-mir-sN-ovs names")
config = {
    "enabled": enabled.lower() in {"1", "true"},
    "auto_start_with_mininet": True,
    "capture_interface": ",".join(items),
    "receiver_ip": receiver_ip,
    "receiver_port": port,
    "transport": transport,
    "reconnect_delay_seconds": 5,
    "connect_timeout_seconds": 10,
    "send_timeout_seconds": 10,
    "log_stats_every_seconds": 30,
}
target = pathlib.Path(path)
target.parent.mkdir(parents=True, exist_ok=True)
target.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
PY

sudo install -d -m 0750 -o root -g root "$CONF_DIR"
sudo install -m 0640 -o root -g root "$TMP_CONF" "$CONF_FILE"
echo "Packet sender configuration written to $CONF_FILE"
echo "transport=$transport receiver=${receiver_ip}:${receiver_port} enabled=$enabled"
