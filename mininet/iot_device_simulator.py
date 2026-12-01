#!/usr/bin/env python3
"""SecureIoT IoT simulator with both server-polling and direct-push modes.

API-latest mode exposes private ``GET /sensor/readings`` and ``GET /health``
endpoints which the Web/API poller reads. IoT-integration mode periodically
POSTs role-specific telemetry to the Web/API backend, attaching an optional
Bearer token from ``IOT_INGEST_TOKEN``. No attack traffic is generated.
"""
import argparse
import json
import logging
import os
import random
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROLE_INTERVAL_MULTIPLIER = {
    "alarm_sensor": 1.0, "temperature_sensor": 1.0,
    "hvac_controller": 1.5, "humidity_sensor": 1.2,
    "ip_camera": 0.8, "smoke_fire_alarm": 1.0,
    "smart_light_bulb": 1.8, "smart_door_lock": 2.0,
    "environment_sensor": 1.3, "smart_printer": 2.5,
    "voip_phone": 0.6, "vibration_sensor": 0.9,
}


def make_reading(role, rng):
    """Produce a reading for the API-latest private sensor-polling endpoint."""
    if role in {"fire_alarm_controller", "smoke_fire_alarm", "alarm_sensor"}:
        return {"smoke_level": round(rng.uniform(0.0, 0.12), 3), "alarm": False}
    if role in {"smoke_heat_gateway", "environment_sensor"}:
        return {"smoke_level": round(rng.uniform(0.0, 0.15), 3), "temperature_c": round(rng.uniform(19, 27), 2)}
    if role == "hvac_controller":
        return {"room_temperature_c": round(rng.uniform(20, 25), 2), "target_temperature_c": 22.0, "mode": "auto"}
    if role in {"temperature_humidity", "temperature_sensor", "humidity_sensor"}:
        return {"temperature_c": round(rng.uniform(18, 29), 2), "humidity_pct": round(rng.uniform(30, 65), 2)}
    if role == "ip_camera":
        return {"camera_status": "online", "fps": rng.choice([15, 20, 24, 25]), "motion_detected": rng.random() < 0.08}
    if role in {"smart_door_access", "smart_door_lock"}:
        return {"door_state": "closed", "lock_state": "locked", "access_events_last_minute": rng.randint(0, 2)}
    if role in {"smart_lighting", "smart_light_bulb"}:
        return {"brightness_pct": rng.randint(25, 85), "occupancy_detected": rng.random() < 0.35}
    if role in {"smart_energy_meter", "smart_printer", "voip_phone"}:
        return {"power_w": round(rng.uniform(80, 850), 2), "status": "online"}
    if role == "vibration_sensor":
        return {"vibration_mm_s": round(rng.uniform(0.1, 2.5), 3), "machine_status": "normal"}
    return {"status": "online", "value": round(rng.random(), 4)}


def telemetry_for(role, device_id):
    """Create the IoT-branch push-mode telemetry envelope."""
    telemetry = {"timestamp": round(time.time(), 3), "sequence": int(time.monotonic() * 1000), "simulation": True}
    if role == "alarm_sensor":
        telemetry.update(alarm_state=random.choice(["normal", "normal", "normal", "triggered"]), battery_pct=random.randint(65, 100))
    elif role == "temperature_sensor":
        telemetry.update(temperature_c=round(random.uniform(18.0, 31.0), 2), battery_pct=random.randint(40, 100))
    elif role == "hvac_controller":
        telemetry.update(mode=random.choice(["auto", "cool", "heat", "fan"]), setpoint_c=round(random.uniform(19.0, 25.0), 1), running=random.choice([True, False]))
    elif role == "humidity_sensor":
        telemetry.update(humidity_pct=round(random.uniform(25.0, 75.0), 2))
    elif role == "ip_camera":
        telemetry.update(stream_state="active", fps=random.choice([15, 20, 25, 30]), bitrate_kbps=random.randint(500, 2500))
    elif role == "smoke_fire_alarm":
        telemetry.update(smoke_detected=False, alarm_state="normal", sensor_health=random.choice(["ok", "ok", "ok", "check"]))
    elif role == "smart_light_bulb":
        telemetry.update(power_state=random.choice(["on", "off"]), brightness_pct=random.randint(0, 100))
    elif role == "smart_door_lock":
        telemetry.update(lock_state=random.choice(["locked", "locked", "unlocked"]), battery_pct=random.randint(50, 100))
    elif role == "environment_sensor":
        telemetry.update(air_quality_index=random.randint(5, 120), co2_ppm=random.randint(400, 1200))
    elif role == "smart_printer":
        telemetry.update(printer_state=random.choice(["idle", "idle", "printing"]), toner_pct=random.randint(10, 100), paper_ok=True)
    elif role == "voip_phone":
        telemetry.update(call_state=random.choice(["idle", "idle", "in_call"]), codec="opus", jitter_ms=round(random.uniform(1, 25), 2))
    elif role == "vibration_sensor":
        telemetry.update(vibration_rms=round(random.uniform(0.01, 1.5), 3), frequency_hz=round(random.uniform(10, 200), 1))
    else:
        telemetry.update(sensor_state="normal", value=round(random.random(), 4))
    return {"device_id": device_id, "device_role": role, "telemetry": telemetry}


def serve_sensor(device_id, role, listen_host, listen_port):
    rng = random.Random(f"{device_id}-{time.time_ns()}")
    sequence = 0
    lock = threading.Lock()

    class SensorHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            nonlocal sequence
            if self.path == "/health":
                body = {"status": "healthy", "device_id": device_id, "service": "iot-sensor"}
            elif self.path == "/sensor/readings":
                with lock:
                    sequence += 1
                    body = {"device_id": device_id, "device_role": role,
                            "readings": make_reading(role, rng), "sequence": sequence,
                            "timestamp": datetime.now(timezone.utc).isoformat(),
                            "status": "online", "simulation": True, "source": "mininet"}
            else:
                self.send_error(404)
                return
            encoded = json.dumps(body, separators=(",", ":")).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def log_message(self, *_args):
            return

    server = ThreadingHTTPServer((listen_host, listen_port), SensorHandler)
    print(f"IOT_SENSOR_READY device={device_id} role={role} address={listen_host}:{listen_port}", flush=True)
    try:
        server.serve_forever()
    finally:
        server.server_close()


def send_telemetry(url, payload):
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    headers = {"Content-Type": "application/json", "User-Agent": "SecureIoT-Lab-Simulator/1.0"}
    token = os.environ.get("IOT_INGEST_TOKEN", "")
    if token:
        headers["Authorization"] = "Bearer " + token
    request = urllib.request.Request(url, data=body, headers=headers, method="POST")
    with urllib.request.urlopen(request, timeout=3) as response:
        response.read(4096)
        return response.status


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--device-id", required=True, help="Mininet host ID, e.g. h5")
    parser.add_argument("--role", required=True, help="Role configured in vlan_config_38host.py")
    parser.add_argument("--serve", action="store_true", help="serve private sensor HTTP endpoints for Web/API polling")
    parser.add_argument("--listen-host", default="0.0.0.0")
    parser.add_argument("--listen-port", type=int, default=8081)
    parser.add_argument("--server", default="10.10.20.2", help="Web/API host for direct-push mode")
    parser.add_argument("--port", type=int, default=5000, help="Web/API port for direct-push mode")
    parser.add_argument("--interval", type=float, default=10.0)
    args = parser.parse_args()
    if args.serve:
        if not 1 <= args.listen_port <= 65535:
            parser.error("--listen-port must be between 1 and 65535")
        serve_sensor(args.device_id, args.role, args.listen_host, args.listen_port)
        return
    if args.interval <= 0:
        parser.error("--interval must be greater than zero")
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    url = "http://%s:%d/api/iot/telemetry" % (args.server, args.port)
    interval = args.interval * ROLE_INTERVAL_MULTIPLIER.get(args.role, 1.0)
    logging.info("starting push device=%s role=%s destination=%s interval=%.2fs", args.device_id, args.role, url, interval)
    while True:
        payload = telemetry_for(args.role, args.device_id)
        try:
            status = send_telemetry(url, payload)
            logging.info("telemetry sent device=%s role=%s http_status=%s seq=%s", args.device_id, args.role, status, payload["telemetry"].get("sequence"))
        except (OSError, TimeoutError, urllib.error.URLError) as exc:
            logging.warning("telemetry failed device=%s destination=%s error=%s", args.device_id, url, exc)
        time.sleep(interval)


if __name__ == "__main__":
    main()
