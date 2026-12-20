#!/usr/bin/env python3
"""Mock /network/action test for logging-only BLOCK_DEVICE availability."""
from __future__ import annotations

import ast
import json
import logging
import sys
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import StringIO
from pathlib import Path
from threading import Thread
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from availability_measurement import WholeSystemAvailability  # noqa: E402


class MockTopology:
    def __init__(self):
        self.blocked_devices = {}

    def get_topology_status(self):
        return {"topology_ready": True}

    def get_links(self):
        return list(range(12))

    def get_host_status(self):
        return {f"h{i}": {"status": "online"} for i in range(1, 39)}


class MockTelemetryStore:
    def devices(self):
        return [{
            "device_id": "iot-01",
            "last_seen": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        }]


class MockMonitor:
    def __init__(self, logger, topology):
        self.logger = logger
        self.topology = topology
        self.availability = WholeSystemAvailability(logger)

    def get_switches(self):
        return list(range(1, 7))

    def _aggregate_load_balancer_stats(self):
        return {
            "services": {
                name: {"status": "running", "active_failures": 0}
                for name in ("dns", "http_api", "https", "ssh")
            }
        }

    def _get_topology_monitor(self):
        return self.topology

    def block_device(self, payload):
        self.topology.blocked_devices[payload["mac"]] = {
            "ip": payload.get("ip"),
            "request_id": payload.get("request_id"),
        }
        self.logger.info(
            "MOCK_BLOCK_DEVICE mac=%s ip=%s request_id=%s",
            payload["mac"], payload.get("ip"), payload.get("request_id"),
        )
        return {
            "success": True,
            "status": "executed",
            "action": "BLOCK_DEVICE",
            "mac": payload["mac"],
            "ip": payload.get("ip"),
        }


class SecurityMockHandler(BaseHTTPRequestHandler):
    monitor = None
    telemetry = None

    def do_POST(self):
        if self.path != "/network/action":
            self.send_error(404)
            return
        length = int(self.headers.get("Content-Length", "0"))
        payload = json.loads(self.rfile.read(length) or b"{}")
        if payload.get("action") != "BLOCK_DEVICE":
            self._json({"success": False, "status": "rejected"}, 400)
            return

        target = {
            "request_id": payload.get("request_id"),
            "action": "BLOCK_DEVICE",
            "host_ip": payload.get("ip"),
            "mac": payload.get("mac"),
            "reason": payload.get("reason"),
        }
        result = self.monitor.availability.measure_block_impact(
            self.monitor,
            self.monitor.topology,
            self.telemetry,
            target,
            lambda: self.monitor.block_device(payload),
        )
        self._json(result, 200)

    def _json(self, value, status):
        body = json.dumps(value).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


def main():
    log_stream = StringIO()
    logger = logging.getLogger("mock-security-availability")
    logger.handlers.clear()
    logger.setLevel(logging.INFO)
    handler = logging.StreamHandler(log_stream)
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(handler)

    topology = MockTopology()
    monitor = MockMonitor(logger, topology)
    SecurityMockHandler.monitor = monitor
    SecurityMockHandler.telemetry = MockTelemetryStore()
    server = ThreadingHTTPServer(("127.0.0.1", 0), SecurityMockHandler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        request = Request(
            f"http://127.0.0.1:{server.server_port}/network/action",
            data=json.dumps({
                "action": "BLOCK_DEVICE",
                "ip": "10.10.40.38",
                "mac": "00:00:00:00:00:38",
                "request_id": "mock-block-001",
                "reason": "mock availability test",
            }).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urlopen(request, timeout=3) as response:
            result = json.loads(response.read().decode("utf-8"))
            print(f"HTTP {response.status}")
            print(json.dumps(result, indent=2, sort_keys=True))

        assert result["success"] is True
        assert result["action"] == "BLOCK_DEVICE"
        assert result["status"] == "executed"
        assert len(topology.blocked_devices) == 1

        log_lines = log_stream.getvalue().splitlines()
        snapshot_prefix = "WHOLE_SYSTEM_AVAILABILITY "
        snapshots = [
            ast.literal_eval(line[len(snapshot_prefix):])
            for line in log_lines
            if line.startswith(snapshot_prefix)
        ]
        assert [snapshot["phase"] for snapshot in snapshots] == [
            "before_block", "after_block"
        ]
        before, after = snapshots
        assert before["availability_percent"] == 100.0
        assert after["availability_percent"] == 99.56
        assert before["components"]["services"] == 100.0
        assert after["components"]["services"] == 100.0
        assert before["counts"]["hosts_active"] == 38
        assert after["counts"]["hosts_active"] == 37
        assert before["counts"]["blocked_devices"] == 0
        assert after["counts"]["blocked_devices"] == 1
        impact_line = next(
            line for line in log_lines
            if line.startswith("WHOLE_SYSTEM_AVAILABILITY_IMPACT ")
        )
        assert "before=100.00 after=99.56 delta=-0.44" in impact_line

        print("\n--- LOGS ---")
        print(log_stream.getvalue(), end="")
        print("RESULT: PASS")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
