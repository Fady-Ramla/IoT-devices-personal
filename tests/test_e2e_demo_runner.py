import importlib.util
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "secureiot_e2e_demo_runner",
    Path(__file__).resolve().parents[1] / "mininet" / "e2e_demo_runner.py",
)
demo = importlib.util.module_from_spec(spec)
spec.loader.exec_module(demo)


class CaptureHandler(BaseHTTPRequestHandler):
    received = []

    def do_GET(self):
        CaptureHandler.received.append(("GET", self.headers.get("Authorization"), None))
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"ok":true}')

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        payload = json.loads(self.rfile.read(length).decode("utf-8"))
        CaptureHandler.received.append(("POST", self.headers.get("X-SecureIoT-Token"), payload))
        self.send_response(202)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"received":true}')

    def log_message(self, *_args):
        pass


class E2EDemoRunnerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), CaptureHandler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        demo.API = "http://127.0.0.1:%d" % cls.server.server_port

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.thread.join(timeout=2)
        cls.server.server_close()

    def setUp(self):
        CaptureHandler.received.clear()

    def test_get_uses_bearer_token_and_parses_json(self):
        status, payload, error = demo.request_json("GET", "/runtime/health", token="read-token")
        self.assertEqual((status, payload, error), (200, {"ok": True}, None))
        self.assertEqual(CaptureHandler.received[0], ("GET", "Bearer read-token", None))

    def test_api_get_handles_status_payload_and_error_tuple(self):
        report = {"checks": []}
        status, payload = demo.api_get(report, "/runtime/health")
        self.assertEqual((status, payload), (200, {"ok": True}))
        self.assertTrue(report["checks"][0]["passed"])
        self.assertIsNone(report["checks"][0]["error"])

    def test_host_command_uses_source_host_not_display_label(self):
        class Host:
            def cmd(self, command):
                self.command = command
                return "3 packets transmitted, 3 received, 0% packet loss"

        class Net:
            def __init__(self):
                self.host = Host()
                self.requested = []

            def get(self, host_id):
                self.requested.append(host_id)
                return self.host

        net = Net()
        report = {"checks": []}
        passed, output = demo.run_host_command(
            net, report, "h5", "h5 -> h16", "ping -n -c 3 10.10.10.16"
        )
        self.assertTrue(passed)
        self.assertIn("0% packet loss", output)
        self.assertEqual(net.requested, ["h5"])
        self.assertEqual(net.host.command, "ping -n -c 3 10.10.10.16")
        self.assertEqual(report["checks"][0]["source_host"], "h5")
        self.assertEqual(report["checks"][0]["name"], "h5 -> h16 command")

    def test_control_post_uses_control_header_and_json_body(self):
        demo.CONTROL_TOKEN = "control-token"
        body = {"action": "BLOCK_DEVICE", "mac": "02:00:00:00:00:01"}
        status, payload, error = demo.request_json("POST", "/network/action", body, token="control-token")
        self.assertEqual((status, payload, error), (202, {"received": True}, None))
        method, header, received = CaptureHandler.received[0]
        self.assertEqual(method, "POST")
        self.assertEqual(header, "control-token")
        self.assertEqual(received, body)

    def test_get_sweep_contains_all_runtime_route_families(self):
        required = {
            "/runtime/topology", "/topology/switches", "/topology/links", "/topology/hosts",
            "/network/vlans", "/network/vlan-ports", "/network/load-balancer/status",
            "/firewall/status", "/firewall/rules", "/firewall/events?limit=100",
            "/network/events?limit=100", "/controller/clff", "/controller/resilience",
            "/api/iot/devices", "/api/iot/sensors",
            "/api/iot/telemetry?device_id=h16&limit=5",
        }
        self.assertTrue(required.issubset(set(demo.GET_PATHS)))
        self.assertTrue(all(path.startswith("/") for path in demo.GET_PATHS))


if __name__ == "__main__":
    unittest.main()
