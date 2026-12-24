"""Regression tests for strict attack-flow isolation and availability scoring."""
import ast
import logging
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
TOPOLOGY_SOURCE = ROOT / "topology_monitor.py"
AVAILABILITY_SOURCE = ROOT / "availability_measurement.py"


def extract_method(name):
    tree = ast.parse(TOPOLOGY_SOURCE.read_text(encoding="utf-8"))
    topology = next(node for node in tree.body
                    if isinstance(node, ast.ClassDef)
                    and node.name == "TopologyMonitor")
    method = next(item for item in topology.body
                   if isinstance(item, ast.FunctionDef) and item.name == name)
    namespace = {"time": __import__("time")}
    exec(compile(ast.fix_missing_locations(ast.Module(
        body=[method], type_ignores=[])), str(TOPOLOGY_SOURCE), "exec"), namespace)
    return namespace[name]


class StrictScopeHarness(unittest.TestCase):
    device_active_flow_links = extract_method("_device_active_flow_links")

    def __init__(self, methodName="runTest"):
        super().__init__(methodName)
        self.active_flows = {
            "attack": {
                "src_mac": "attacker", "dst_mac": "server",
                "src_ip": "10.0.0.2", "dst_ip": "10.0.0.8",
                "ip_proto": 6, "tcp_dst_port": 5000,
                "path": [1, 2, 3], "last_seen": 9999999999,
            },
            "normal": {
                "src_mac": "attacker", "dst_mac": "server",
                "src_ip": "10.0.0.2", "dst_ip": "10.0.0.8",
                "ip_proto": 6, "tcp_dst_port": 443,
                "path": [1, 4, 3], "last_seen": 9999999999,
            },
        }

    def test_ambiguous_endpoint_does_not_select_a_link(self):
        self.assertEqual(
            self.device_active_flow_links("attacker", "10.0.0.2"), set()
        )

    def test_explicit_attack_flow_selects_only_its_path(self):
        links = self.device_active_flow_links(
            "attacker", "10.0.0.2",
            {"src_ip": "10.0.0.2", "dst_ip": "10.0.0.8",
             "ip_proto": 6, "dst_port": 5000},
        )
        self.assertEqual(links, {(1, 2), (2, 3)})

    def test_shadow_pair_without_protocol_uses_exact_active_pair(self):
        links = self.device_active_flow_links(
            "attacker", "10.0.0.2",
            {"src_ip": "10.0.0.2", "dst_ip": "10.0.0.8"},
        )
        self.assertEqual(links, {(1, 2), (2, 3)})


class AvailabilityTests(unittest.TestCase):
    def test_missing_telemetry_is_not_counted_as_data_plane_failure(self):
        from availability_measurement import WholeSystemAvailability

        class Topology:
            blocked_devices = {}

            def get_topology_status(self):
                return {"topology_ready": True, "switch_count": 6, "link_count": 12}

            def get_links(self):
                return list(range(12))

            def get_host_status(self):
                return {str(i): {"status": "online"} for i in range(38)}

        class Monitor:
            def get_switches(self):
                return list(range(6))

            def _aggregate_load_balancer_stats(self):
                return {"services": {
                    name: {"status": "running", "active_failures": 0}
                    for name in ("dns", "http_api", "https", "ssh")
                }}

        snapshot = WholeSystemAvailability(logging.getLogger(__name__)).measure(
            Monitor(), Topology(), telemetry_store=None
        )
        self.assertEqual(snapshot["availability_percent"], 100.0)
        self.assertNotIn("iot_telemetry", snapshot["components"])


if __name__ == "__main__":
    unittest.main()
