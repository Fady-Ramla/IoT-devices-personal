"""Regression test for BLOCK, link quarantine, reroute, and UNBLOCK."""

import ast
import logging
import unittest
from pathlib import Path
from types import SimpleNamespace


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "topology_monitor.py"
TREE = ast.parse(SOURCE.read_text(encoding="utf-8"))

TOPOLOGY = next(
    node for node in TREE.body
    if isinstance(node, ast.ClassDef)
    and node.name == "TopologyMonitor"
)


def extract_method(name):
    node = next(
        item for item in TOPOLOGY.body
        if isinstance(item, ast.FunctionDef)
        and item.name == name
    )
    namespace = {}
    exec(
        compile(
            ast.fix_missing_locations(
                ast.Module(body=[node], type_ignores=[])
            ),
            str(SOURCE),
            "exec",
        ),
        namespace,
    )
    return namespace[name]


class SimpleGraph:
    def __init__(self, edges=()):
        self.edges = {tuple(sorted(edge)) for edge in edges}

    def copy(self):
        return SimpleGraph(self.edges)

    def has_edge(self, src, dst):
        return tuple(sorted((src, dst))) in self.edges

    def remove_edge(self, src, dst):
        self.edges.remove(tuple(sorted((src, dst))))


class Harness:
    _device_active_flow_links = extract_method(
        "_device_active_flow_links"
    )
    _path_uses_failed_link = staticmethod(
        extract_method("_path_uses_failed_link")
    )
    _rebuild_operational_graph = extract_method(
        "_rebuild_operational_graph"
    )
    _quarantine_device_flow_links = extract_method(
        "_quarantine_device_flow_links"
    )
    _restore_device_flow_links = extract_method(
        "_restore_device_flow_links"
    )
    reroute_active_flows = extract_method("reroute_active_flows")

    def __init__(self):
        self.logger = logging.getLogger("security.block.recovery")

        self.active_flows = {
            "blocked-flow": {
                "src_mac": "iot-h6",
                "dst_mac": "server",
                "src_ip": "10.10.10.6",
                "dst_ip": "10.10.20.10",
                "path": [1, 2, 3],
                "vlan_id": 10,
            },
            "innocent-affected": {
                "src_mac": "iot-h7",
                "dst_mac": "server",
                "src_ip": "10.10.10.7",
                "dst_ip": "10.10.20.10",
                "path": [1, 2, 3],
                "vlan_id": 10,
            },
            "innocent-unaffected": {
                "src_mac": "iot-h8",
                "dst_mac": "server",
                "src_ip": "10.10.10.8",
                "dst_ip": "10.10.20.10",
                "path": [1, 4, 3],
                "vlan_id": 10,
            },
        }

        self.host_location = {
            "iot-h6": (1, 10),
            "iot-h7": (1, 11),
            "iot-h8": (1, 12),
            "server": (3, 20),
        }

        self.blocked_devices = {
            "iot-h6": {
                "mac": "iot-h6",
                "ip": "10.10.10.6",
                "enforcement_status": "executed",
            }
        }

        self.graph = SimpleGraph(
            [(1, 2), (2, 3), (1, 4), (4, 3), (1, 5), (5, 3)]
        )
        self.operational_graph = self.graph.copy()
        self.isolated_links = set()
        self.security_quarantined_links = {}
        self.security_original_flow_paths = {}
        self.installed_paths = []
        self.path_history = []

        self.path_engine = SimpleNamespace(
            network_state={},
            set_graph=self._set_graph,
            get_backup_path=lambda **kwargs: {
                "success": True,
                "path": [1, 5, 3],
            },
        )

    def _set_graph(self, graph):
        self.path_engine_graph = graph.copy()

    def is_device_blocked(self, mac):
        return mac in self.blocked_devices

    def _install_path(
        self, path, src_mac, dst_mac, vlan_id, dst_location=None
    ):
        self.installed_paths.append(
            (list(path), src_mac, dst_mac, vlan_id)
        )
        return True

    def _record_path_history(
        self, flow_id, flow, old_path, new_path, reason, *args, **kwargs
    ):
        self.path_history.append(
            (flow_id, list(old_path), list(new_path), reason)
        )


class SecurityBlockLinkRecoveryTests(unittest.TestCase):
    def test_block_quarantine_reroute_and_unblock_restore(self):
        harness = Harness()
        record = {}

        quarantined = harness._quarantine_device_flow_links(
            "iot-h6",
            record,
        )

        self.assertEqual(quarantined, {(1, 2), (2, 3)})
        self.assertEqual(
            record["security_quarantined_links"],
            [[1, 2], [2, 3]],
        )

        # The blocked host flow remains on its original path and blocked.
        self.assertEqual(
            harness.active_flows["blocked-flow"]["path"],
            [1, 2, 3],
        )

        # The innocent flow using the quarantined link is rerouted.
        self.assertEqual(
            harness.active_flows["innocent-affected"]["path"],
            [1, 5, 3],
        )

        # An innocent flow not using the quarantined link is unchanged.
        self.assertEqual(
            harness.active_flows["innocent-unaffected"]["path"],
            [1, 4, 3],
        )

        self.assertIn(
            "innocent-affected",
            harness.security_original_flow_paths,
        )

        # Simulate an explicit Security UNBLOCK.
        del harness.blocked_devices["iot-h6"]

        restored = harness._restore_device_flow_links(
            "iot-h6",
            record,
        )

        self.assertTrue(restored["success"])
        self.assertEqual(
            restored["restored"],
            ["innocent-affected"],
        )
        self.assertEqual(
            harness.active_flows["innocent-affected"]["path"],
            [1, 2, 3],
        )
        self.assertEqual(harness.security_quarantined_links, {})
        self.assertEqual(harness.security_original_flow_paths, {})
        self.assertEqual(
            harness.path_history[-1][3],
            "security_unblock_restore",
        )


if __name__ == "__main__":
    unittest.main()
