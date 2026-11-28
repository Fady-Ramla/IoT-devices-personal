"""Tests for reversible security-triggered logical link quarantine."""
import ast
import logging
import time
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / "topology_monitor.py"
TREE = ast.parse(SOURCE.read_text(encoding="utf-8"))
TOPOLOGY = next(
    node for node in TREE.body
    if isinstance(node, ast.ClassDef) and node.name == "TopologyMonitor"
)


def extract_method(name):
    node = next(
        item for item in TOPOLOGY.body
        if isinstance(item, ast.FunctionDef) and item.name == name
    )
    namespace = {
        "time": time,
        "DEVICE_BLOCK_PRIORITY": 50000,
        "EXPECTED_SWITCHES": 6,
    }
    exec(
        compile(ast.fix_missing_locations(ast.Module(
            body=[node], type_ignores=[]
        )), str(SOURCE), "exec"),
        namespace,
    )
    return namespace[name]


class FakeGraph:
    def __init__(self):
        self.edges = set()

    def add_edges_from(self, edges):
        self.edges.update(tuple(sorted(edge)) for edge in edges)

    def copy(self):
        graph = FakeGraph()
        graph.edges = set(self.edges)
        return graph

    def has_edge(self, left, right):
        return tuple(sorted((left, right))) in self.edges

    def remove_edge(self, left, right):
        self.edges.discard(tuple(sorted((left, right))))


class FakeParser:
    def OFPMatch(self, **fields):
        return fields

    def OFPFlowMod(self, **fields):
        return SimpleNamespace(**fields)

    def OFPInstructionActions(self, instruction, actions):
        return {"type": instruction, "actions": list(actions)}


class SecurityLinkHarness:
    _rebuild_operational_graph = extract_method("_rebuild_operational_graph")
    _device_active_flow_links = extract_method("_device_active_flow_links")
    _quarantine_device_flow_links = extract_method("_quarantine_device_flow_links")
    _restore_device_flow_links = extract_method("_restore_device_flow_links")
    _path_uses_failed_link = staticmethod(extract_method("_path_uses_failed_link"))
    reroute_active_flows = extract_method("reroute_active_flows")
    block_device = extract_method("block_device")
    unblock_device = extract_method("unblock_device")

    def __init__(self, physical_failures=None, fail_install=False,
                 fail_block=False, fail_delete=False):
        self.logger = logging.getLogger("test.security.link.quarantine")
        self.graph = FakeGraph()
        self.graph.add_edges_from([
            (1, 2), (2, 3), (1, 4), (4, 3), (1, 5), (5, 3),
        ])
        self.isolated_links = set(physical_failures or [])
        self.security_quarantined_links = {}
        self.security_original_flow_paths = {}
        self.operational_graph = self.graph.copy()
        self.path_engine = SimpleNamespace(
            network_state={},
            set_graph=lambda graph: setattr(self, "operational_graph", graph.copy()),
            get_backup_path=lambda **kwargs: {
                "success": True,
                "path": [1, 5, 3],
            },
        )
        self.active_flows = {
            "blocked-host-flow": {
                "src_mac": "blocked", "dst_mac": "service",
                "src_ip": "10.0.0.1", "dst_ip": "10.0.0.3",
                "path": [1, 2, 3], "vlan_id": 10,
            },
            "innocent-shared": {
                "src_mac": "innocent", "dst_mac": "service",
                "src_ip": "10.0.0.2", "dst_ip": "10.0.0.3",
                "path": [1, 2, 3], "vlan_id": 10,
            },
            "innocent-unaffected": {
                "src_mac": "other", "dst_mac": "other-dst",
                "src_ip": "10.0.0.4", "dst_ip": "10.0.0.5",
                "path": [1, 4, 3], "vlan_id": 10,
            },
        }
        self.host_location = {
            "blocked": (1, 1), "innocent": (1, 2),
            "other": (1, 3), "service": (3, 1), "other-dst": (3, 2),
        }
        self.blocked_devices = {"blocked": {"enforcement_status": "executed"}}
        self.install_calls = []
        self.fail_install = fail_install
        self.fail_block = fail_block
        self.fail_delete = fail_delete
        self.path_history = []
        self.vlan_port_map = {}
        self.datapaths = {1: SimpleNamespace(id=1)}
        self.block_rule_calls = []
        self.unblock_rule_calls = []
        datapath = self.datapaths[1]
        datapath.ofproto_parser = FakeParser()
        datapath.ofproto = SimpleNamespace(
            OFPIT_APPLY_ACTIONS=4, OFPFC_ADD=0,
            OFPFC_DELETE_STRICT=4, OFPP_ANY=0xFFFFFFFC,
            OFPG_ANY=0xFFFFFFFC,
        )
        self.openflow_batches = []

    def is_device_blocked(self, mac):
        return mac in self.blocked_devices

    def _install_path(self, path, src_mac, dst_mac, vlan_id, dst_location=None):
        self.install_calls.append((list(path), src_mac, dst_mac, vlan_id))
        return not self.fail_install

    def normalize_device_mac(self, mac):
        return str(mac).strip().lower()

    def _install_device_block_rule(self, datapath, mac):
        self.block_rule_calls.append((datapath.id, mac))

    def _delete_device_block_rule(self, datapath, mac):
        self.unblock_rule_calls.append((datapath.id, mac))

    def _send_security_flow_batch(self, datapath, messages):
        messages = list(messages)
        self.openflow_batches.append((datapath.id, messages))
        deleting = bool(messages and getattr(messages[0], "command", 0) == 4)
        if deleting:
            self.unblock_rule_calls.append((datapath.id, "blocked"))
        elif messages:
            match = messages[0].match
            self.block_rule_calls.append((datapath.id, match["eth_src"]))
        success = not ((deleting and self.fail_delete) or
                       (not deleting and self.fail_block))
        return {
            "success": success,
            "status": "confirmed" if success else "openflow_error",
        }

    def _record_path_history(self, flow_id, flow, old_path, new_path, reason):
        self.path_history.append((flow_id, list(old_path), list(new_path), reason))


class SecurityLinkQuarantineTests(unittest.TestCase):
    def test_block_quarantines_all_host_flow_links_and_reroutes_innocent_shared_flow(self):
        harness = SecurityLinkHarness()
        record = {}

        links = harness._quarantine_device_flow_links("blocked", record)

        self.assertEqual(links, {(1, 2), (2, 3)})
        self.assertEqual(set(harness.security_quarantined_links), links)
        self.assertFalse(harness.operational_graph.has_edge(1, 2))
        self.assertFalse(harness.operational_graph.has_edge(2, 3))
        self.assertEqual(harness.active_flows["blocked-host-flow"]["path"], [1, 2, 3])
        self.assertEqual(harness.active_flows["innocent-shared"]["path"], [1, 5, 3])
        self.assertEqual(harness.active_flows["innocent-unaffected"]["path"], [1, 4, 3])
        self.assertEqual(record["security_reroute_result"], {
            "success": True, "rerouted": 1, "failed": 0,
        })

    def test_block_device_entry_point_enforces_host_and_reroutes_shared_flows(self):
        harness = SecurityLinkHarness()
        harness.blocked_devices = {}

        result = harness.block_device(
            "blocked", ip="10.0.0.1", request_id="block-test"
        )

        self.assertTrue(result["success"])
        self.assertEqual(result["status"], "executed")
        self.assertEqual(harness.block_rule_calls, [(1, "blocked")])
        self.assertEqual(harness.active_flows["innocent-shared"]["path"], [1, 5, 3])
        self.assertEqual(set(harness.security_quarantined_links), {(1, 2), (2, 3)})

    def test_unblock_device_entry_point_removes_block_and_restores_original_route(self):
        harness = SecurityLinkHarness()
        harness.blocked_devices = {}
        blocked = harness.block_device("blocked", ip="10.0.0.1")
        self.assertTrue(blocked["success"])

        result = harness.unblock_device("blocked", ip="10.0.0.1")

        self.assertTrue(result["success"])
        self.assertNotIn("blocked", harness.blocked_devices)
        self.assertEqual(harness.unblock_rule_calls, [(1, "blocked")])
        self.assertEqual(harness.active_flows["innocent-shared"]["path"], [1, 2, 3])
        self.assertEqual(harness.security_quarantined_links, {})

    def test_unblock_reports_partial_failure_when_route_restore_fails(self):
        harness = SecurityLinkHarness()
        harness.blocked_devices = {}
        blocked = harness.block_device("blocked", ip="10.0.0.1")
        self.assertTrue(blocked["success"])
        harness.fail_install = True

        result = harness.unblock_device("blocked", ip="10.0.0.1")

        self.assertFalse(result["success"])
        self.assertEqual(result["status"], "partial_failure")
        self.assertFalse(result["security_routes"]["success"])
        self.assertEqual(result["security_routes"]["failed"], ["innocent-shared"])
        self.assertNotIn("blocked", harness.blocked_devices)
        self.assertEqual(harness.security_quarantined_links, {})

    def test_unblock_restores_links_and_original_innocent_flow_path(self):
        harness = SecurityLinkHarness()
        record = {}
        harness._quarantine_device_flow_links("blocked", record)

        harness.blocked_devices.pop("blocked")
        result = harness._restore_device_flow_links("blocked", record)

        self.assertEqual(result["restored"], ["innocent-shared"])
        self.assertTrue(result["success"])
        self.assertTrue(harness.operational_graph.has_edge(1, 2))
        self.assertTrue(harness.operational_graph.has_edge(2, 3))
        self.assertEqual(harness.active_flows["innocent-shared"]["path"], [1, 2, 3])
        self.assertEqual(harness.active_flows["innocent-unaffected"]["path"], [1, 4, 3])
        self.assertEqual(harness.security_original_flow_paths, {})

    def test_block_openflow_failure_does_not_quarantine_or_reroute(self):
        harness = SecurityLinkHarness(fail_block=True)
        harness.blocked_devices = {}

        result = harness.block_device("blocked", ip="10.0.0.1")

        self.assertFalse(result["success"])
        self.assertEqual(harness.security_quarantined_links, {})
        self.assertEqual(harness.install_calls, [])

    def test_block_reports_partial_if_innocent_flow_cannot_be_rerouted(self):
        harness = SecurityLinkHarness(fail_install=True)
        harness.blocked_devices = {}

        result = harness.block_device("blocked", ip="10.0.0.1")

        self.assertFalse(result["success"])
        self.assertEqual(result["status"], "partial_failure")
        self.assertIn("blocked", harness.blocked_devices)
        self.assertEqual(set(harness.security_quarantined_links), {(1, 2), (2, 3)})
        self.assertEqual(result["security_routes"]["failed"], 1)

    def test_unblock_openflow_failure_keeps_block_and_quarantine(self):
        harness = SecurityLinkHarness()
        harness.blocked_devices = {}
        self.assertTrue(harness.block_device("blocked", ip="10.0.0.1")["success"])
        harness.fail_delete = True

        result = harness.unblock_device("blocked", ip="10.0.0.1")

        self.assertFalse(result["success"])
        self.assertEqual(result["status"], "unblock_failed_block_restored")
        self.assertIn("blocked", harness.blocked_devices)
        self.assertEqual(set(harness.security_quarantined_links), {(1, 2), (2, 3)})
        self.assertEqual(harness.active_flows["innocent-shared"]["path"], [1, 5, 3])

    def test_unblock_does_not_restore_a_physically_failed_link(self):
        harness = SecurityLinkHarness(physical_failures={(1, 2)})
        record = {}
        harness._quarantine_device_flow_links("blocked", record)

        harness.blocked_devices.pop("blocked")
        result = harness._restore_device_flow_links("blocked", record)

        self.assertTrue(result["success"])
        self.assertIn((1, 2), harness.isolated_links)
        self.assertFalse(harness.operational_graph.has_edge(1, 2))
        self.assertEqual(harness.active_flows["innocent-shared"]["path"], [1, 5, 3])
        self.assertEqual(harness.security_quarantined_links, {})

    def test_no_active_host_flow_does_not_quarantine_any_link(self):
        harness = SecurityLinkHarness()
        harness.active_flows = {}
        record = {}

        links = harness._quarantine_device_flow_links("blocked", record)

        self.assertEqual(links, set())
        self.assertEqual(harness.security_quarantined_links, {})
        self.assertEqual(record["security_reroute_result"]["rerouted"], 0)


if __name__ == "__main__":
    unittest.main()
