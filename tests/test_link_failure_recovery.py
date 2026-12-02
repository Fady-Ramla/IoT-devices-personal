"""Mock tests for manual link isolation and recovery."""
import ast
import logging
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "topology_monitor.py"
TREE = ast.parse(SOURCE.read_text(encoding="utf-8"))
TOPOLOGY = next(node for node in TREE.body
                if isinstance(node, ast.ClassDef)
                and node.name == "TopologyMonitor")


def method(name):
    node = next(item for item in TOPOLOGY.body
                if isinstance(item, ast.FunctionDef) and item.name == name)
    namespace = {"time": __import__("time")}
    exec(compile(ast.fix_missing_locations(ast.Module(
        body=[node], type_ignores=[])), str(SOURCE), "exec"), namespace)
    return namespace[name]


class LinkRecoveryHarness:
    isolate_link = method("isolate_link")
    restore_link = method("restore_link")

    def __init__(self):
        self.edges = {(1, 2)}
        self.link_to_port = {(1, 2): (12, 21)}
        self.datapaths = {1: object(), 2: object()}
        self.port_hw_addr = {(1, 12): "aa", (2, 21): "bb"}
        self.isolated_links = set()
        self.isolated_link_ports = {}
        self.isolated_link_recovery_timers = {}
        self.operational_graph = object()
        self.port_changes = []
        self.events = []
        self.logger = logging.getLogger("test.link.failure.recovery")

    def _set_port_admin_down(self, dpid, port_no, down):
        self.port_changes.append((dpid, port_no, down))
        return True

    def _rebuild_operational_graph(self):
        pass

    def _flush_forwarding_flows(self):
        pass

    def _refresh_clff(self):
        pass

    def _record_topology_event(self, event):
        self.events.append(event)


class LinkFailureRecoveryTests(unittest.TestCase):
    def test_link_isolation_requires_explicit_manual_restore(self):
        harness = LinkRecoveryHarness()
        self.assertTrue(harness.isolate_link(1, 2, recovery_after=0))
        edge = (1, 2)
        self.assertIn(edge, harness.isolated_links)
        self.assertEqual(harness.port_changes, [(1, 12, True), (2, 21, True)])
        self.assertEqual(harness.events[-1]["event_type"], "link_isolation")

        self.assertTrue(harness.restore_link(2, 1))
        self.assertNotIn(edge, harness.isolated_links)
        self.assertEqual(harness.port_changes[-2:], [(1, 12, False), (2, 21, False)])
        self.assertEqual(harness.events[-1]["event_type"], "link_restore")

    def test_unknown_link_cannot_be_isolated_or_restored(self):
        harness = LinkRecoveryHarness()
        self.assertFalse(harness.isolate_link(1, 3))
        self.assertFalse(harness.restore_link(1, 3))
        self.assertEqual(harness.port_changes, [])


if __name__ == "__main__":
    unittest.main()
