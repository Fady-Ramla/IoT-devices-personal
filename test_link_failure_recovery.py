"""Mock tests for physical link isolation, rerouting hooks, and recovery."""
import ast
import logging
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "topology_monitor.py"
TREE = ast.parse(SOURCE.read_text(encoding="utf-8"))
TOPOLOGY = next(node for node in TREE.body
                if isinstance(node, ast.ClassDef)
                and node.name == "TopologyMonitor")


class FakeHub:
    """Capture delayed greenlet callbacks without sleeping in tests."""

    def __init__(self):
        self.scheduled = []
        self.killed = []

    def spawn_after(self, delay, callback, *args):
        timer = {"delay": delay, "callback": callback, "args": args}
        self.scheduled.append(timer)
        return timer

    def kill(self, timer):
        self.killed.append(timer)

    def fire_next(self):
        timer = self.scheduled.pop(0)
        return timer["callback"](*timer["args"])


HUB = FakeHub()


def method(name):
    node = next(item for item in TOPOLOGY.body
                if isinstance(item, ast.FunctionDef) and item.name == name)
    namespace = {
        "time": time,
        "hub": HUB,
        "LINK_AUTO_RECOVERY_SECONDS": 45.0,
    }
    exec(compile(ast.fix_missing_locations(ast.Module(
        body=[node], type_ignores=[])), str(SOURCE), "exec"), namespace)
    return namespace[name]


class LinkRecoveryHarness:
    isolate_link = method("isolate_link")
    _auto_restore_isolated_link = method("_auto_restore_isolated_link")
    restore_link = method("restore_link")

    def __init__(self):
        HUB.scheduled.clear()
        HUB.killed.clear()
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
        self.graph_rebuilds = 0
        self.forwarding_flushes = 0
        self.logger = logging.getLogger("test.link.failure.recovery")

    def _set_port_admin_down(self, dpid, port_no, down):
        self.port_changes.append((dpid, port_no, down))
        return True

    def _rebuild_operational_graph(self):
        self.graph_rebuilds += 1

    def _flush_forwarding_flows(self):
        self.forwarding_flushes += 1

    def _refresh_clff(self):
        pass

    def _record_topology_event(self, event):
        self.events.append(event)


class LinkFailureRecoveryTests(unittest.TestCase):
    def test_link_failure_is_physically_isolated_then_auto_recovers(self):
        harness = LinkRecoveryHarness()

        self.assertTrue(harness.isolate_link(1, 2, recovery_after=12))
        edge = (1, 2)
        self.assertIn(edge, harness.isolated_links)
        self.assertEqual(harness.port_changes, [(1, 12, True), (2, 21, True)])
        self.assertEqual(harness.events[-1]["event_type"], "link_isolation")
        self.assertEqual(harness.events[-1]["recovery_after"], 12.0)
        self.assertEqual(len(HUB.scheduled), 1)
        self.assertEqual(HUB.scheduled[0]["delay"], 12.0)
        self.assertEqual(harness.forwarding_flushes, 1)

        self.assertTrue(HUB.fire_next())
        self.assertNotIn(edge, harness.isolated_links)
        self.assertEqual(
            harness.port_changes,
            [(1, 12, True), (2, 21, True), (1, 12, False), (2, 21, False)],
        )
        self.assertEqual(harness.events[-1]["event_type"], "link_restore")
        self.assertTrue(harness.events[-1]["automatic"])
        self.assertEqual(harness.graph_rebuilds, 2)

    def test_recovery_after_zero_disables_timer_and_manual_restore_works(self):
        harness = LinkRecoveryHarness()
        self.assertTrue(harness.isolate_link(1, 2, recovery_after=0))
        self.assertEqual(HUB.scheduled, [])
        self.assertTrue(harness.restore_link(2, 1))
        self.assertNotIn((1, 2), harness.isolated_links)
        self.assertFalse(harness.events[-1]["automatic"])

    def test_unknown_link_cannot_be_isolated_or_restored(self):
        harness = LinkRecoveryHarness()
        self.assertFalse(harness.isolate_link(1, 3))
        self.assertFalse(harness.restore_link(1, 3))
        self.assertEqual(harness.port_changes, [])


if __name__ == "__main__":
    unittest.main()
