"""Mock tests for link isolation, flow rerouting, and timed link recovery."""
import ast
import logging
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / "topology_monitor.py"
TREE = ast.parse(SOURCE.read_text(encoding="utf-8"))
TOPOLOGY = next(node for node in TREE.body
                if isinstance(node, ast.ClassDef)
                and node.name == "TopologyMonitor")


def method(name):
    node = next(item for item in TOPOLOGY.body
                if isinstance(item, ast.FunctionDef) and item.name == name)
    namespace = {
        "LINK_AUTO_RECOVERY_SECONDS": 30.0,
        "time": __import__("time"),
    }
    exec(compile(ast.fix_missing_locations(ast.Module(
        body=[node], type_ignores=[])), str(SOURCE), "exec"), namespace)
    return namespace[name]


class FakeTimer:
    def __init__(self, fn, args):
        self.fn = fn
        self.args = args
        self.cancelled = False

    def fire(self):
        if not self.cancelled:
            return self.fn(*self.args)


class FakeHub:
    def __init__(self):
        self.timers = []

    def spawn_after(self, delay, fn, *args):
        timer = FakeTimer(fn, args)
        timer.delay = delay
        self.timers.append(timer)
        return timer

    @staticmethod
    def kill(timer):
        timer.cancelled = True


class LinkRecoveryHarness:
    isolate_link = method("isolate_link")
    restore_link = method("restore_link")
    _auto_restore_isolated_link = method("_auto_restore_isolated_link")

    def __init__(self):
        self.edges = {(1, 2)}
        self.link_to_port = {(1, 2): (12, 21)}
        self.datapaths = {1: object(), 2: object()}
        self.port_hw_addr = {(1, 12): "aa", (2, 21): "bb"}
        self.isolated_links = set()
        self.isolated_link_ports = {}
        self.isolated_link_recovery_timers = {}
        self.operational_graph = object()
        self.hub = FakeHub()
        for method_name in ("isolate_link", "restore_link",
                            "_auto_restore_isolated_link"):
            getattr(self, method_name).__func__.__globals__["hub"] = self.hub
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
    def test_isolation_auto_recovers_after_configured_delay(self):
        harness = LinkRecoveryHarness()
        self.assertTrue(harness.isolate_link(1, 2))
        edge = (1, 2)
        self.assertIn(edge, harness.isolated_links)
        self.assertEqual(harness.port_changes, [(1, 12, True), (2, 21, True)])
        timer = harness.isolated_link_recovery_timers[edge]
        self.assertEqual(timer.delay, 30.0)

        self.assertTrue(timer.fire())
        self.assertNotIn(edge, harness.isolated_links)
        self.assertNotIn(edge, harness.isolated_link_recovery_timers)
        self.assertEqual(harness.port_changes[-2:], [(1, 12, False), (2, 21, False)])
        self.assertEqual(harness.events[-1]["event_type"], "link_restore")
        self.assertTrue(harness.events[-1]["automatic"])

    def test_manual_restore_cancels_pending_auto_recovery(self):
        harness = LinkRecoveryHarness()
        self.assertTrue(harness.isolate_link(1, 2, recovery_after=5))
        timer = harness.isolated_link_recovery_timers[(1, 2)]
        self.assertTrue(harness.restore_link(2, 1))
        self.assertTrue(timer.cancelled)
        self.assertNotIn((1, 2), harness.isolated_links)
        self.assertFalse(timer.fire())

    def test_zero_delay_leaves_link_isolated_until_explicit_restore(self):
        harness = LinkRecoveryHarness()
        self.assertTrue(harness.isolate_link(1, 2, recovery_after=0))
        self.assertEqual(harness.hub.timers, [])
        self.assertIn((1, 2), harness.isolated_links)
        self.assertTrue(harness.restore_link(1, 2))


if __name__ == "__main__":
    unittest.main()
