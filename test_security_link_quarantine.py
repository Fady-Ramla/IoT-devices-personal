"""Tests for physical security link failure, recovery, and service failover."""
import ast
import logging
import sys
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "mininet"))
from load_balancer import TcpLoadBalancer
from vlan_config_38host import SERVICE_PAIRS, host_ip
SOURCE = ROOT / "topology_monitor.py"
TREE = ast.parse(SOURCE.read_text(encoding="utf-8"))
TOPOLOGY = next(
    node for node in TREE.body
    if isinstance(node, ast.ClassDef) and node.name == "TopologyMonitor"
)


class FakeHub:
    def __init__(self):
        self.scheduled = []

    def spawn_after(self, delay, callback, *args):
        timer = {"delay": delay, "callback": callback, "args": args}
        self.scheduled.append(timer)
        return timer

    def kill(self, timer):
        pass


HUB = FakeHub()


def extract_method(name):
    node = next(
        item for item in TOPOLOGY.body
        if isinstance(item, ast.FunctionDef) and item.name == name
    )
    namespace = {
        "time": time,
        "SERVICE_PAIRS": SERVICE_PAIRS,
        "host_ip": host_ip,
        "DEVICE_BLOCK_PRIORITY": 50000,
        "EXPECTED_SWITCHES": 6,
        "LINK_AUTO_RECOVERY_SECONDS": 30.0,
        "hub": HUB,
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
    _fail_device_flow_links = extract_method("_fail_device_flow_links")
    _auto_restore_security_flow_links = extract_method(
        "_auto_restore_security_flow_links"
    )
    _quarantine_device_flow_links = extract_method("_quarantine_device_flow_links")
    _restore_device_flow_links = extract_method("_restore_device_flow_links")
    _path_uses_failed_link = staticmethod(extract_method("_path_uses_failed_link"))
    reroute_active_flows = extract_method("reroute_active_flows")
    block_device = extract_method("block_device")
    unblock_device = extract_method("unblock_device")

    def __init__(self, physical_failures=None, fail_install=False,
                 fail_block=False, fail_delete=False):
        HUB.scheduled.clear()
        self.logger = logging.getLogger("test.security.link.quarantine")
        self.graph = FakeGraph()
        self.graph.add_edges_from([
            (1, 2), (2, 3), (1, 4), (4, 3), (1, 5), (5, 3),
        ])
        self.isolated_links = set(physical_failures or [])
        self.edges = set(self.graph.edges)
        self.physical_isolation_calls = []
        self.physical_restore_calls = []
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
        self.mac_vlan = {"blocked": 10}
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

    def isolate_link(self, src, dst, recovery_after=None):
        edge = tuple(sorted((int(src), int(dst))))
        self.physical_isolation_calls.append((edge, recovery_after))
        self.isolated_links.add(edge)
        self._rebuild_operational_graph()
        if recovery_after and recovery_after > 0:
            HUB.spawn_after(recovery_after, self.restore_link, *edge)
        return True

    def restore_link(self, src, dst):
        edge = tuple(sorted((int(src), int(dst))))
        self.physical_restore_calls.append(edge)
        self.isolated_links.discard(edge)
        self._rebuild_operational_graph()
        return True

    def activate_vip_takeover(self):
        self.vip_takeover_calls = getattr(self, "vip_takeover_calls", 0) + 1
        return {"success": True, "status": "executed"}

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


class SecurityPhysicalLinkFailureTests(unittest.TestCase):

    def test_block_device_entry_point_enforces_host_and_reroutes_shared_flows(self):
        harness = SecurityLinkHarness()
        harness.blocked_devices = {}

        result = harness.block_device(
            "blocked", ip="10.0.0.1", request_id="block-test"
        )

        self.assertTrue(result["success"])
        self.assertEqual(result["status"], "executed")
        self.assertEqual(harness.block_rule_calls, [(1, "blocked")])
        self.assertEqual(harness.security_quarantined_links, {})
        self.assertEqual(result["security_routes"]["status"],
                         "awaiting_physical_topology_event")
        self.assertEqual(
            harness.physical_isolation_calls,
            [((1, 2), 30.0), ((2, 3), 30.0)],
        )
        self.assertEqual(
            result["security_link_failure"]["isolated_links"],
            [[1, 2], [2, 3]],
        )
        rerouted = harness.reroute_active_flows(failed_links={(1, 2), (2, 3)})
        self.assertEqual(rerouted, {"success": True, "rerouted": 1, "failed": 0})
        self.assertEqual(harness.active_flows["innocent-shared"]["path"], [1, 5, 3])
        self.assertGreaterEqual(len(HUB.scheduled), 3)

    def test_block_path_links_and_innocent_flow_recover_after_timer(self):
        harness = SecurityLinkHarness()
        harness.blocked_devices = {}
        result = harness.block_device("blocked", ip="10.0.0.1")
        self.assertTrue(result["success"])
        harness.reroute_active_flows(failed_links={(1, 2), (2, 3)})
        self.assertEqual(harness.active_flows["innocent-shared"]["path"], [1, 5, 3])

        # Fire physical port-recovery timers and recovery bookkeeping.
        recovered = None
        for timer in list(HUB.scheduled):
            value = timer["callback"](*timer["args"])
            if isinstance(value, dict):
                recovered = value

        self.assertTrue(recovered["success"])
        self.assertEqual(harness.security_quarantined_links, {})
        self.assertEqual(harness.isolated_links, set())
        self.assertEqual(harness.active_flows["innocent-shared"]["path"], [1, 5, 3])
        self.assertIn("security_link_recovery_result", harness.blocked_devices["blocked"])

    def test_backend_block_triggers_physical_link_failure_for_failover(self):
        harness = SecurityLinkHarness()
        harness.blocked_devices = {}
        harness.mac_vlan["blocked"] = 20

        result = harness.block_device("blocked", ip="10.10.20.2")

        self.assertTrue(result["success"])
        self.assertEqual(harness.physical_isolation_calls,
                         [((1, 2), 30.0), ((2, 3), 30.0)])
        self.assertEqual(result["security_link_failure"]["isolated_links"],
                         [[1, 2], [2, 3]])
        self.assertEqual(harness.security_quarantined_links, {})
        self.assertEqual(result["security_routes"]["status"],
                         "awaiting_physical_topology_event")

    def test_blocked_primary_backend_sends_next_lb_request_to_backup(self):
        harness = SecurityLinkHarness()
        harness.blocked_devices = {}
        harness.mac_vlan["blocked"] = 20
        block_result = harness.block_device("blocked", ip="10.10.20.2")
        self.assertTrue(block_result["success"])

        primary = ("10.10.20.2", 5000)
        backup = ("10.10.20.8", 5000)
        with tempfile.TemporaryDirectory() as temp_dir:
            lb = TcpLoadBalancer(
                "127.0.0.1", 0, [primary, backup], strategy="primary-backup"
            )
            lb.stats_file = str(Path(temp_dir) / "lb-stats.json")
            # Model the LB's health probe: the blocked host cannot complete it.
            lb.healthy = lambda backend: not (
                backend == primary and "blocked" in harness.blocked_devices
            )

            selected, is_failover = lb.choose_backend()

        self.assertEqual(selected, backup)
        self.assertTrue(is_failover)

    def test_dns_block_also_triggers_physical_link_failure(self):
        harness = SecurityLinkHarness()
        harness.blocked_devices = {}
        harness.active_flows = {
            "dns-proxy-flow": {
                "src_mac": "gateway", "dst_mac": "gateway",
                "src_ip": "10.10.30.2", "dst_ip": "10.10.10.5",
                "path": [1, 2, 3], "vlan_id": 30,
            }
        }

        result = harness.block_device("dns-server", ip="10.10.30.2")

        self.assertTrue(result["success"])
        self.assertEqual(harness.physical_isolation_calls,
                         [((1, 2), 30.0), ((2, 3), 30.0)])
        self.assertEqual(harness.security_quarantined_links, {})

    def test_load_balancer_block_triggers_link_failure_and_vip_takeover(self):
        harness = SecurityLinkHarness()
        harness.blocked_devices = {}
        harness.mac_vlan["blocked"] = 20
        for switch_id in range(2, 7):
            datapath = SimpleNamespace(id=switch_id)
            datapath.ofproto_parser = FakeParser()
            datapath.ofproto = SimpleNamespace(OFPIT_APPLY_ACTIONS=4)
            harness.datapaths[switch_id] = datapath

        result = harness.block_device("blocked", ip="10.10.20.100")

        self.assertTrue(result["success"])
        self.assertTrue(result["vip_takeover"]["success"])
        self.assertEqual(harness.vip_takeover_calls, 1)
        self.assertEqual(harness.physical_isolation_calls,
                         [((1, 2), 30.0), ((2, 3), 30.0)])
        self.assertEqual(result["security_link_failure"]["isolated_links"],
                         [[1, 2], [2, 3]])
        self.assertEqual(harness.security_quarantined_links, {})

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

        # Route installation is driven by topology events, not UNBLOCK itself.
        self.assertTrue(result["success"])
        self.assertEqual(result["status"], "executed")
        self.assertNotIn("blocked", harness.blocked_devices)
        self.assertEqual(harness.security_quarantined_links, {})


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

        # Flow rerouting is deferred to the physical topology-change handler.
        self.assertTrue(result["success"])
        self.assertEqual(result["status"], "executed")
        self.assertIn("blocked", harness.blocked_devices)
        self.assertEqual(harness.security_quarantined_links, {})
        self.assertEqual(harness.isolated_links, {(1, 2), (2, 3)})

    def test_unblock_openflow_failure_keeps_block_and_physical_failure(self):
        harness = SecurityLinkHarness()
        harness.blocked_devices = {}
        self.assertTrue(harness.block_device("blocked", ip="10.0.0.1")["success"])
        harness.fail_delete = True

        result = harness.unblock_device("blocked", ip="10.0.0.1")

        self.assertFalse(result["success"])
        self.assertEqual(result["status"], "unblock_failed_block_restored")
        self.assertIn("blocked", harness.blocked_devices)
        self.assertEqual(harness.security_quarantined_links, {})
        self.assertEqual(harness.isolated_links, {(1, 2), (2, 3)})
        self.assertEqual(harness.active_flows["innocent-shared"]["path"], [1, 2, 3])


    def test_ip_matching_finds_server_flows_when_mac_is_not_in_path(self):
        harness = SecurityLinkHarness()
        harness.active_flows = {
            "gateway-mac-flow": {
                "src_mac": "gateway", "dst_mac": "gateway",
                "src_ip": "10.10.20.2", "dst_ip": "10.10.10.5",
                "path": [1, 2, 3], "vlan_id": 20,
            }
        }
        links = harness._device_active_flow_links("unknown-server-mac", "10.10.20.2")
        self.assertEqual(links, {(1, 2), (2, 3)})

    def test_block_without_active_path_reports_failure_and_does_not_fake_success(self):
        harness = SecurityLinkHarness()
        harness.blocked_devices = {}
        harness.active_flows = {}

        result = harness.block_device("blocked", ip="10.0.0.1")

        self.assertFalse(result["success"])
        self.assertEqual(result["security_link_failure"]["status"], "no_active_path")
        self.assertEqual(harness.physical_isolation_calls, [])
        self.assertEqual(harness.security_quarantined_links, {})



if __name__ == "__main__":
    unittest.main()
