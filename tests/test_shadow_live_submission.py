import ast
import logging
import os
from pathlib import Path
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import uuid


ROOT = Path(__file__).resolve().parents[1]
TREE = ast.parse((ROOT / "traffic_monitor_merged.py").read_text(encoding="utf-8"))
traffic_class = next(
    node for node in TREE.body
    if isinstance(node, ast.ClassDef) and node.name == "TrafficMonitorMerged"
)
flow_method = next(
    node for node in traffic_class.body
    if isinstance(node, ast.FunctionDef)
    and node.name == "_process_flow_stats_locked"
)
namespace = {
    "TABLE_MISS_PRIORITY": 0,
    "os": os,
    "submit_flow_live": None,
    "time": time,
    "uuid": uuid,
}
exec(
    compile(
        ast.fix_missing_locations(ast.Module(body=[flow_method], type_ignores=[])),
        str(ROOT / "traffic_monitor_merged.py"),
        "exec",
    ),
    namespace,
)


class FlowStatsHarness:
    _process_flow_stats_locked = namespace["_process_flow_stats_locked"]

    def __init__(self):
        self.flow_baselines = {}
        self.flow_last_seen = {}
        self.mac_to_ip = {}
        self.logger = logging.getLogger("test.shadow.flow_submission")
        self._write_flow_feature_locked = Mock(return_value=True)
        self._get_topology_monitor = Mock()


def make_stat(packets, byte_count):
    return SimpleNamespace(
        priority=10,
        match={
            "eth_src": "00:00:00:00:00:05",
            "eth_dst": "00:00:00:00:00:06",
            "ipv4_src": "10.10.20.5",
            "ipv4_dst": "10.10.20.6",
            "ip_proto": 6,
            "tcp_src": 49152,
            "tcp_dst": 5000,
        },
        packet_count=packets,
        byte_count=byte_count,
        duration_sec=5,
        duration_nsec=0,
    )


class TestShadowLiveSubmission(unittest.TestCase):
    def test_shadow_only_flowstats_submit_counter_delta_without_dataset_csv(self):
        monitor = FlowStatsHarness()
        sender = Mock(return_value=True)
        namespace["submit_flow_live"] = sender
        run = {
            "run_id": "8b7e8542-7336-4d72-885f-57c4d38b3a66",
            "generation": 0,
            "shadow_live_only": True,
        }
        datapath = SimpleNamespace(id=3)

        with patch("time.time", side_effect=[100.0, 102.0]):
            monitor._process_flow_stats_locked(datapath, [make_stat(10, 1000)], run)
            sender.assert_not_called()
            monitor._process_flow_stats_locked(datapath, [make_stat(13, 1300)], run)

        sender.assert_called_once()
        payload = sender.call_args.args[0]
        assert payload["src_ip"] == "10.10.20.5"
        assert payload["dst_ip"] == "10.10.20.6"
        assert payload["protocol"] == "tcp"
        assert payload["dst_port"] == 5000
        assert payload["packet_count"] == 3
        assert payload["byte_count"] == 300
        assert payload["switch_dpid"] == 3
        assert payload["run_id"] == run["run_id"]
        assert monitor._write_flow_feature_locked.call_count == 0
        monitor._get_topology_monitor.assert_called_once()

    def test_unknown_transport_protocol_is_not_submitted(self):
        monitor = FlowStatsHarness()
        sender = Mock(return_value=True)
        namespace["submit_flow_live"] = sender
        run = {
            "run_id": "8b7e8542-7336-4d72-885f-57c4d38b3a66",
            "generation": 0,
            "shadow_live_only": True,
        }
        datapath = SimpleNamespace(id=3)
        unsupported = make_stat(13, 1300)
        unsupported.match = dict(unsupported.match, ip_proto=99)

        with patch("time.time", side_effect=[100.0, 102.0]):
            monitor._process_flow_stats_locked(datapath, [unsupported], run)
            unsupported_later = make_stat(15, 1500)
            unsupported_later.match = dict(unsupported_later.match, ip_proto=99)
            monitor._process_flow_stats_locked(datapath, [unsupported_later], run)

        sender.assert_not_called()
