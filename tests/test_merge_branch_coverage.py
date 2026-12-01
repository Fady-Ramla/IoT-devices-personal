"""Static regression coverage for the API-latest + IoT integration merge.

This test deliberately covers source-tree retention and operation presence. It is
not a substitute for Mininet/Ryu runtime validation on the VM.
"""
from __future__ import annotations

import ast
import csv
import hashlib
import json
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REDACTED_SOURCE_PATH = "New_Datasets/experiments/app_v2_auth.env"
EXPECTED_COMPAT_HASHES = {
    "api/network_api_api_runtime_legacy.py": "351502c0c6216bf3d9f9b959075e9f9d021b1f74b89dc8450e0e55e81a1a89a8",
    "New_Datasets/scripts/build_dataset_iot_canonical.py": "bf15b32cd0aa42613c194ce0278c681ddb35686e6f693a6cd1e6a7a09218a2b1",
    "New_Datasets/scripts/train_models_iot_run_grouped.py": "3e5ece339a4ad81ce1bf3af1f74a11a241720c768853b38b424c63aa6ce8df9a",
    "mininet/vlan_config_iot_legacy.py": "14149c71e50242552ea8c05f537fb55ab548dadae0363e31a5f263fc23353ee1",
}


def git(*args: str) -> str:
    return subprocess.check_output(["git", *args], cwd=ROOT, text=True).strip()


def merge_parents() -> tuple[str, str]:
    head_line = git("rev-list", "--parents", "-n", "1", "HEAD").split()
    if len(head_line) >= 3:
        return head_line[1], head_line[2]
    merge_head = Path(git("rev-parse", "--git-path", "MERGE_HEAD"))
    if not merge_head.is_absolute():
        merge_head = ROOT / merge_head
    if len(head_line) == 2 and merge_head.exists():
        return head_line[0], merge_head.read_text(encoding="utf-8").strip().splitlines()[0]
    raise AssertionError("expected an in-progress unrelated-history merge or a two-parent merge commit")


def route_table(relative_path: str) -> dict[str, set[str]]:
    source = (ROOT / relative_path).read_text(encoding="utf-8")
    tree = ast.parse(source, filename=relative_path)
    routes: dict[str, set[str]] = {}
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for decorator in node.decorator_list:
            if not isinstance(decorator, ast.Call):
                continue
            func = decorator.func
            if not isinstance(func, ast.Name) or func.id != "route" or len(decorator.args) < 2:
                continue
            path_node = decorator.args[1]
            if not isinstance(path_node, ast.Constant) or not isinstance(path_node.value, str):
                continue
            methods: set[str] = set()
            for keyword in decorator.keywords:
                if keyword.arg == "methods":
                    try:
                        methods = set(ast.literal_eval(keyword.value))
                    except (ValueError, TypeError):
                        pass
            routes.setdefault(path_node.value, set()).update(methods)
    return routes


class MergeBranchCoverageTests(unittest.TestCase):
    def test_merge_commit_or_pending_merge_has_both_original_tips(self) -> None:
        api_parent, iot_parent = merge_parents()
        self.assertTrue(api_parent.startswith("853a675"), api_parent)
        self.assertTrue(iot_parent.startswith("ed69ca6"), iot_parent)

    def test_all_source_paths_are_retained_except_the_redacted_credential(self) -> None:
        api_parent, iot_parent = merge_parents()
        source_paths: set[str] = set()
        for parent in (api_parent, iot_parent):
            paths = git("ls-tree", "-r", "--name-only", parent).splitlines()
            source_paths.update(paths)
        missing = sorted(
            path for path in source_paths
            if path != REDACTED_SOURCE_PATH and not (ROOT / path).exists()
        )
        self.assertEqual(missing, [], "source-branch paths missing from merge worktree")
        self.assertFalse((ROOT / REDACTED_SOURCE_PATH).exists())
        example = ROOT / "New_Datasets/experiments/app_v2_auth.env.example"
        self.assertTrue(example.is_file(), "credential example placeholder should replace the tracked secret")
        self.assertGreater(len(source_paths), 500)

    def test_api_and_shadow_action_routes_are_present(self) -> None:
        routes = route_table("traffic_monitor_merged.py")
        required = {
            "/network/action": {"POST"},
            "/shadow/verdict": {"POST"},
            "/security/decision": {"POST"},
            "/network/link/isolate": {"POST"},
            "/network/link/restore": {"POST"},
            "/network/link/metric": {"POST"},
            "/dataset/run": {"POST"},
            "/dataset/run/status": {"GET"},
        }
        for path, methods in required.items():
            self.assertTrue(methods.issubset(routes.get(path, set())), f"missing route {path} {methods}")

    def test_api_latest_read_only_runtime_routes_are_present(self) -> None:
        routes = route_table("runtime_network_api.py")
        required = {
            "/health": {"GET"},
            "/runtime/health": {"GET"},
            "/api/iot/devices": {"GET"},
            "/api/iot/sensors": {"GET"},
            "/api/iot/telemetry": {"GET", "POST"},
            "/controller/state": {"GET"},
            "/topology/switches": {"GET"},
            "/topology/links": {"GET"},
            "/topology/hosts": {"GET"},
            "/stats/flow/{dpid}": {"GET"},
            "/stats/port/{dpid}": {"GET"},
            "/network/vlans": {"GET"},
            "/network/vlan-ports": {"GET"},
            "/network/load-balancer/stats": {"GET"},
            "/firewall/status": {"GET"},
            "/firewall/rules": {"GET"},
            "/firewall/events": {"GET"},
            "/topology/paths": {"GET"},
            "/network/events": {"GET"},
            "/controller/resilience": {"GET"},
        }
        for path, methods in required.items():
            self.assertTrue(methods.issubset(routes.get(path, set())), f"missing route {path} {methods}")

    def test_security_block_unblock_and_not_block_plus_network_recovery_operations(self) -> None:
        collector = (ROOT / "traffic_monitor_merged.py").read_text(encoding="utf-8")
        topology = (ROOT / "topology_monitor.py").read_text(encoding="utf-8")
        for marker in ("BLOCK_DEVICE", "UNBLOCK_DEVICE", '"NOT_BLOCK"', '"UNBLOCK"', "execute_security_action"):
            self.assertIn(marker, collector)
        for marker in (
            "def block_device(", "def unblock_device(", "def isolate_link(",
            "def restore_link(", "def reroute_active_flows(", "def get_active_flow_paths(",
            "def get_path_history(", "def _record_path_history(",
        ):
            self.assertIn(marker, topology)

    def test_api_configuration_and_both_simulator_transport_modes_are_retained(self) -> None:
        topology = (ROOT / "mininet/Real_network_topology.py").read_text(encoding="utf-8")
        simulator = (ROOT / "mininet/iot_device_simulator.py").read_text(encoding="utf-8")
        for marker in ("IOT_SIMULATOR_MODE", '"api"', '"poll"', '"push"', "LIVE_IOT_INGEST_TOKEN", "primary-backup"):
            self.assertIn(marker, topology)
        for marker in ("--serve", "/api/iot/telemetry", "IOT_INGEST_TOKEN", "serve_sensor", "send_telemetry"):
            self.assertIn(marker, simulator)
        poller = (ROOT / "mininet/servers/iot_poller.py").read_text(encoding="utf-8")
        self.assertTrue("telemetry" in poller.lower() and "GET" in poller)

    def test_branch_specific_compatibility_implementations_are_exact_and_runnable(self) -> None:
        for relative_path, expected_hash in EXPECTED_COMPAT_HASHES.items():
            content = (ROOT / relative_path).read_bytes()
            self.assertEqual(hashlib.sha256(content).hexdigest(), expected_hash, relative_path)
        iot_builder = (ROOT / "New_Datasets/scripts/build_dataset_iot_canonical.py").read_text(encoding="utf-8")
        for marker in ("load_host_switch_map", "select_canonical_rows", "filter_run_window", "validate_raw_identity"):
            self.assertIn(marker, iot_builder)
        iot_trainer = (ROOT / "New_Datasets/scripts/train_models_iot_run_grouped.py").read_text(encoding="utf-8")
        for marker in ("validate_splits", "equal_run_weights", '"run_level"', "sample_weight"):
            self.assertIn(marker, iot_trainer)
        vlan_compat = (ROOT / "mininet/vlan_config_iot_legacy.py").read_text(encoding="utf-8")
        self.assertIn("def configure_ovs_vlans(", vlan_compat)
        self.assertIn("@route", (ROOT / "api/network_api_api_runtime_legacy.py").read_text(encoding="utf-8"))

    def test_api_latest_dataset_lifecycle_and_branch_data_artifacts_are_retained(self) -> None:
        api_builder = (ROOT / "New_Datasets/scripts/build_dataset.py").read_text(encoding="utf-8")
        for marker in ("def read_manifest(", "def label_for_run(", "def validate_run_window(", "observation_id_duplicate", "atomic_to_csv"):
            self.assertIn(marker, api_builder)
        for relative_path in (
            "New_Datasets/scripts/aggregate_by_run.py",
            "New_Datasets/scripts/build_packetin_balanced_dataset.py",
            "New_Datasets/scripts/quality_gate.py",
            "New_Datasets/scripts/make_packetin_batch.py",
            "New_Datasets/scripts/split_by_run.py",
            "New_Datasets/scripts/validate_manifest.py",
            "New_Datasets/scripts/build_dataset_candidate.py",
            "New_Datasets/scripts/build_final_packet_flow_v3.py",
            "New_Datasets/reports/collection_report.json",
            "New_Datasets/reports/collection_report_iot_integration.json",
            "README.md",
            "README.api-runtime-latest-20261111.md",
        ):
            self.assertTrue((ROOT / relative_path).is_file(), relative_path)

        api_csv = ROOT / "traffic_features.csv"
        iot_csv = ROOT / "traffic_features_packetin_iot.csv"
        with api_csv.open(newline="", encoding="utf-8-sig") as handle:
            api_columns = next(csv.reader(handle))
        with iot_csv.open(newline="", encoding="utf-8-sig") as handle:
            iot_columns = next(csv.reader(handle))
        self.assertNotEqual(api_columns, iot_columns, "different packet schemas must remain separate")

        with (ROOT / "datasets/metadata/attack_metadata.csv").open(newline="", encoding="utf-8-sig") as handle:
            metadata_rows = list(csv.DictReader(handle))
        self.assertEqual(len(metadata_rows), 162)
        for relative_path in (
            "New_Datasets/reports/collection_report.json",
            "New_Datasets/reports/collection_report_iot_integration.json",
        ):
            with (ROOT / relative_path).open(encoding="utf-8") as handle:
                json.load(handle)


if __name__ == "__main__":
    unittest.main()
