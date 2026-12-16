import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "mininet"))

from load_balancer import TcpLoadBalancer  # noqa: E402
from vlan_config_38host import SERVICE_PAIRS, host_ip  # noqa: E402


class FakeClient:
    def close(self):
        pass


class LoadBalancerFailoverTests(unittest.TestCase):
    def make_lb(self, stats_file, strategy="round-robin", idle_timeout=30.0):
        lb = TcpLoadBalancer(
            "127.0.0.1",
            0,
            [("10.0.0.2", 5000), ("10.0.0.8", 5000)],
            strategy=strategy,
            idle_timeout=idle_timeout,
        )
        lb.stats_file = stats_file
        return lb

    def read_stats(self, path):
        return json.loads(Path(path).read_text(encoding="utf-8"))

    def test_primary_unhealthy_backup_request_counts_as_failover(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            stats_file = str(Path(temp_dir) / "lb-stats.json")
            lb = self.make_lb(stats_file)
            primary, backup = lb.backends
            lb.healthy = lambda backend: backend == backup
            lb.relay = lambda client, upstream: None

            with patch("load_balancer.socket.create_connection", return_value=object()):
                lb.handle(FakeClient(), ("10.0.0.21", 12345))

            stats = self.read_stats(stats_file)
            self.assertEqual(stats["healthy_backends"], ["10.0.0.8:5000"])
            self.assertEqual(stats["last_backend"], "10.0.0.8:5000")
            self.assertEqual(stats["backend_failovers"], 1)
            self.assertEqual(stats["backend_requests"]["10.0.0.8:5000"], 1)
            self.assertEqual(stats["requests_active"], 0)

    def test_normal_round_robin_to_backup_is_not_a_failover(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            stats_file = str(Path(temp_dir) / "lb-stats.json")
            lb = self.make_lb(stats_file)
            lb.healthy = lambda backend: True
            lb.relay = lambda client, upstream: None

            with patch("load_balancer.socket.create_connection", return_value=object()):
                lb.handle(FakeClient(), ("10.10.40.36", 49001))
                lb.handle(FakeClient(), ("10.10.40.36", 49002))

            stats = self.read_stats(stats_file)
            self.assertEqual(stats["backend_failovers"], 0)
            self.assertEqual(stats["backend_requests"], {
                "10.0.0.2:5000": 1, "10.0.0.8:5000": 1,
            })

    def test_primary_backup_never_load_shares_while_primary_is_healthy(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            stats_file = str(Path(temp_dir) / "lb-stats.json")
            lb = self.make_lb(stats_file, strategy="primary-backup", idle_timeout=0)
            lb.healthy = lambda backend: True

            selections = [lb.choose_backend() for _ in range(3)]

            self.assertEqual(selections, [(lb.backends[0], False)] * 3)
            stats = self.read_stats(stats_file)
            self.assertEqual(stats["strategy"], "primary-backup")
            self.assertEqual(stats["idle_timeout"], 0.0)

    def test_primary_backup_selects_h20_when_h4_is_unhealthy(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            stats_file = str(Path(temp_dir) / "lb-stats.json")
            lb = self.make_lb(stats_file, strategy="primary-backup")
            primary, backup = lb.backends
            lb.healthy = lambda backend: backend == backup

            selected, is_failover = lb.choose_backend()

            self.assertEqual(selected, backup)
            self.assertTrue(is_failover)
            self.assertEqual(self.read_stats(stats_file)["healthy_backends"],
                             ["10.0.0.8:5000"])

    def test_connection_failure_after_primary_health_check_tries_backup(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            stats_file = str(Path(temp_dir) / "lb-stats.json")
            lb = self.make_lb(stats_file, strategy="primary-backup")
            lb.healthy = lambda backend: True
            lb.relay = lambda client, upstream: None

            with patch("load_balancer.socket.create_connection",
                       side_effect=[OSError("primary raced down"), object()]) as connect:
                lb.handle(FakeClient(), ("10.10.40.36", 49000))

            self.assertEqual(connect.call_count, 2)
            stats = self.read_stats(stats_file)
            self.assertEqual(stats["last_backend"], "10.0.0.8:5000")
            self.assertEqual(stats["backend_failovers"], 1)
            self.assertEqual(stats["backend_requests"], {
                "10.0.0.2:5000": 0, "10.0.0.8:5000": 1,
            })
            self.assertEqual(stats["requests_active"], 0)

    def test_primary_backup_never_load_shares_while_primary_is_healthy(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            stats_file = str(Path(temp_dir) / "lb-stats.json")
            lb = self.make_lb(stats_file, strategy="primary-backup", idle_timeout=0)
            lb.healthy = lambda backend: True

            selections = [lb.choose_backend() for _ in range(3)]

            self.assertEqual(selections, [(lb.backends[0], False)] * 3)
            stats = self.read_stats(stats_file)
            self.assertEqual(stats["strategy"], "primary-backup")
            self.assertEqual(stats["idle_timeout"], 0.0)

    def test_primary_backup_selects_h20_when_h4_is_unhealthy(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            stats_file = str(Path(temp_dir) / "lb-stats.json")
            lb = self.make_lb(stats_file, strategy="primary-backup")
            primary, backup = lb.backends
            lb.healthy = lambda backend: backend == backup

            selected, is_failover = lb.choose_backend()

            self.assertEqual(selected, backup)
            self.assertTrue(is_failover)
            self.assertEqual(self.read_stats(stats_file)["healthy_backends"],
                             ["10.0.0.8:5000"])

    def test_connection_failure_after_primary_health_check_tries_backup(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            stats_file = str(Path(temp_dir) / "lb-stats.json")
            lb = self.make_lb(stats_file, strategy="primary-backup")
            lb.healthy = lambda backend: True
            lb.relay = lambda client, upstream: None

            with patch("load_balancer.socket.create_connection",
                       side_effect=[OSError("primary raced down"), object()]) as connect:
                lb.handle(FakeClient(), ("10.10.40.36", 49000))

            self.assertEqual(connect.call_count, 2)
            stats = self.read_stats(stats_file)
            self.assertEqual(stats["last_backend"], "10.0.0.8:5000")
            self.assertEqual(stats["backend_failovers"], 1)
            self.assertEqual(stats["requests_active"], 0)

    def test_https_primary_h3_unhealthy_selects_configured_h19_backup(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            stats_file = str(Path(temp_dir) / "https-lb-stats.json")
            service = SERVICE_PAIRS["https"]
            primary = (host_ip(service["primary"]), service["port"])
            backup = (host_ip(service["backup"]), service["port"])
            lb = TcpLoadBalancer(
                "10.10.20.100", 443, [primary, backup],
                strategy="primary-backup",
            )
            lb.stats_file = stats_file
            lb.healthy = lambda backend: backend == backup

            selected, is_failover = lb.choose_backend()

            self.assertEqual(primary, ("10.10.20.3", 443))
            self.assertEqual(backup, ("10.10.20.19", 443))
            self.assertEqual(selected, backup)
            self.assertTrue(is_failover)

    def test_health_transitions_track_events_active_failures_and_recovery(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            stats_file = str(Path(temp_dir) / "lb-stats.json")
            lb = self.make_lb(stats_file)
            primary, backup = lb.backends

            lb.record_health_state([primary, backup])
            lb.record_health_state([backup])
            stats = self.read_stats(stats_file)
            self.assertEqual(stats["failure_events_total"], 1)
            self.assertEqual(stats["active_failures"], 1)
            self.assertEqual(stats["failed_backends"], ["10.0.0.2:5000"])
            self.assertEqual(stats["recovery_events"], 0)

            lb.record_health_state([primary, backup])
            stats = self.read_stats(stats_file)
            self.assertEqual(stats["failure_events_total"], 1)
            self.assertEqual(stats["active_failures"], 0)
            self.assertEqual(stats["failed_backends"], [])
            self.assertEqual(stats["recovery_events"], 1)

    def test_health_sweep_marks_backend_healthy_after_automatic_recovery_probe(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            stats_file = str(Path(temp_dir) / "lb-stats.json")
            lb = self.make_lb(stats_file)
            primary, backup = lb.backends
            outcomes = iter([False, True, True, True])
            lb.healthy = lambda _backend: next(outcomes)

            self.assertEqual(lb.refresh_health_state(), [backup])
            failed_stats = self.read_stats(stats_file)
            self.assertEqual(failed_stats["healthy_backends"], ["10.0.0.8:5000"])
            self.assertEqual(failed_stats["failed_backends"], ["10.0.0.2:5000"])

            self.assertEqual(lb.refresh_health_state(), [primary, backup])
            recovered_stats = self.read_stats(stats_file)
            self.assertEqual(recovered_stats["healthy_backends"], [
                "10.0.0.2:5000", "10.0.0.8:5000",
            ])
            self.assertEqual(recovered_stats["failed_backends"], [])
            self.assertEqual(recovered_stats["recovery_events"], 1)


if __name__ == "__main__":
    unittest.main()
