"""Tests for the API-latest standalone UDP DNS primary/backup load balancer."""
import importlib.util
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

MODULE_PATH = Path(__file__).resolve().parents[1] / "mininet" / "dns_load_balancer.py"
spec = importlib.util.spec_from_file_location("secureiot_dns_load_balancer", MODULE_PATH)
dns_lb = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dns_lb)


class FakeUdpServer:
    def __init__(self):
        self.sent = []

    def sendto(self, payload, address):
        self.sent.append((payload, address))


class DnsLoadBalancerTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.stats_path = os.path.join(self.tempdir.name, "dns-stats.json")
        self.env = patch.dict(os.environ, {
            "SECUREIOT_LB_STATS_FILE": self.stats_path,
        })
        self.env.start()
        self.backends = [("127.0.0.1", 5301), ("127.0.0.1", 5302)]
        self.lb = dns_lb.DnsLoadBalancer(
            "127.0.0.1", 0, self.backends,
            health_timeout=0.1, forward_timeout=0.2,
        )

    def tearDown(self):
        self.env.stop()
        self.tempdir.cleanup()

    def test_constructor_preserves_requested_bind_and_backend_contract(self):
        self.assertEqual(self.lb.listen_host, "127.0.0.1")
        self.assertEqual(self.lb.listen_port, 0)
        self.assertEqual(self.lb.backends, self.backends)
        self.assertEqual(dns_lb.parse_backends("127.0.0.1:53,127.0.0.2:53"), [
            ("127.0.0.1", 53), ("127.0.0.2", 53),
        ])

    def test_health_check_requires_matching_dns_transaction_id(self):
        class SocketDouble:
            query = b""

            def settimeout(self, value):
                pass

            def sendto(self, payload, address):
                self.query = payload

            def recvfrom(self, size):
                response = self.query[:2] + b"\x81\x80" + self.query[4:]
                return response, ("127.0.0.1", 5301)

            def close(self):
                pass

        sock = SocketDouble()
        with patch.object(dns_lb.socket, "socket", return_value=sock):
            self.assertTrue(self.lb.health_check(self.backends[0]))

        sock.recvfrom = lambda size: (
            bytes([sock.query[0] ^ 0xFF, sock.query[1]]) + sock.query[2:],
            ("127.0.0.1", 5301),
        )
        with patch.object(dns_lb.socket, "socket", return_value=sock):
            self.assertFalse(self.lb.health_check(self.backends[0]))

    def test_failed_primary_forward_retries_backup_and_preserves_response(self):
        server = FakeUdpServer()
        client = ("127.0.0.1", 49000)
        with patch.object(self.lb, "health_check", side_effect=[True, True, True]), \
             patch.object(self.lb, "forward", side_effect=[None, b"dns-response"]):
            self.lb.handle(server, b"dns-query", client)

        self.assertEqual(server.sent, [(b"dns-response", client)])
        self.assertEqual(self.lb.stats["backend_failovers"], 1)
        self.assertEqual(self.lb.stats["last_backend"], "127.0.0.1:5302")
        self.assertEqual(self.lb.stats["requests_active"], 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
