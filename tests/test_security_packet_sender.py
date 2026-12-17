"""Offline mock tests for the VPN packet sender; no raw sockets or network I/O."""
import importlib.util
import json
import socket
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

MODULE_PATH = Path(__file__).resolve().parents[1] / "vpn-packet-sender" / "security_packet_sender.py"
SPEC = importlib.util.spec_from_file_location("security_packet_sender", MODULE_PATH)
sender = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(sender)


class SecurityPacketSenderTests(unittest.TestCase):
    def test_repository_config_is_disabled_and_covers_six_mirror_interfaces(self):
        config_path = MODULE_PATH.with_name("security_sender_config.json")
        cfg = sender.load_config(config_path)
        self.assertFalse(cfg["enabled"])
        self.assertEqual(len(cfg["_capture_interfaces"]), 6)
        self.assertEqual(cfg["transport"], "udp")
        self.assertTrue(cfg["auto_start_with_mininet"])
        self.assertEqual(cfg["receiver_ip"], "100.104.136.59")

    def test_tcp_sends_network_order_length_prefix_then_frame(self):
        output = Mock()
        frame = b"mock-ethernet-frame"
        sender.send_frame(output, "tcp", "100.64.0.5", 9000, frame)
        output.sendall.assert_called_once_with(struct.pack("!I", len(frame)) + frame)
        output.sendto.assert_not_called()

    def test_udp_sends_exactly_one_datagram_to_configured_receiver(self):
        output = Mock()
        frame = b"mock-ethernet-frame"
        sender.send_frame(output, "udp", "100.64.0.5", 9000, frame)
        output.sendto.assert_called_once_with(frame, ("100.64.0.5", 9000))
        output.sendall.assert_not_called()

    def test_empty_oversize_and_unknown_transport_are_rejected(self):
        output = Mock()
        with self.assertRaises(ValueError):
            sender.send_frame(output, "tcp", "100.64.0.5", 9000, b"")
        with self.assertRaises(ValueError):
            sender.send_frame(output, "tcp", "100.64.0.5", 9000, b"x" * (sender.MAX_FRAME + 1))
        with self.assertRaises(ValueError):
            sender.send_frame(output, "raw", "100.64.0.5", 9000, b"x")
        output.sendall.assert_not_called()
        output.sendto.assert_not_called()

    def test_enabled_sender_rejects_non_tailscale_ip(self):
        cfg = {
            "enabled": True,
            "capture_interface": "sec-mir-s1-ovs",
            "receiver_ip": "192.0.2.10",
            "receiver_port": 9000,
            "transport": "tcp",
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sender.json"
            path.write_text(json.dumps(cfg), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "Tailscale"):
                sender.load_config(path)

    def test_interface_parser_rejects_duplicates_and_invalid_names(self):
        with self.assertRaisesRegex(ValueError, "duplicate"):
            sender.parse_capture_interfaces("sec-mir-s1-ovs,sec-mir-s1-ovs")
        with self.assertRaisesRegex(ValueError, "invalid"):
            sender.parse_capture_interfaces("bad interface")

    def test_tcp_connection_sets_send_timeout_and_keepalive(self):
        fake_socket = Mock()
        with unittest.mock.patch.object(sender.socket, "create_connection", return_value=fake_socket) as connect:
            result = sender.connect_tcp("100.64.0.5", 9000, 3, 7)
        self.assertIs(result, fake_socket)
        connect.assert_called_once_with(("100.64.0.5", 9000), timeout=3)
        fake_socket.settimeout.assert_called_once_with(7)
        fake_socket.setsockopt.assert_any_call(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        fake_socket.setsockopt.assert_any_call(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)


if __name__ == "__main__":
    unittest.main()
