import os
import json
import threading
import unittest
import urllib.request
from unittest.mock import patch

from shadow_api_client import _api_url_is_allowed
from shadow_mock_api import (
    DEFAULT_BLOCK_DST,
    DEFAULT_BLOCK_PORT,
    DEFAULT_BLOCK_SRC,
    ShadowMockHandler,
    ShadowMockServer,
    choose_decision,
)


class ShadowLocalMockTests(unittest.TestCase):
    def test_https_remains_allowed_without_mock_flag(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertTrue(_api_url_is_allowed("https://shadow.example/analyze"))

    def test_loopback_http_requires_explicit_mock_flag(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertFalse(_api_url_is_allowed("http://127.0.0.1:5099/analyze"))
        with patch.dict(os.environ, {"SHADOW_API_ALLOW_HTTP_LOCAL_MOCK": "1"}):
            self.assertTrue(_api_url_is_allowed("http://127.0.0.1:5099/analyze"))
            self.assertTrue(_api_url_is_allowed("http://localhost:5099/analyze"))
            self.assertTrue(_api_url_is_allowed("http://[::1]:5099/analyze"))

    def test_non_loopback_or_wrong_path_http_never_allowed(self):
        with patch.dict(os.environ, {"SHADOW_API_ALLOW_HTTP_LOCAL_MOCK": "1"}):
            self.assertFalse(_api_url_is_allowed("http://10.0.0.5:5099/analyze"))
            self.assertFalse(_api_url_is_allowed("http://example.com:5099/analyze"))
            self.assertFalse(_api_url_is_allowed("http://127.0.0.1:5099/other"))
            self.assertFalse(_api_url_is_allowed("http://127.0.0.1/analyze"))

    def test_only_configured_source_destination_port_is_blocked(self):
        flow = {
            "src_ip": DEFAULT_BLOCK_SRC,
            "dst_ip": DEFAULT_BLOCK_DST,
            "dst_port": DEFAULT_BLOCK_PORT,
        }
        decision = choose_decision(
            flow, DEFAULT_BLOCK_SRC, DEFAULT_BLOCK_DST, DEFAULT_BLOCK_PORT
        )
        self.assertEqual(decision["decision"], "BLOCK_DEVICE")

        other_flow = dict(flow, dst_ip="10.10.10.6")
        decision = choose_decision(
            other_flow, DEFAULT_BLOCK_SRC, DEFAULT_BLOCK_DST, DEFAULT_BLOCK_PORT
        )
        self.assertEqual(decision["decision"], "NOT_BLOCK")

        other_port = dict(flow, dst_port=80)
        decision = choose_decision(
            other_port, DEFAULT_BLOCK_SRC, DEFAULT_BLOCK_DST, DEFAULT_BLOCK_PORT
        )
        self.assertEqual(decision["decision"], "NOT_BLOCK")

    def test_mock_http_analyze_returns_expected_verdict(self):
        server = ShadowMockServer(("127.0.0.1", 0), ShadowMockHandler)
        server.mock_config = {
            "api_key": "local-shadow-mock-key",
            "block_src": DEFAULT_BLOCK_SRC,
            "block_dst": DEFAULT_BLOCK_DST,
            "block_port": DEFAULT_BLOCK_PORT,
        }
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            payload = {
                "src_ip": DEFAULT_BLOCK_SRC,
                "dst_ip": DEFAULT_BLOCK_DST,
                "dst_port": DEFAULT_BLOCK_PORT,
                "protocol": "TCP",
            }
            request = urllib.request.Request(
                "http://127.0.0.1:%d/analyze" % server.server_port,
                data=json.dumps(payload).encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    "X-API-Key": "local-shadow-mock-key",
                },
                method="POST",
            )
            with urllib.request.urlopen(request, timeout=3) as response:
                result = json.loads(response.read().decode("utf-8"))
            self.assertEqual(response.status, 200)
            self.assertEqual(result["decision"], "BLOCK_DEVICE")
            self.assertEqual(result["src_ip"], DEFAULT_BLOCK_SRC)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
