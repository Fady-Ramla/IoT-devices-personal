#!/usr/bin/env python3
"""Loopback-only Shadow /analyze mock for isolated SecureIoT testing."""

import argparse
import hmac
import json
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


DEFAULT_API_KEY = "local-shadow-mock-key"
DEFAULT_BLOCK_SRC = "10.10.20.2"
DEFAULT_BLOCK_DST = "10.10.10.5"
DEFAULT_BLOCK_PORT = 8081


def choose_decision(payload, block_src, block_dst, block_port):
    """Block only an exact configured flow; return NOT_BLOCK otherwise."""
    try:
        matches = (
            str(payload.get("src_ip", "")) == str(block_src)
            and str(payload.get("dst_ip", "")) == str(block_dst)
            and int(payload.get("dst_port", -1)) == int(block_port)
        )
    except (TypeError, ValueError, OverflowError):
        matches = False

    if matches:
        return {
            "decision": "BLOCK_DEVICE",
            "reason": "local_mock_rule_match",
            "confidence": 1.0,
        }
    return {
        "decision": "NOT_BLOCK",
        "reason": "local_mock_default_allow",
        "confidence": 1.0,
    }


class ShadowMockServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


class ShadowMockHandler(BaseHTTPRequestHandler):
    server_version = "SecureIoT-Local-Shadow-Mock/1.0"

    def _send_json(self, status, body):
        encoded = json.dumps(body, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def do_GET(self):
        if self.path == "/health":
            self._send_json(200, {"status": "healthy", "service": "local-shadow-mock"})
        else:
            self._send_json(404, {"error": "not_found"})

    def do_POST(self):
        if self.path != "/analyze":
            self._send_json(404, {"error": "not_found"})
            return

        config = self.server.mock_config
        supplied_key = self.headers.get("X-API-Key", "")
        if not hmac.compare_digest(supplied_key, config["api_key"]):
            self._send_json(401, {"error": "invalid_api_key"})
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 65536:
                raise ValueError("invalid_content_length")
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("json_object_required")
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(400, {"error": "invalid_json_object"})
            return

        result = choose_decision(
            payload,
            config["block_src"],
            config["block_dst"],
            config["block_port"],
        )
        result.update({
            "src_ip": payload.get("src_ip"),
            "timestamp": time.time(),
        })
        print(
            "MOCK_SHADOW /analyze"
            " src=%s dst=%s protocol=%s dst_port=%s decision=%s reason=%s" % (
                payload.get("src_ip"),
                payload.get("dst_ip"),
                payload.get("protocol"),
                payload.get("dst_port"),
                result["decision"],
                result["reason"],
            ),
            flush=True,
        )
        self._send_json(200, result)

    def log_message(self, fmt, *args):
        sys.stderr.write("LOCAL_SHADOW_MOCK " + (fmt % args) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=5099)
    parser.add_argument("--api-key", default=DEFAULT_API_KEY)
    parser.add_argument("--block-src", default=DEFAULT_BLOCK_SRC)
    parser.add_argument("--block-dst", default=DEFAULT_BLOCK_DST)
    parser.add_argument("--block-port", type=int, default=DEFAULT_BLOCK_PORT)
    args = parser.parse_args()

    config = {
        "api_key": args.api_key,
        "block_src": args.block_src,
        "block_dst": args.block_dst,
        "block_port": args.block_port,
    }
    server = ShadowMockServer(("127.0.0.1", args.port), ShadowMockHandler)
    server.mock_config = config
    print(
        "Local Shadow mock listening on http://127.0.0.1:%d/analyze; "
        "BLOCK rule src=%s dst=%s dst_port=%d; all other flows return NOT_BLOCK."
        % (args.port, args.block_src, args.block_dst, args.block_port),
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("Stopping local Shadow mock.", flush=True)
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
