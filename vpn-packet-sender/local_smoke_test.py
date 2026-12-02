#!/usr/bin/env python3
"""Locally test TCP and/or UDP frame delivery with one synthetic Ethernet frame.

Default mode tests both transports over loopback. --tailscale-self-test binds both
ends to this host's Tailscale IPv4; it does not test a second tailnet peer.
No raw capture interface is opened and no packet payload is written to disk.
"""
from __future__ import annotations

import argparse
import importlib.util
import socket
import struct
import subprocess
import sys
import threading
from pathlib import Path

HERE = Path(__file__).resolve().parent
SENDER_PATH = HERE / "security_packet_sender.py"
SPEC = importlib.util.spec_from_file_location("secureiot_sender_for_smoke", SENDER_PATH)
sender = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(sender)

# Locally generated frame: locally administered MACs and experimental EtherType.
MOCK_FRAME = bytes.fromhex(
    "020000000002"  # destination MAC
    "020000000001"  # source MAC
    "88b5"          # experimental EtherType
) + b"SECUREIOT-MOCK-ONLY"


def local_tailscale_ipv4() -> str:
    result = subprocess.run(
        ["tailscale", "ip", "-4"], text=True, capture_output=True,
        check=False, timeout=5,
    )
    addresses = result.stdout.strip().splitlines()
    if result.returncode or not addresses:
        raise RuntimeError(
            "Could not obtain a Tailscale IPv4 address; run tailscale up first"
        )
    return addresses[0]


def read_exact(sock: socket.socket, length: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < length:
        chunk = sock.recv(length - len(chunks))
        if not chunk:
            raise RuntimeError("TCP receiver got an incomplete frame")
        chunks.extend(chunk)
    return bytes(chunks)


def test_tcp(bind_address: str) -> None:
    received: list[bytes] = []
    errors: list[BaseException] = []
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((bind_address, 0))
    listener.listen(1)
    listener.settimeout(5)
    port = listener.getsockname()[1]

    def receive() -> None:
        try:
            conn, _ = listener.accept()
            with conn:
                length = struct.unpack("!I", read_exact(conn, 4))[0]
                if not 1 <= length <= sender.MAX_FRAME:
                    raise RuntimeError(f"invalid TCP frame length: {length}")
                received.append(read_exact(conn, length))
        except BaseException as exc:
            errors.append(exc)
        finally:
            listener.close()

    worker = threading.Thread(target=receive, name="tcp-smoke-receiver", daemon=True)
    worker.start()
    output = sender.connect_tcp(bind_address, port, timeout=3, send_timeout=3)
    try:
        sender.send_frame(output, "tcp", bind_address, port, MOCK_FRAME)
    finally:
        output.close()
        worker.join(timeout=6)
    if worker.is_alive():
        raise RuntimeError("TCP receiver did not finish")
    if errors:
        raise RuntimeError(f"TCP receiver failed: {errors[0]}")
    if received != [MOCK_FRAME]:
        raise RuntimeError("TCP frame differs from the synthetic frame")
    print(f"PASS TCP: received {len(MOCK_FRAME)} synthetic bytes at {bind_address}:{port}")


def test_udp(bind_address: str) -> None:
    received: list[bytes] = []
    errors: list[BaseException] = []
    listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    listener.bind((bind_address, 0))
    listener.settimeout(5)
    port = listener.getsockname()[1]

    def receive() -> None:
        try:
            data, _ = listener.recvfrom(sender.MAX_FRAME)
            received.append(data)
        except BaseException as exc:
            errors.append(exc)
        finally:
            listener.close()

    worker = threading.Thread(target=receive, name="udp-smoke-receiver", daemon=True)
    worker.start()
    output = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sender.send_frame(output, "udp", bind_address, port, MOCK_FRAME)
    finally:
        output.close()
        worker.join(timeout=6)
    if worker.is_alive():
        raise RuntimeError("UDP receiver did not finish")
    if errors:
        raise RuntimeError(f"UDP receiver failed: {errors[0]}")
    if received != [MOCK_FRAME]:
        raise RuntimeError("UDP datagram differs from the synthetic frame")
    print(f"PASS UDP: received {len(MOCK_FRAME)} synthetic bytes at {bind_address}:{port}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--transport", choices=("both", "tcp", "udp"), default="both")
    parser.add_argument(
        "--tailscale-self-test", action="store_true",
        help="bind the local tests to this host's Tailscale IPv4",
    )
    args = parser.parse_args(argv)
    try:
        address = local_tailscale_ipv4() if args.tailscale_self_test else "127.0.0.1"
        transports = ("tcp", "udp") if args.transport == "both" else (args.transport,)
        for transport in transports:
            (test_tcp if transport == "tcp" else test_udp)(address)
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    print("No raw capture was opened; no payload was saved; no OVS configuration changed.")
    if args.tailscale_self_test:
        print("Local-address test only; this does not verify delivery to another Tailscale peer.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
