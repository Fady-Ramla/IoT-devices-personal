"""Opt-in OVS mirror and packet-sender lifecycle for the Mininet lab."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Callable

SERVICE = "security-packet-sender.service"


def _run(command: list[str], runner: Callable, *, check: bool = True):
    return runner(command, check=check, text=True, capture_output=True, timeout=12)


def start_packet_mirror(
    project_root: str | Path,
    *,
    config_path: str | Path | None = None,
    runner: Callable = subprocess.run,
) -> bool:
    """Start only when config explicitly opts in and Tailscale peer responds."""
    root = Path(project_root)
    config = Path(config_path or os.getenv(
        "SECUREIOT_PACKET_SENDER_CONFIG",
        "/etc/secureiot/security_sender_config.json",
    ))
    if not config.is_file():
        return False
    cfg = json.loads(config.read_text(encoding="utf-8"))
    if not cfg.get("auto_start_with_mininet", False):
        return False
    if not cfg.get("enabled", False):
        raise RuntimeError(
            "auto_start_with_mininet is true but sender enabled is false; refusing to start"
        )

    sender = root / "vpn-packet-sender" / "security_packet_sender.py"
    mirrors = root / "scripts" / "manage_ovs_mirrors.py"
    _run([sys.executable, str(sender), "--config", str(config), "--check"], runner)
    receiver = str(cfg["receiver_ip"])
    try:
        _run([
            "tailscale", "ping", "--c=1", "--timeout=5s",
            "--until-direct=false", receiver,
        ], runner)
    except (OSError, subprocess.CalledProcessError) as exc:
        print(
            f"SecureIoT auto-mirroring skipped: Tailscale peer {receiver} is not reachable ({exc})",
            file=sys.stderr,
        )
        return False
    try:
        _run([sys.executable, str(mirrors), "--apply"], runner)
        _run(["systemctl", "start", SERVICE], runner)
        _run(["systemctl", "is-active", "--quiet", SERVICE], runner)
    except Exception:
        # Fail closed: never leave mirrors active if sender did not start.
        _run(["systemctl", "stop", SERVICE], runner, check=False)
        _run([sys.executable, str(mirrors), "--remove", "--apply"], runner, check=False)
        raise
    return True


def stop_packet_mirror(
    project_root: str | Path,
    *,
    runner: Callable = subprocess.run,
) -> None:
    """Stop the sender first, then remove only the six SecureIoT mirrors."""
    root = Path(project_root)
    mirrors = root / "scripts" / "manage_ovs_mirrors.py"
    stop_error = None
    try:
        _run(["systemctl", "stop", SERVICE], runner)
    except Exception as exc:
        stop_error = exc
    _run([sys.executable, str(mirrors), "--remove", "--apply"], runner)
    if stop_error is not None:
        raise RuntimeError(f"mirrors removed, but sender stop failed: {stop_error}")
