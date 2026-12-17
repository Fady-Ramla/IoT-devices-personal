#!/usr/bin/env python3
"""Manage SecureIoT's six OVS SPAN mirrors. Dry-run is the default."""
from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from dataclasses import dataclass
from typing import Callable

SWITCHES = ("s1", "s2", "s3", "s4", "s5", "s6")
OWNER_KEY = "external_ids:secureiot_mirror"


@dataclass(frozen=True)
class Mirror:
    bridge: str
    port: str
    row_name: str


def mirrors() -> tuple[Mirror, ...]:
    return tuple(
        Mirror(name, f"sec-mir-{name}-ovs", f"secureiot-mirror-{name}")
        for name in SWITCHES
    )


def ovs(args: list[str], *, check: bool = True,
        runner: Callable = subprocess.run) -> str:
    result = runner(
        ["ovs-vsctl", *args], text=True, capture_output=True, check=False
    )
    if check and result.returncode:
        raise RuntimeError(
            f"ovs-vsctl {' '.join(args)} failed: {result.stderr.strip()}"
        )
    return result.stdout.strip()


def _preflight(items: tuple[Mirror, ...], runner: Callable) -> None:
    for item in items:
        ovs(["br-exists", item.bridge], runner=runner)
        current_bridge = ovs(["port-to-br", item.port], check=False, runner=runner)
        if current_bridge:
            if current_bridge != item.bridge:
                raise RuntimeError(
                    f"{item.port} already belongs to {current_bridge}, not {item.bridge}; refusing to move it"
                )
            owner = ovs(["get", "Port", item.port, OWNER_KEY], runner=runner)
            if owner.strip('"') != "true":
                raise RuntimeError(
                    f"{item.port} exists but is not marked as SecureIoT-managed; refusing to reuse it"
                )
        mirror_owner = ovs(
            ["get", "Mirror", f"name={item.row_name}", OWNER_KEY],
            check=False, runner=runner,
        )
        if mirror_owner and mirror_owner.strip('"') != "true":
            raise RuntimeError(
                f"Mirror row {item.row_name} exists but is not marked as SecureIoT-managed; refusing to replace it"
            )


def apply_mirrors(*, apply: bool = False, runner: Callable = subprocess.run,
                  output: Callable[[str], None] = print) -> None:
    items = mirrors()
    if not apply:
        output("DRY RUN only. No OVS changes made. Planned configuration:")
        for item in items:
            output(
                f"{item.bridge}: mirror ALL ingress+egress packets to internal "
                f"port {item.port} (mirror row {item.row_name})"
            )
        output("Re-run with --apply on the Mininet/OVS host to apply.")
        return
    if not shutil.which("ovs-vsctl"):
        raise RuntimeError("ovs-vsctl is not installed or not in PATH")
    _preflight(items, runner)
    for item in items:
        current_bridge = ovs(["port-to-br", item.port], check=False, runner=runner)
        if not current_bridge:
            ovs([
                "--may-exist", "add-port", item.bridge, item.port,
                "--", "set", "Interface", item.port,
                "type=internal", f"{OWNER_KEY}=true",
                "--", "set", "Port", item.port, f"{OWNER_KEY}=true",
            ], runner=runner)
        # Replace only this tool's named Mirror row. Other mirrors attached to
        # the bridge are retained by OVSDB's set semantics.
        ovs([
            "--if-exists", "destroy", "Mirror", f"name={item.row_name}",
            "--", "--id=@p", "get", "Port", item.port,
            "--", "--id=@m", "create", "Mirror", f"name={item.row_name}",
            "select_all=true", "output_port=@p", f"{OWNER_KEY}=true",
            "--", "add", "Bridge", item.bridge, "mirrors", "@m",
        ], runner=runner)
        # OVS internal ports are commonly created administratively DOWN.
        # Bring each capture interface up so the sender can open it immediately.
        result = runner(
            ["ip", "link", "set", "dev", item.port, "up"],
            text=True, capture_output=True, check=False,
        )
        if result.returncode:
            raise RuntimeError(
                f"ip link set {item.port} up failed: {result.stderr.strip()}"
            )
        output(f"Configured {item.bridge} -> {item.port} (UP)")


def check_mirrors(*, runner: Callable = subprocess.run,
                  output: Callable[[str], None] = print) -> bool:
    if not shutil.which("ovs-vsctl"):
        raise RuntimeError("ovs-vsctl is not installed or not in PATH")
    all_ok = True
    for item in mirrors():
        bridge = ovs(["port-to-br", item.port], check=False, runner=runner)
        owner = ovs(["get", "Port", item.port, OWNER_KEY], check=False, runner=runner)
        mirror_owner = ovs(["get", "Mirror", f"name={item.row_name}", OWNER_KEY], check=False, runner=runner)
        ok = (bridge == item.bridge and owner.strip('"') == "true"
              and mirror_owner.strip('"') == "true")
        output(f"{'OK' if ok else 'MISSING/INVALID'} {item.bridge}: {item.port}")
        all_ok = all_ok and ok
    return all_ok


def remove_mirrors(*, apply: bool = False, runner: Callable = subprocess.run,
                   output: Callable[[str], None] = print) -> None:
    items = mirrors()
    if not apply:
        output("DRY RUN only. Would remove only SecureIoT's six named mirrors and owned ports.")
        for item in items:
            output(f"{item.bridge}: {item.row_name}, {item.port}")
        output("Re-run with --remove --apply on the Mininet/OVS host to apply.")
        return
    if not shutil.which("ovs-vsctl"):
        raise RuntimeError("ovs-vsctl is not installed or not in PATH")
    _preflight(items, runner)
    for item in items:
        ovs(["--if-exists", "destroy", "Mirror", f"name={item.row_name}"], runner=runner)
        bridge = ovs(["port-to-br", item.port], check=False, runner=runner)
        if bridge == item.bridge:
            ovs(["--if-exists", "del-port", item.bridge, item.port], runner=runner)
        output(f"Removed {item.bridge} -> {item.port} SecureIoT mirror")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--remove", action="store_true", help="remove SecureIoT mirrors; dry-run unless --apply is also set")
    mode.add_argument("--check", action="store_true", help="check current OVS state without changing it")
    parser.add_argument("--apply", action="store_true", help="apply changes; without this flag, commands are dry-run")
    args = parser.parse_args(argv)
    try:
        if args.check:
            return 0 if check_mirrors() else 1
        if args.remove:
            remove_mirrors(apply=args.apply)
        else:
            apply_mirrors(apply=args.apply)
    except (OSError, RuntimeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
