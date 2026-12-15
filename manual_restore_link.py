#!/usr/bin/env python3
"""Queue a manual restore request for one isolated inter-switch link.

Run from any shell on the Ryu VM after applying patch_manual_link_recovery.py:
    python3 manual_restore_link.py 3 4

Ryu consumes the request from /tmp/secureiot-manual-link-restore.json by default.
This only requests a restore; it does not alter switch state directly.
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import tempfile


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dpid_a", type=int, help="first switch DPID, e.g. 3")
    parser.add_argument("dpid_b", type=int, help="second switch DPID, e.g. 4")
    parser.add_argument(
        "--file", default=os.environ.get(
            "SECUREIOT_MANUAL_LINK_RESTORE_FILE",
            "/tmp/secureiot-manual-link-restore.json",
        ), help="must match Ryu's SECUREIOT_MANUAL_LINK_RESTORE_FILE",
    )
    args = parser.parse_args()
    if args.dpid_a <= 0 or args.dpid_b <= 0 or args.dpid_a == args.dpid_b:
        parser.error("DPIDs must be distinct positive integers")

    target = pathlib.Path(args.file)
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = {"links": [[args.dpid_a, args.dpid_b]]}
    fd, tmp_name = tempfile.mkstemp(prefix=target.name + ".", dir=str(target.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, target)
    finally:
        try:
            os.unlink(tmp_name)
        except FileNotFoundError:
            pass
    print(f"Manual restore request queued for link ({args.dpid_a}, {args.dpid_b}) in {target}")
    print("Check the Ryu log for 'Manual physical link restore completed'.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
