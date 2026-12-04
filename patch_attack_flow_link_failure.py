#!/usr/bin/env python3
"""Patch Shadow BLOCK handling to isolate only the attack flow's traversed links.

Run from the repository root:
    python3 patch_attack_flow_link_failure.py

Files changed (timestamped backups are created):
    shadow_api_client.py
    traffic_monitor_merged.py
    topology_monitor.py

Security behavior: if the exact attack flow cannot be matched to a recent
TopologyMonitor active-flow record, no link is isolated and the result explains
why. Generic/manual BLOCKs without attack_flow metadata do not guess a path.
Existing manual-only link recovery behavior is retained.
"""
from __future__ import annotations

import datetime as dt
import pathlib
import shutil
import sys

ROOT = pathlib.Path.cwd()


def replace_once(text: str, old: str, new: str, label: str) -> str:
    count = text.count(old)
    if count != 1:
        raise RuntimeError(f"{label}: expected exactly one anchor, found {count}; no files written")
    return text.replace(old, new, 1)


def replace_method(text: str, start: str, end: str, new: str, label: str) -> str:
    if text.count(start) != 1 or text.count(end) != 1:
        raise RuntimeError(f"{label}: could not uniquely find method boundaries; no files written")
    a, b = text.index(start), text.index(end)
    if b <= a:
        raise RuntimeError(f"{label}: unexpected method order; no files written")
    return text[:a] + new + text[b:]


def read_file(name: str) -> str:
    path = ROOT / name
    if not path.is_file():
        raise RuntimeError(f"Required file not found: {path}")
    return path.read_text(encoding="utf-8")


def main() -> int:
    files = {
        "shadow_api_client.py": read_file("shadow_api_client.py"),
        "traffic_monitor_merged.py": read_file("traffic_monitor_merged.py"),
        "topology_monitor.py": read_file("topology_monitor.py"),
    }
    original = dict(files)

    # Include source/destination/protocol/port from the observed flow in the
    # loopback enforcement request. These are existing flow fields, not secrets.
    files["shadow_api_client.py"] = replace_once(
        files["shadow_api_client.py"],
        '        "requested_src_ip": request_payload.get("src_ip"),\n'
        '        "response_src_ip": result.get("response_src_ip"),\n',
        '        "requested_src_ip": request_payload.get("src_ip"),\n'
        '        "response_src_ip": result.get("response_src_ip"),\n'
        '        "attack_flow": {\n'
        '            "src_ip": request_payload.get("src_ip"),\n'
        '            "dst_ip": request_payload.get("dst_ip"),\n'
        '            "ip_proto": request_payload.get("ip_proto"),\n'
        '            "dst_port": request_payload.get("dst_port"),\n'
        '        },\n',
        "Shadow enforcement payload",
    )

    # Normalize and pass the attack-flow tuple all the way into TopologyMonitor.
    files["traffic_monitor_merged.py"] = replace_once(
        files["traffic_monitor_merged.py"],
        '        request_id = payload.get("request_id") or payload.get("observation_id")\n'
        '        return self.execute_security_action(\n'
        '            host_ip=requested_ip, mac=mac,\n'
        '            action=ACTION_BLOCK_DEVICE if decision == "BLOCK_DEVICE" else ACTION_UNBLOCK_DEVICE,\n'
        '            request_id=request_id, reason=payload.get("reason") or "Shadow API verdict")\n',
        '        request_id = payload.get("request_id") or payload.get("observation_id")\n'
        '        raw_flow = payload.get("attack_flow")\n'
        '        attack_flow = None\n'
        '        if isinstance(raw_flow, dict):\n'
        '            attack_flow = {\n'
        '                "src_ip": raw_flow.get("src_ip") or requested_ip,\n'
        '                "dst_ip": raw_flow.get("dst_ip"),\n'
        '                "ip_proto": raw_flow.get("ip_proto"),\n'
        '                "dst_port": raw_flow.get("dst_port"),\n'
        '            }\n'
        '        return self.execute_security_action(\n'
        '            host_ip=requested_ip, mac=mac,\n'
        '            action=ACTION_BLOCK_DEVICE if decision == "BLOCK_DEVICE" else ACTION_UNBLOCK_DEVICE,\n'
        '            request_id=request_id, reason=payload.get("reason") or "Shadow API verdict",\n'
        '            attack_flow=attack_flow)\n',
        "Shadow verdict dispatch",
    )
    files["traffic_monitor_merged.py"] = replace_once(
        files["traffic_monitor_merged.py"],
        '        trust_score=None, reason=None, mac=None\n',
        '        trust_score=None, reason=None, mac=None, attack_flow=None\n',
        "execute_security_action signature",
    )
    files["traffic_monitor_merged.py"] = replace_once(
        files["traffic_monitor_merged.py"],
        '                result = method(mac=mac, ip=host_ip, request_id=request_id,\n'
        '                                reason=reason)\n',
        '                result = method(mac=mac, ip=host_ip, request_id=request_id,\n'
        '                                reason=reason, attack_flow=attack_flow)\n',
        "Topology block_device invocation",
    )

    topo = files["topology_monitor.py"]
    if "def _device_active_flow_links(self, mac, ip=None, attack_flow=None):" in topo:
        raise RuntimeError("topology_monitor.py already appears patched; refusing a second patch")

    new_flow_method = '''    def _device_active_flow_links(self, mac, ip=None, attack_flow=None):
        """Return inter-switch edges for the exact recent attack flow only."""
        if not isinstance(attack_flow, dict):
            # Preserve legacy broad lookup for logical-quarantine callers;
            # physical BLOCK below rejects missing context instead of guessing.
            links = set()
            ip_value = str(ip).strip() if ip is not None else ""
            for flow in self.active_flows.values():
                if not isinstance(flow, dict):
                    continue
                if (mac not in (flow.get("src_mac"), flow.get("dst_mac"))
                        and ip_value not in (flow.get("src_ip"), flow.get("dst_ip"))):
                    continue
                path = flow.get("path") or []
                for index in range(len(path) - 1):
                    try:
                        edge = tuple(sorted((int(path[index]), int(path[index + 1]))))
                    except (TypeError, ValueError):
                        continue
                    if edge[0] != edge[1]:
                        links.add(edge)
            return links
        src_ip = str(attack_flow.get("src_ip") or ip or "").strip()
        dst_ip = str(attack_flow.get("dst_ip") or "").strip()
        try:
            protocol = int(attack_flow.get("ip_proto"))
        except (TypeError, ValueError):
            protocol = None
        try:
            dst_port = (None if attack_flow.get("dst_port") in (None, "")
                        else int(attack_flow.get("dst_port")))
        except (TypeError, ValueError):
            dst_port = None
        if not src_ip or not dst_ip or protocol not in (1, 6, 17):
            return set()

        candidates = []
        now = time.time()
        for flow in self.active_flows.values():
            if not isinstance(flow, dict):
                continue
            if (str(flow.get("src_ip") or "") != src_ip
                    or str(flow.get("dst_ip") or "") != dst_ip):
                continue
            try:
                if int(flow.get("ip_proto", -1)) != protocol:
                    continue
            except (TypeError, ValueError):
                continue
            if dst_port is not None:
                recorded_ports = (flow.get("tcp_dst_port") if protocol == 6
                                  else flow.get("udp_dst_port") if protocol == 17
                                  else 0)
                try:
                    if int(recorded_ports) != dst_port:
                        continue
                except (TypeError, ValueError):
                    continue
            try:
                last_seen = float(flow.get("last_seen", 0))
            except (TypeError, ValueError):
                continue
            if last_seen <= 0 or now - last_seen > 120:
                continue
            path = flow.get("path") or []
            edges = set()
            for index in range(len(path) - 1):
                try:
                    edge = tuple(sorted((int(path[index]), int(path[index + 1]))))
                except (TypeError, ValueError):
                    continue
                if edge[0] != edge[1]:
                    edges.add(edge)
            if edges:
                candidates.append((last_seen, edges))

        if not candidates:
            return set()
        # Flow identity (5-tuple as available) should select one path. If
        # duplicate records exist, use the freshest matching observation.
        candidates.sort(key=lambda item: item[0], reverse=True)
        return candidates[0][1]

'''
    topo = replace_method(
        topo,
        '    def _device_active_flow_links(self, mac, ip=None):\n',
        '    def _fail_device_flow_links(self, mac, record, recovery_after=None):\n',
        new_flow_method,
        "flow-to-link selector",
    )
    topo = replace_once(
        topo,
        '        links = self._device_active_flow_links(mac, record.get("ip"))\n',
        '        attack_flow = record.get("attack_flow")\n'
        '        if not isinstance(attack_flow, dict):\n'
        '            result = {"success": False, "status": "attack_flow_missing",\n'
        '                      "failed_links": [], "isolated_links": [],\n'
        '                      "preexisting_failures": [], "recovery_after": None,\n'
        '                      "restore_policy": "manual_only"}\n'
        '            record["security_link_failure"] = result\n'
        '            return result\n'
        '        links = self._device_active_flow_links(\n'
        '            mac, record.get("ip"), attack_flow)\n',
        "security link failure flow selection",
    )
    topo = replace_once(
        topo,
        '                       ("no_active_path" if not links else "partial_failure")),\n',
        '                       ("no_matching_attack_flow" if not links else "partial_failure")),\n',
        "specific no-matching-flow status",
    )
    topo = replace_once(
        topo,
        '            "mac": mac,\n'
        '            "macs": list(block_macs),\n'
        '            "ip": ip,\n',
        '            "mac": mac,\n'
        '            "macs": list(block_macs),\n'
        '            "ip": ip,\n'
        '            "attack_flow": attack_flow,\n',
        "block record metadata",
    )
    topo = replace_once(
        topo,
        '    def block_device(self, mac, ip=None, request_id=None, reason=None):\n',
        '    def block_device(self, mac, ip=None, request_id=None, reason=None, attack_flow=None):\n',
        "block_device signature",
    )

    # The observer previously skipped every later protocol/port flow for the
    # same source MAC and destination IP. Remove that overly broad suppression.
    topo = replace_once(
        topo,
        '        if any(isinstance(flow, dict) and flow.get("src_mac") == src_mac\n'
        '               and flow.get("dst_ip") == ip_pkt.dst\n'
        '               for flow in self.active_flows.values()):\n'
        '            return\n\n'
        '        protocol = int(ip_pkt.proto)\n'
        '        dst_port = int(tcp_pkt.dst_port) if tcp_pkt is not None else None\n',
        '        protocol = int(ip_pkt.proto)\n'
        '        dst_port = (int(tcp_pkt.dst_port) if tcp_pkt is not None else\n'
        '                    int(udp_pkt.dst_port) if udp_pkt is not None else None)\n',
        "active-flow duplicate suppression and UDP flow key",
    )

    # Do not collapse two distinct protocol/port flows into one active record.
    topo = replace_once(
        topo,
        '                if (existing.get("src_ip") == src_ip\n'
        '                        and existing.get("dst_ip") == dst_ip\n'
        '                        and existing.get("vlan_id") == vlan_id):\n',
        '                same_protocol = (\n'
        '                    existing.get("ip_proto") is None\n'
        '                    or flow_data.get("ip_proto") is None\n'
        '                    or existing.get("ip_proto") == flow_data.get("ip_proto")\n'
        '                )\n'
        '                same_ports = all(\n'
        '                    existing.get(field) is None\n'
        '                    or flow_data.get(field) is None\n'
        '                    or existing.get(field) == flow_data.get(field)\n'
        '                    for field in (\n'
        '                        "tcp_src_port", "tcp_dst_port",\n'
        '                        "udp_src_port", "udp_dst_port",\n'
        '                    )\n'
        '                )\n'
        '                if (existing.get("src_ip") == src_ip\n'
        '                        and existing.get("dst_ip") == dst_ip\n'
        '                        and existing.get("vlan_id") == vlan_id\n'
        '                        and same_protocol and same_ports):\n',
        "active-flow distinct-key merge condition",
    )

    # Flow merges must retain every field used to identify the attack flow.
    topo = replace_once(
        topo,
        '                    for field in ("ip_proto", "icmp_type"):\n',
        '                    for field in (\n'
        '                        "ip_proto", "icmp_type", "tcp_src_port",\n'
        '                        "tcp_dst_port", "udp_src_port", "udp_dst_port",\n'
        '                    ):\n',
        "active-flow metadata merge",
    )

    files["topology_monitor.py"] = topo

    # Validate all edits before writing any file.
    for name, text in files.items():
        compile(text, str(ROOT / name), "exec")

    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    backups = {}
    for name in files:
        path = ROOT / name
        backup = path.with_name(path.name + ".before-attack-flow-link-failure-" + stamp)
        shutil.copy2(path, backup)
        backups[name] = backup
    try:
        for name, text in files.items():
            (ROOT / name).write_text(text, encoding="utf-8")
    except Exception:
        for name, backup in backups.items():
            shutil.copy2(backup, ROOT / name)
        raise

    for name, backup in backups.items():
        print(f"Patched: {ROOT / name}")
        print(f"Backup:  {backup}")
    print("BLOCK now isolates all inter-switch edges in the exact matching recent attack-flow path.")
    print("No matching/complete path means no link is guessed or isolated.")
    print("Manual-only restore policy is unchanged. Restart Ryu to load these edits.")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(2)
