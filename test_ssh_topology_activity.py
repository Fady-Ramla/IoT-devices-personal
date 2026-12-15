#!/usr/bin/env python3
"""Regression checks for SSH activity and sanitized sshd audit visibility."""
import ast
import hashlib
import ipaddress
import os
import re
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent


def extract_function(source_path, function_name, class_name=None, namespace=None):
    tree = ast.parse(source_path.read_text(encoding="utf-8"), filename=str(source_path))
    parent = tree
    if class_name is not None:
        parent = next(node for node in tree.body
                      if isinstance(node, ast.ClassDef) and node.name == class_name)
    function = next(node for node in parent.body
                    if isinstance(node, ast.FunctionDef) and node.name == function_name)
    function.decorator_list = []
    module = ast.fix_missing_locations(ast.Module(body=[function], type_ignores=[]))
    scope = dict(namespace or {})
    exec(compile(module, str(source_path), "exec"), scope)
    return scope[function_name]


def test_ssh_openflow_counter_delta_marks_hosts_and_switch():
    handler = extract_function(
        ROOT / "topology_monitor.py", "flow_stats_reply_handler", "TopologyMonitor",
        {
            "ACTIVITY_TRACK_PRIORITY": 110,
            "HTTP_ACTIVITY_PORTS": frozenset({80, 443, 5000, 8080, 8081}),
            "SSH_ACTIVITY_PORT": 22,
            "SSH_ACTIVITY_PORTS": frozenset({22, 2222}),
            "SERVICE_ACTIVITY_PORTS": frozenset({53, 22, 2222, 80, 443, 5000, 8080, 8081}),
            "time": SimpleNamespace(time=lambda: 300.0),
        },
    )

    class Monitor:
        flow_stats_previous = {}
        switch_traffic_last_seen = {}
        ping_traffic_last_seen = {}
        host_traffic_last_seen = {}
        web_traffic_last_seen = {}
        ssh_traffic_last_seen = {}
        service_traffic_last_seen = {}
        active_flows = {
            "flow": {
                "src_ip": "10.10.40.36", "dst_ip": "10.10.20.4",
                "ip_proto": 6, "tcp_src_port": 49152, "tcp_dst_port": 22,
                "last_seen": 250.0,
            }
        }

    def reply(packets):
        stat = SimpleNamespace(
            priority=110, table_id=0, cookie=44,
            match={
                "ip_proto": 6, "ipv4_src": "10.10.40.36",
                "ipv4_dst": "10.10.20.4", "tcp_src": 49152, "tcp_dst": 22,
            },
            packet_count=packets, byte_count=packets * 64,
        )
        return SimpleNamespace(msg=SimpleNamespace(
            datapath=SimpleNamespace(id=5), body=[stat]
        ))

    monitor = Monitor()
    handler(monitor, reply(1))  # establish baseline
    handler(monitor, reply(3))  # only the delta marks actual SSH traffic
    assert monitor.switch_traffic_last_seen == {5: 300.0}
    assert monitor.ssh_traffic_last_seen == {
        "10.10.40.36": 300.0,
        "10.10.20.4": 300.0,
    }
    assert monitor.active_flows["flow"]["last_seen"] == 300.0
    assert monitor.web_traffic_last_seen == {}


def test_ssh_log_events_are_sanitized_and_map_client_server():
    source_path = ROOT / "runtime_network_api.py"
    parse_timestamp = extract_function(
        source_path, "_ssh_log_timestamp",
        namespace={
            "re": re, "datetime": datetime, "timezone": timezone, "time": time,
            "_parse_utc_timestamp": lambda value: datetime.fromisoformat(
                value.replace("Z", "+00:00")
            ),
        },
    )
    now = time.time()
    prefix = time.strftime("%b %d %H:%M:%S", time.localtime(now))
    with tempfile.TemporaryDirectory() as log_dir:
        log_path = Path(log_dir) / "secureiot-sshd-h4.log"
        log_path.write_text(
            f"{prefix} vm sshd[99]: Connection from 10.10.20.100 port 49152 on 10.10.20.4 port 22\n"
            f"{prefix} vm sshd[99]: Accepted password for private_user from 10.10.20.100 port 49152 ssh2\n"
            f"{prefix} vm sshd[99]: Failed password for private_user from 10.10.20.100 port 49153 ssh2\n",
            encoding="utf-8",
        )
        parser = extract_function(
            source_path, "_ssh_audit_events",
            namespace={
                "time": time, "os": os, "re": re, "hashlib": hashlib,
                "datetime": datetime, "timezone": timezone,
                "HOST_IPS": {"h38": "10.10.20.100", "h4": "10.10.20.4"},
                "SSH_AUDIT_LOG_DIR": str(log_dir),
                "SSH_ACTIVITY_PORT": 22,
                "SSH_AUDIT_LOG_MAX_BYTES": 256 * 1024,
                "SSH_AUDIT_EVENT_MAX_AGE": 24 * 60 * 60,
                "_ssh_log_timestamp": parse_timestamp,
            },
        )
        events = parser(now)

    assert [event["event_type"] for event in events] == [
        "connection_attempt", "login_success", "login_failure",
    ]
    assert all(event["source_host_id"] == "h38" for event in events)
    assert all(event["destination_host_id"] == "h4" for event in events)
    assert all(event["destination_port"] == 22 for event in events)
    assert all("private_user" not in repr(event) for event in events)
    assert all("password" not in event for event in events)
    assert all("log_file_mtime" not in event["timestamp_source"] for event in events)


def test_hosts_endpoint_adds_ssh_events_to_both_participants():
    source_path = ROOT / "runtime_network_api.py"
    now = time.time()
    event = {
        "event_id": "ssh_example", "event_type": "login_success",
        "auth_status": "success", "source_host_id": "h38",
        "destination_host_id": "h4", "source_ip": "10.10.20.100",
        "destination_ip": "10.10.20.4", "destination_port": 22,
        "timestamp": datetime.fromtimestamp(now, tz=timezone.utc).isoformat().replace("+00:00", "Z"),
    }
    active_path = extract_function(
        source_path, "_flow_activity_category",
        namespace={
            "HTTP_ACTIVITY_PORTS": frozenset({80, 443, 5000, 8080, 8081}),
            "SSH_ACTIVITY_PORT": 22,
            "SSH_ACTIVITY_PORTS": frozenset({22, 2222}),
            "LOAD_BALANCER_IP": "10.10.20.100",
        },
    )
    hosts = extract_function(
        source_path, "hosts", "RuntimeNetworkController",
        {
            "HOSTS": {"h36": {}, "h38": {}, "h4": {}},
            "HOST_IPS": {"h36": "10.10.40.36", "h38": "10.10.20.100", "h4": "10.10.20.4"},
            "HOST_VLANS": {"h36": 40, "h38": 20, "h4": 20},
            "HOST_SWITCHES": {"h36": "s6", "h38": "s2", "h4": "s2"},
            "SWITCH_DPIDS": {"s2": 2, "s6": 6},
            "TRAFFIC_ACTIVE_WINDOW": 8.0,
            "TELEMETRY_ACTIVE_WINDOW": 15.0,
            "time": time, "datetime": datetime, "timezone": timezone,
            "_flow_activity_category": active_path,
            "_ssh_audit_events": lambda: [dict(event)],
            "_parse_utc_timestamp": lambda value: (
                datetime.fromtimestamp(float(value), tz=timezone.utc)
                if isinstance(value, (int, float))
                else datetime.fromisoformat(str(value).replace("Z", "+00:00"))
            ),
            "_timestamp_is_recent": lambda value, age: (
                value is not None and 0 <= time.time() - float(value) <= age
            ),
            "_call": lambda obj, names, default=None: next(
                (getattr(obj, name)() for name in names
                 if callable(getattr(obj, name, None))), default
            ),
            "_ssh_path_info": lambda *args, **kwargs: {
                "path": [2], "path_source": "computed", "path_status": "active",
            },
            "_path_history": lambda *args, **kwargs: [],
            "compact": lambda value: value,
            "json_response": lambda value: value,
        },
    )

    class Topology:
        datapaths = {2: object(), 6: object()}
        vlan_port_map = {}
        ping_traffic_last_seen = {}
        web_traffic_last_seen = {}
        ssh_traffic_last_seen = {}

        def get_host_inventory(self):
            return {}

        def get_active_flow_paths(self):
            return []

    class Api:
        paths = {}
        iot_store = SimpleNamespace(devices=lambda: [])

        def _topology_status(self):
            return Topology(), {}

    rows = hosts(Api(), SimpleNamespace(GET={}))
    by_id = {row["host_id"]: row for row in rows}
    for host_id in ("h38", "h4"):
        assert by_id[host_id]["ssh_events"][0]["event_type"] == "login_success"
        assert by_id[host_id]["ssh_events"][0]["path"] == [2]
        assert by_id[host_id]["ssh_events"][0]["path_source"] == "computed"
        # Authentication history alone is not mislabeled as live data-plane activity.
        assert by_id[host_id]["traffic_active"] is False

    flow = {
        "src_ip": "10.10.40.36", "dst_ip": "10.10.20.100",
        "ip_proto": 6, "tcp_src_port": 49152, "tcp_dst_port": 2222,
        "path": [6, 2], "path_type": "gateway",
        "path_status": "active", "last_seen": now,
    }

    class LiveTopology(Topology):
        ssh_traffic_last_seen = {"10.10.40.36": now, "10.10.20.100": now}

        def get_active_flow_paths(self):
            return [flow]

    class LiveApi(Api):
        def _topology_status(self):
            return LiveTopology(), {}

    live_rows = hosts(LiveApi(), SimpleNamespace(GET={}))
    live_by_id = {row["host_id"]: row for row in live_rows}
    for host_id in ("h36", "h38"):
        assert live_by_id[host_id]["traffic_active"] is True
        assert live_by_id[host_id]["active_flows"][0]["traffic_category"] == "ssh"


def test_ssh_access_policy_drops_nonmanagement_vlan_traffic():
    purge_legacy_rules = extract_function(
        ROOT / "topology_monitor.py", "_purge_legacy_ssh_vlan_drop_rules",
        "TopologyMonitor",
        {
            "SSH_DENIED_VLANS": frozenset({10, 20, 30, 50}),
            "SSH_PROTECTED_SERVERS": {
                "h4": "10.10.20.4", "h20": "10.10.20.20",
            },
            "SSH_ACTIVITY_PORT": 22,
            "SSH_FRONTEND_PORT": 2222,
            "SSH_BACKEND_SOURCE_IP": "10.10.20.100",
            "SSH_FRONTEND_IP": "10.10.20.100",
            "SSH_FRONTEND_HOST_ID": "h38",
            "SSH_MANAGEMENT_HOSTS": {
                "h36": "10.10.40.36", "h37": "10.10.40.37",
            },
            "SSH_POLICY_PRIORITY": 49999,
            "OFPVID_PRESENT": 0x1000,
        },
    )
    install_policy = extract_function(
        ROOT / "topology_monitor.py", "_install_ssh_policy_rules", "TopologyMonitor",
        {
            "SSH_DENIED_VLANS": frozenset({10, 20, 30, 50}),
            "SSH_PROTECTED_SERVERS": {
                "h4": "10.10.20.4", "h20": "10.10.20.20",
            },
            "SSH_ACTIVITY_PORT": 22,
            "SSH_FRONTEND_PORT": 2222,
            "SSH_BACKEND_SOURCE_IP": "10.10.20.100",
            "SSH_FRONTEND_IP": "10.10.20.100",
            "SSH_FRONTEND_HOST_ID": "h38",
            "SSH_POLICY_PRIORITY": 49999,
            "SSH_MANAGEMENT_HOSTS": {
                "h36": "10.10.40.36", "h37": "10.10.40.37",
            },
            "OFPVID_NONE": 0,
            "OFPVID_PRESENT": 0x1000,
            "ipaddress": ipaddress,
        },
    )

    class Parser:
        @staticmethod
        def OFPMatch(**fields):
            return fields

        @staticmethod
        def OFPFlowMod(**fields):
            return fields

        @staticmethod
        def OFPActionOutput(port, max_len):
            return {"type": "output", "port": port, "max_len": max_len}

    class Monitor:
        vlan_port_map = {
            (2, 1): {"kind": "access", "vlan_id": 50, "host_id": "h21"},
            (2, 2): {"kind": "access", "vlan_id": 40, "host_id": "h36"},
            (2, 3): {"kind": "trunk", "vlan_id": None},
            (2, 4): {"kind": "access", "vlan_id": 20, "host_id": "h38"},
        }
        vlan_networks = {
            10: ipaddress.ip_network("10.10.10.0/24"),
            20: ipaddress.ip_network("10.10.20.0/24"),
            30: ipaddress.ip_network("10.10.30.0/24"),
            40: ipaddress.ip_network("10.10.40.0/24"),
            50: ipaddress.ip_network("10.10.50.0/24"),
        }
        ssh_policy_flows = {}
        ssh_policy_switches = set()
        ssh_policy_failed_switches = set()
        logger = SimpleNamespace(exception=lambda *args, **kwargs: None)

        def _purge_legacy_ssh_vlan_drop_rules(self, datapath):
            return purge_legacy_rules(self, datapath)

        def _add_flow(self, datapath, priority, match, actions, track_key=None):
            self.installed.append((priority, match, actions))

    monitor = Monitor()
    monitor.installed = []
    datapath = SimpleNamespace(
        id=2, ofproto_parser=Parser(),
        ofproto=SimpleNamespace(
            OFPFC_DELETE_STRICT=4, OFPP_ANY=0xFFFFFFFC,
            OFPG_ANY=0xFFFFFFFF, OFPP_CONTROLLER=0xFFFFFFFD,
            OFPCML_NO_BUFFER=0xFFFF),
        sent_messages=[],
    )
    datapath.send_msg = datapath.sent_messages.append
    assert install_policy(monitor, datapath) is True
    assert len(monitor.installed) == 44  # final frontend-aware subnet guards
    assert len(datapath.sent_messages) == 22  # old subnet and VLAN-tagged drops
    assert all(message["priority"] == 49999
               and message["command"] == 4
               for message in datapath.sent_messages)
    assert all(priority == 49999 for priority, _match, _actions in monitor.installed)
    assert {match["ipv4_dst"] for _, match, _ in monitor.installed
            if "ipv4_dst" in match} == {
        "10.10.20.4", "10.10.20.20", "10.10.20.100",
    }
    assert all(match["ip_proto"] == 6 and match["tcp_dst"] in {22, 2222}
               for _, match, _ in monitor.installed)
    assert sum(match["eth_type"] == 0x86DD
               for _, match, _ in monitor.installed) == 3
    access_rules = [match for _, match, _ in monitor.installed
                    if match["in_port"] == 1]
    frontend_rules = [match for _, match, _ in monitor.installed
                      if match["in_port"] == 4]
    trunk_rules = [match for _, match, _ in monitor.installed
                   if match["in_port"] == 3]
    assert len(access_rules) == 4
    assert len(frontend_rules) == 2
    assert len(trunk_rules) == 35
    assert all(match["vlan_vid"] == 0 for match in access_rules)
    assert all(match["vlan_vid"] == 0 for match in frontend_rules)
    assert all("vlan_vid" not in match for match in trunk_rules)
    h36 = ipaddress.ip_address("10.10.40.36")
    h37 = ipaddress.ip_address("10.10.40.37")
    lb_address = ipaddress.ip_address("10.10.20.100")
    for match in trunk_rules:
        network = ipaddress.ip_network(
            "%s/%s" % match["ipv4_src"], strict=False
        )
        if match["tcp_dst"] == 22:
            assert lb_address not in network
        else:
            assert h36 not in network and h37 not in network
    assert all(match["tcp_dst"] in {22, 2222} for match in access_rules
               if match["eth_type"] == 0x0800 and match["in_port"] == 1)
    management_rules = [match for _, match, _ in monitor.installed
                        if match["in_port"] == 2]
    assert not any(match["tcp_dst"] == 2222 for match in management_rules)
    assert any(match.get("tcp_dst") == 2222 and match.get("ipv4_dst") == "10.10.20.100"
               for match in access_rules)
    assert not any(match.get("ipv4_dst") in {"10.10.20.4", "10.10.20.20"}
                   for match in frontend_rules)
    assert all(match["tcp_dst"] == 2222 for match in frontend_rules
               if match["eth_type"] == 0x0800)
    assert all(len(actions) == 1 and actions[0]["type"] == "output"
               and actions[0]["port"] == 0xFFFFFFFD
               for _priority, match, actions in monitor.installed
               if match["eth_type"] == 0x0800)
    assert all(actions == [] for _priority, match, actions in monitor.installed
               if match["eth_type"] == 0x86DD)
    assert monitor.ssh_policy_switches == {2}


def test_ssh_denial_audit_is_bounded_and_installs_exact_drop_cache():
    source_path = ROOT / "topology_monitor.py"
    namespace = {
        "SSH_DENIED_VLANS": frozenset({10, 20, 30, 50}),
        "SSH_MANAGEMENT_HOSTS": {
            "h36": "10.10.40.36", "h37": "10.10.40.37",
        },
        "SSH_PROTECTED_SERVERS": {
            "h4": "10.10.20.4", "h20": "10.10.20.20",
        },
        "SSH_ACTIVITY_PORT": 22,
        "SSH_FRONTEND_PORT": 2222,
        "SSH_FRONTEND_IP": "10.10.20.100",
        "SSH_FRONTEND_HOST_ID": "h38",
        "SSH_BACKEND_SOURCE_IP": "10.10.20.100",
        "SSH_DENY_CACHE_PRIORITY": 50001,
        "SSH_DENY_CACHE_IDLE_TIMEOUT": 30,
        "SSH_DENY_CACHE_HARD_TIMEOUT": 300,
        "SSH_DENY_AUDIT_INTERVAL": 5,
        "ipaddress": ipaddress,
        "time": time,
    }
    is_denied = extract_function(
        source_path, "_is_ssh_policy_denial", "TopologyMonitor", namespace)
    audit = extract_function(
        source_path, "_audit_denied_ssh_packet", "TopologyMonitor", namespace)

    class Parser:
        @staticmethod
        def OFPMatch(**fields):
            return fields

    class Monitor:
        _is_ssh_policy_denial = is_denied
        _audit_denied_ssh_packet = audit
        vlan_port_map = {
            (2, 1): {"kind": "access", "vlan_id": 50, "host_id": "h21"},
            (2, 2): {"kind": "access", "vlan_id": 40, "host_id": "h36"},
            (2, 3): {"kind": "access", "vlan_id": 20, "host_id": "h38"},
        }
        vlan_networks = {
            10: ipaddress.ip_network("10.10.10.0/24"),
            20: ipaddress.ip_network("10.10.20.0/24"),
            30: ipaddress.ip_network("10.10.30.0/24"),
            40: ipaddress.ip_network("10.10.40.0/24"),
            50: ipaddress.ip_network("10.10.50.0/24"),
        }

        def __init__(self):
            self.firewall_events = []
            self.ssh_deny_audit_last_seen = {}
            self.installed = []
            self.logger = SimpleNamespace(
                warning=lambda *args, **kwargs: None,
                exception=lambda *args, **kwargs: None,
            )

        def _add_flow(self, datapath, priority, match, actions,
                      idle_timeout=0, hard_timeout=0, track_key=None):
            self.installed.append((priority, match, actions,
                                   idle_timeout, hard_timeout, track_key))

    monitor = Monitor()
    datapath = SimpleNamespace(id=2, ofproto_parser=Parser())
    ip_pkt = SimpleNamespace(proto=6, src="10.10.10.21", dst="10.10.20.4")
    tcp_pkt = SimpleNamespace(src_port=49152, dst_port=22)
    assert monitor._audit_denied_ssh_packet(datapath, 1, ip_pkt, tcp_pkt) is True
    assert monitor._audit_denied_ssh_packet(datapath, 1, ip_pkt, tcp_pkt) is True
    assert len(monitor.firewall_events) == 1
    event = monitor.firewall_events[0]
    assert event["event_type"] == "ssh_access_denied"
    assert event["action"] == "DROP"
    assert event["source_ip"] == "10.10.10.21"
    assert event["destination_host_id"] == "h4"
    assert event["destination_port"] == 22
    assert len(monitor.installed) == 2
    priority, match, actions, idle_timeout, hard_timeout, track_key = monitor.installed[0]
    assert priority == 50001 and actions == []
    assert match["in_port"] == 1 and match["ipv4_src"] == "10.10.10.21"
    assert match["ipv4_dst"] == "10.10.20.4" and match["tcp_src"] == 49152
    assert idle_timeout == 30 and hard_timeout == 300 and track_key is None
    frontend_ip = SimpleNamespace(proto=6, src="10.10.50.21", dst="10.10.20.100")
    frontend_tcp = SimpleNamespace(src_port=49153, dst_port=2222)
    assert monitor._audit_denied_ssh_packet(datapath, 1, frontend_ip, frontend_tcp) is True
    assert len(monitor.firewall_events) == 2
    assert monitor.firewall_events[-1]["destination_host_id"] == "h38"
    assert monitor.firewall_events[-1]["destination_port"] == 2222
    assert monitor.firewall_events[-1]["rule_id"] == "ssh-frontend-nonmanagement-drop-h38"
    assert monitor.installed[-1][1]["tcp_dst"] == 2222

    direct_admin_ip = SimpleNamespace(proto=6, src="10.10.40.36", dst="10.10.20.4")
    assert monitor._is_ssh_policy_denial(
        datapath, 2, direct_admin_ip, tcp_pkt) is True
    allowed_front_ip = SimpleNamespace(proto=6, src="10.10.40.36", dst="10.10.20.100")
    allowed_front_tcp = SimpleNamespace(src_port=49154, dst_port=2222)
    assert monitor._is_ssh_policy_denial(
        datapath, 2, allowed_front_ip, allowed_front_tcp) is False
    backend_ip = SimpleNamespace(proto=6, src="10.10.20.100", dst="10.10.20.4")
    assert monitor._is_ssh_policy_denial(datapath, 3, backend_ip, tcp_pkt) is False


def test_gateway_ssh_allowlist_is_exact_and_preserves_other_it_services():
    source_path = ROOT / "mininet" / "configure_gateway.py"
    tree = ast.parse(source_path.read_text(encoding="utf-8"))
    assignment = next(
        node for node in tree.body
        if isinstance(node, ast.Assign)
        and any(isinstance(target, ast.Name) and target.id == "FORWARD_RULES"
                for target in node.targets)
    )
    # FORWARD_RULES includes a starred, generated Tailscale rule tuple. The
    # static SSH and service allowlist assertions below only need literal rules.
    rules = [ast.literal_eval(item) for item in assignment.value.elts
             if not isinstance(item, ast.Starred)]
    ssh_rules = [rule for rule in rules if "--dport 2222" in rule]
    actual_pairs = set()
    for rule in ssh_rules:
        fields = rule.split()
        actual_pairs.add((fields[fields.index("-s") + 1],
                          fields[fields.index("-d") + 1]))
    assert actual_pairs == {
        ("10.10.40.36/32", "10.10.20.100/32"),
        ("10.10.40.37/32", "10.10.20.100/32"),
    }
    assert not any("--dport 22 " in rule for rule in rules)
    application_rule = next(rule for rule in rules
                            if "--dports 443,5000" in rule)
    assert "22" not in application_rule


def test_load_balancer_api_exposes_ssh_frontend_separately_from_aggregates():
    source_path = ROOT / "runtime_network_api.py"
    service_pairs = {
        "dns": {"primary": "h1", "backup": "h17", "port": 53},
        "http_api": {"primary": "h2", "backup": "h18", "port": 5000},
        "https": {"primary": "h3", "backup": "h19", "port": 443},
        "ssh": {"primary": "h4", "backup": "h20", "port": 22},
    }
    aggregate_fn = extract_function(
        source_path, "_aggregate_load_balancer_stats", "RuntimeNetworkController",
        {"SERVICE_PAIRS": service_pairs, "LOAD_BALANCER_IP": "10.10.20.100"},
    )
    endpoint = extract_function(
        source_path, "load_balancer", "RuntimeNetworkController",
        {
            "LOAD_BALANCER_CONFIG": {"host": "h38", "frontends": (5000, 443, 2222)},
            "LOAD_BALANCER_IP": "10.10.20.100",
            "json_response": lambda value: value,
        },
    )
    snapshots = {}
    for service, backends in {
        "dns": ["10.10.30.2:53", "10.10.30.17:53"],
        "http_api": ["10.10.20.2:5000", "10.10.20.18:5000"],
        "https": ["10.10.20.3:443", "10.10.20.19:443"],
        "ssh": ["10.10.20.4:22", "10.10.20.20:22"],
    }.items():
        snapshots[service] = {
            "backends": backends, "healthy_backends": backends,
            "failed_backends": [], "backend_requests": {b: 1 for b in backends},
            "requests_total": 2, "requests_active": 0, "backend_failovers": 0,
            "failure_events_total": 0, "active_failures": 0, "recovery_events": 0,
            "health_checks_performed": True, "last_health_check": 123.0,
        }
    snapshots["ssh"].update({
        "strategy": "primary-backup", "listen_port": 2222,
        "last_backend": "10.10.20.4:22", "backend_failovers": 1,
    })
    controller = SimpleNamespace(
        _load_balancer_stats_by_service=lambda: snapshots,
        _lb_metrics_baseline={},
    )
    aggregate = aggregate_fn(controller)
    response = endpoint(
        SimpleNamespace(_aggregate_load_balancer_stats=lambda: aggregate),
        SimpleNamespace(GET={}),
    )
    assert set(response["services"]) == {"dns", "http_api", "https", "ssh"}
    assert response["requests_total"] == 8
    assert response["ssh_frontend"]["strategy"] == "primary-backup"
    assert response["ssh_frontend"]["primary"] == "h4"
    assert response["ssh_frontend"]["standby"] == "h20"
    assert response["ssh_frontend"]["listen_host"] == "10.10.20.100"
    assert response["ssh_frontend"]["listen_port"] == 2222
    assert response["ssh_frontend"]["backend_failovers"] == 1
    assert response["ssh_frontend"]["backends"] == [
        "10.10.20.4:22", "10.10.20.20:22",
    ]


def test_ssh_frontend_restart_pattern_matches_listener_command():
    pattern = r"[l]oad_balancer.py.*--listen-port 2222"
    listener_command = (
        "python3 /project/mininet/load_balancer.py --listen-host 10.10.20.100 "
        "--listen-port 2222 --backends 10.10.20.4:22,10.10.20.20:22"
    )
    assert re.search(pattern, listener_command)
    for relative_path in (
            "mininet/Real_network_topology.py",
            "mininet/Real_network_topology_http_feature_candidate.py"):
        source = (ROOT / relative_path).read_text(encoding="utf-8")
        assert "pkill -f '%s'" % pattern in source
        assert "Could not stop existing SSH load balancer on h38:2222" in source


if __name__ == "__main__":
    test_ssh_openflow_counter_delta_marks_hosts_and_switch()
    test_ssh_log_events_are_sanitized_and_map_client_server()
    test_hosts_endpoint_adds_ssh_events_to_both_participants()
    test_ssh_access_policy_drops_nonmanagement_vlan_traffic()
    test_ssh_denial_audit_is_bounded_and_installs_exact_drop_cache()
    test_gateway_ssh_allowlist_is_exact_and_preserves_other_it_services()
    test_load_balancer_api_exposes_ssh_frontend_separately_from_aggregates()
    test_ssh_frontend_restart_pattern_matches_listener_command()
    print("PASS: SSH host allow-list, SDN deny audit, counters, and gateway ACL")
