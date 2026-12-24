# ================================================================
# TrustFlow - Topology Monitor  
#
# Responsibilities:
#   - Discover OpenFlow switches
#   - Discover physical inter-switch links using LLDP
#   - Detect link / switch failure fast (PortStatus + LLDP timeout)
#   - Maintain Physical graph and Operational graph (NetworkX)
#   - Learn directly connected hosts, handle ARP
#   - Known unicast: PathEngine decision on the OPERATIONAL graph
#   - Broadcast / unknown unicast: CLFF (no OFPP_FLOOD, no STP)
#   - Flush stale forwarding rules after a link is lost
#   - Notify other components with EventTopologyChanged
#
# Architecture:
#   TopologyMonitor OWNS ALL FORWARDING.
#   TrafficMonitorMerged MUST NOT send forwarding PacketOuts.
#
#   Physical graph     = what physically exists (LLDP reality)
#   Operational graph  = what routing/CLFF may currently use
#                        (physical minus physical and security-isolated links)
# ================================================================

import ipaddress
import json
import os
from pathlib import Path
import time
import re

import networkx as nx

from path_engine import PathEngine

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller import event as controller_event
from ryu.controller.handler import (
    CONFIG_DISPATCHER,
    MAIN_DISPATCHER,
    DEAD_DISPATCHER,
    set_ev_cls,
)
from ryu.ofproto import ofproto_v1_3
from ryu.lib import hub
from ryu.lib.packet import (
    packet,
    ethernet,
    arp,
    icmp,
    ipv4,
    ipv6,
    tcp,
    udp,
    vlan,
)

try:
    from ryu.lib.packet import lldp
except ImportError:
    lldp = None

try:
    from clff_engine import CLFFEngine
except ImportError:
    CLFFEngine = None
try:
    from vlan_config_38host import HOSTS, SERVICE_PAIRS, LOAD_BALANCER, host_ip
except ImportError:
    try:
        from mininet.vlan_config_38host import HOSTS, SERVICE_PAIRS, LOAD_BALANCER, host_ip
    except ImportError:
        HOSTS = {}
        SERVICE_PAIRS = {
            "dns": {"primary": "h1", "backup": "h17", "port": 53, "vlan": 30},
            "http_api": {"primary": "h2", "backup": "h18", "port": 5000, "vlan": 20},
            "https": {"primary": "h3", "backup": "h19", "port": 443, "vlan": 20},
            "ssh": {"primary": "h4", "backup": "h20", "port": 2222, "vlan": 20},
        }
        LOAD_BALANCER = {"host": "h38", "frontends": (53, 5000, 443, 2222)}
        def host_ip(host):
            return {"h1": "10.10.30.2", "h2": "10.10.20.2", "h3": "10.10.20.3",
                    "h4": "10.10.20.4", "h17": "10.10.30.17", "h18": "10.10.20.8",
                    "h19": "10.10.20.19", "h20": "10.10.20.20", "h38": "10.10.20.100"}.get(host)
SERVICE_BLOCK_PRIORITY = 50010
ENDPOINT_BLOCK_PRIORITY = 50020
EMERGENCY_FAILOVER_PRIORITY = 50030
HOST_FLOW_IDLE_TIMEOUT = 30
HOST_FLOW_HARD_TIMEOUT = 0
LINK_AUTO_RECOVERY_SECONDS = float(os.getenv("LINK_AUTO_RECOVERY_SECONDS", "30"))
MANUAL_LINK_RESTORE_FILE = os.getenv(
    "SECUREIOT_MANUAL_LINK_RESTORE_FILE",
    "/tmp/secureiot-manual-link-restore.json",
)


# ================================================================
# Constants
# ================================================================

LLDP_INTERVAL = 3
LLDP_STALE_TIMEOUT = 9          # 3 x interval (PortStatus is the fast path)

LLDP_MAC = "01:80:c2:00:00:0e"

EXPECTED_SWITCHES = int(os.getenv("EXPECTED_SWITCHES", "6"))
EXPECTED_PHYSICAL_LINKS = int(os.getenv("EXPECTED_PHYSICAL_LINKS", "12"))
EXPECTED_SWITCH_NAMES = {"s1", "s2", "s3", "s4", "s5", "s6"}
EXPECTED_VLAN_NETWORKS = {
    10: "10.10.10.0/24",
    20: "10.10.20.0/24",
    30: "10.10.30.0/24",
    40: "10.10.40.0/24",
    50: "10.10.50.0/24",
}
EXPECTED_ENDPOINTS_BY_VLAN = {10: 12, 20: 7, 30: 2, 40: 2, 50: 15}
ALLOWED_VLANS = frozenset(
    int(value) for value in os.getenv("SECUREIOT_ALLOWED_VLANS", "10,20,30,40,50").split(",")
)
if ALLOWED_VLANS != frozenset(EXPECTED_VLAN_NETWORKS):
    raise RuntimeError("TrustFlow 38-host controller requires VLANs 10,20,30,40,50")
VLAN_PORT_MAP_FILE = Path(os.getenv(
    "SECUREIOT_VLAN_PORT_MAP",
    str(Path(__file__).resolve().parent / "New_Datasets" / "config" / "vlan_port_map.json"),
))
OFPVID_PRESENT = 0x1000
OFPVID_NONE = 0x0000
VLAN_PORT_MAP_POLL_INTERVAL = 1
LB_HEALTH_POLL_INTERVAL = 2
LB_HEALTH_TIMEOUT = 5
LB_HEALTH_STARTUP_GRACE = 20
LB_HEALTH_STATS_FILES = {
    5000: "/tmp/secureiot-lb-http-stats.json",
    443: "/tmp/secureiot-lb-https-stats.json",
    2222: "/tmp/secureiot-lb-ssh-stats.json",
    53: "/tmp/secureiot-lb-dns-stats.json",
}

NORMAL_PRIORITY = 10
REROUTE_PRIORITY = 100
ACTIVITY_TRACK_PRIORITY = 110
DEVICE_BLOCK_PRIORITY = 50000
HTTP_ACTIVITY_PORTS = frozenset(
    int(value) for value in os.getenv(
        "SECUREIOT_HTTP_ACTIVITY_PORTS", "80,443,5000,8080,8081"
    ).split(",") if value.strip()
)
DNS_ACTIVITY_PORTS = frozenset({53})
SSH_ACTIVITY_PORT = 2222
# SSH clients use the dedicated h38 TCP frontend and backend service port.
SSH_FRONTEND_HOST_ID = "h38"
SSH_FRONTEND_IP = "10.10.20.100"
VIP_TAKEOVER_MAC = "02:00:00:20:00:64"
SSH_FRONTEND_PORT = 2222
SSH_BACKEND_SOURCE_IP = SSH_FRONTEND_IP
SSH_ACTIVITY_PORTS = frozenset({SSH_ACTIVITY_PORT, SSH_FRONTEND_PORT})
SERVICE_ACTIVITY_PORTS = frozenset(
    HTTP_ACTIVITY_PORTS | SSH_ACTIVITY_PORTS | DNS_ACTIVITY_PORTS
)
SSH_MANAGEMENT_VLAN = 40
SSH_MANAGEMENT_HOSTS = {
    "h36": "10.10.40.36",
    "h37": "10.10.40.37",
}
SSH_PROTECTED_SERVERS = {
    "h4": "10.10.20.4",
    "h20": "10.10.20.20",
}
SSH_DENIED_VLANS = frozenset(ALLOWED_VLANS - {SSH_MANAGEMENT_VLAN})
SSH_POLICY_PRIORITY = DEVICE_BLOCK_PRIORITY - 1
SSH_DENY_CACHE_PRIORITY = DEVICE_BLOCK_PRIORITY + 1
SSH_DENY_CACHE_IDLE_TIMEOUT = 30
SSH_DENY_CACHE_HARD_TIMEOUT = 300
SSH_DENY_AUDIT_INTERVAL = 5
HOST_FLOW_IDLE_TIMEOUT = 30
# Production behavior remains unchanged when this is unset. During a
# packet-in dataset collection run, a small positive hard timeout makes
# learned forwarding rules expire and lets subsequent packets reach Ryu again.
HOST_FLOW_HARD_TIMEOUT = int(os.getenv(
    "SECUREIOT_PACKETIN_COLLECTION_HARD_TIMEOUT", "0"
))
if HOST_FLOW_HARD_TIMEOUT < 0:
    raise RuntimeError("SECUREIOT_PACKETIN_COLLECTION_HARD_TIMEOUT must be >= 0")
# In collection mode, mirror forwarded packets to the controller while still
# sending them to their normal output port. This preserves application traffic
# and lets TrafficMonitorMerged build genuine packet-in windows.
PACKETIN_COLLECTION_MIRROR = os.getenv(
    "SECUREIOT_PACKETIN_COLLECTION_MIRROR", "0"
) == "1"
_mirror_macs = {
    value.strip().lower()
    for value in os.getenv("SECUREIOT_PACKETIN_COLLECTION_SOURCE_MACS", "").split(",")
    if value.strip()
}
PACKETIN_COLLECTION_SOURCE_MACS = frozenset(_mirror_macs)

ETH_TYPE_LLDP = 0x88CC
ETH_TYPE_ARP = 0x0806

CLFF_PACKET_STATE_TIMEOUT = 5
PORT_STATS_INTERVAL = 5
HOST_TRAFFIC_ACTIVE_WINDOW = 15
LINK_CAPACITY_BPS = 10_000_000
CONGESTION_REEVAL_INTERVAL = 5
CONGESTION_REROUTE_COOLDOWN = 15


# ================================================================
# Custom Ryu Events
# ================================================================

class EventRerouteHost(controller_event.EventBase):
    """Request host rerouting (sent by TrafficMonitorMerged)."""

    def __init__(self, host_ip, request_id=None):
        super(EventRerouteHost, self).__init__()
        self.host_ip = host_ip
        self.request_id = request_id


class EventTopologyChanged(controller_event.EventBase):
    """
    Sent when the PHYSICAL topology really changed (after baseline).
    Consumed by ResilienceEngine; path selection is delegated to PathEngine.

    added / removed: sets of (dpid_a, dpid_b) sorted tuples.
    """

    def __init__(
        self,
        old_signature,
        new_signature,
        added=None,
        removed=None,
        topology_ready=None
    ):
        super(EventTopologyChanged, self).__init__()
        self.old_signature = old_signature
        self.new_signature = new_signature
        self.added = set(added or set())
        self.removed = set(removed or set())

        # Aliases for compatibility with resilience/path components.
        self.previous_signature = old_signature
        self.current_signature = new_signature
        self.recovered_links = self.added
        self.failed_links = self.removed
        self.topology_ready = topology_ready


class EventPacketInObserved(controller_event.EventBase):
    """Packet-In observed by the forwarding owner for telemetry collection."""

    def __init__(self, msg):
        super(EventPacketInObserved, self).__init__()
        self.msg = msg


# ================================================================
# Topology Monitor
# ================================================================

class TopologyMonitor(app_manager.RyuApp):
    VIP_FLOW_IDLE_TIMEOUT = 60
    VIP_FLOW_HARD_TIMEOUT = 300
    VIP_TAKEOVER_PRIORITY = 49990
    # Directional takeover flows must beat SSH policy (49999) and the
    # deny-cache flows (50001), while dispatch PacketIns stay at 49990.
    VIP_STEERING_PRIORITY = 50002
    VIP_SERVICES = {
        ("10.10.20.100", 20, 6, 5000), ("10.10.20.100", 20, 6, 443),
        ("10.10.20.100", 20, 6, 2222), ("10.10.30.100", 30, 6, 53),
        ("10.10.30.100", 30, 17, 53),
    }
    VIP_DISPATCH_SERVICES = {
        ("10.10.20.100", 20, 6, 5000), ("10.10.20.100", 20, 6, 443),
        ("10.10.20.100", 20, 6, 2222), ("10.10.20.100", 20, 6, 53),
        ("10.10.20.100", 20, 17, 53),
    }

    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    _CONTEXTS = {}

    _EVENTS = [EventTopologyChanged, EventPacketInObserved]

    def __init__(self, *args, **kwargs):
        super(TopologyMonitor, self).__init__(*args, **kwargs)

        self.datapaths = {}

        # Physical topology (reality).
        self.graph = nx.Graph()

        # Operational topology (what routing may use).
        self.operational_graph = nx.Graph()
        self.path_engine = PathEngine(self.operational_graph)

        # Links temporarily removed from routing (sorted tuples).
        self.isolated_links = set()

        # Logical quarantine owned by Security BLOCKs, independent of
        # physically isolated links so UNBLOCK cannot revive a real failure.
        # edge -> set of device MACs that currently quarantine the edge.
        self.security_quarantined_links = {}
        self.security_original_flow_paths = {}

        # Physical links, sorted tuples.
        self.edges = set()
        # Recently disconnected links retained for /topology/links.  This is
        # API history only; routing continues to use graph/operational_graph.
        self.disconnected_links = set()
        self.known_link_to_port = {}

        # (dpid, port) -> (remote_dpid, remote_port)
        self.port_to_link = {}

        # (dpid, remote_dpid) -> (local_port, remote_port)
        self.link_to_port = {}

        # Every port that was EVER seen carrying LLDP. Never removed,
        # so a dead inter-switch port is never mistaken for a host port.
        self.known_switch_ports = set()

        # Raw LLDP observations.
        self.lldp_links = {}

        # (dpid, port_no) -> name / hardware address from PortDesc.
        self.port_desc = {}
        self.port_hw_addr = {}

        # Keep the exact endpoints while a link is administratively isolated.
        # LLDP mappings disappear after OFPPortMod disables the ports.
        # edge -> ((dpid_a, port_a), (dpid_b, port_b))
        self.isolated_link_ports = {}
        # Timers are used only for administratively isolated links, never for
        # physical failures detected by PortStatus/LLDP.
        self.isolated_link_recovery_timers = {}

        # PortStats samples used by link-utilization path selection.
        self.port_stats_previous = {}
        # Recent selected data-plane activity for the public traffic_active
        # signal: ICMP echo, HTTP/Load Balancer, and SSH traffic.
        self.switch_traffic_last_seen = {}
        self.ping_traffic_last_seen = {}
        self.host_traffic_last_seen = {}
        self.web_traffic_last_seen = {}
        self.ssh_traffic_last_seen = {}
        self.service_traffic_last_seen = {}
        self.flow_stats_previous = {}

        # Topology state.
        self.topology_signature = None
        self.topology_change_count = 0
        self.topology_ready = False
        self.full_topology_discovered = False   # baseline reached once

        # Hosts.
        self.host_location = {}
        self.ip_to_mac = {}
        self.mac_to_ip = {}
        self.mac_vlan = {}
        self.ip_vlan = {}

        # Fail-closed VLAN membership learned from Mininet's atomic port map.
        self.vlan_port_map = {}
        self.vlan_networks = {}
        self.vlan_map_ready = False
        self.vlan_map_topology_id = None

        # Explicit Security blocks keyed by normalized source MAC.
        # IP is retained only for audit; enforcement matches eth_src.
        self.blocked_devices = {}
        self.blocked_services = {}
        self.blocked_endpoints = {}
        self.blocked_lb_services = {}
        self.emergency_failover_flows = []
        self._security_pending_lock = hub.Semaphore(1)
        self._security_xid_transactions = {}
        self._security_openflow_timeout = max(0.01, float(os.getenv("SECURITY_OPENFLOW_TIMEOUT", "2.0")))
        self.vip_takeover_active = False
        self.vip_takeover_reasons = set()
        self.vip_takeover_dispatch = {}
        self.vip_takeover_flows = {}
        self.lb_health_takeover_active = False
        self.lb_health_failed_ports = set()
        self.lb_health_states = {}
        self.lb_health_started_at = time.monotonic()
        # High-priority OpenFlow guards enforce the SSH frontend/backend path.
        # Keys are (dpid, rule-key); values are the exact matches to delete on
        # VLAN-map refresh. Device-wide blocks retain a higher priority.
        self.ssh_policy_flows = {}
        self.ssh_policy_switches = set()
        self.ssh_policy_failed_switches = set()
        self.ssh_deny_audit_last_seen = {}
        # Dashboard-facing firewall history.  Keep this separate from Ryu's
        # internal event queue and from forwarding-flow bookkeeping.
        self.firewall_events = []

        # Active host-to-host flows (for rerouting).
        self.active_flows = {}
        # Data-plane path timeline for the dashboard; retained for this
        # controller run and bounded so repeated experiments cannot grow it forever.
        self.path_history = []
        self.path_history_sequence = 0
        self.topology_events = []
        self.congestion_last_reroute = {}

        # Forwarding rules we installed, so they can be flushed:
        #   (dpid, priority, key) -> match
        self.installed_flows = {}

        # CLFF.
        if CLFFEngine is not None:
            self.clff = CLFFEngine(logger=self.logger)
        else:
            self.clff = None

        self._clff_valid = False
        self.clff_packet_state = {}
        self._clff_last_rebuild_at = None
        self._clff_last_rebuild_reason = None
        self._clff_last_error = None

        self.manual_link_restore_thread = hub.spawn(self._manual_link_restore_loop)
        self.lldp_thread = hub.spawn(self._lldp_loop)
        self.port_stats_thread = hub.spawn(self._port_stats_loop)
        # Gateway internal OVS ports are created by Mininet after the
        # switches connect. Re-request PortDesc so they become known host
        # ports instead of remaining invisible to reactive forwarding.
        self.port_desc_thread = hub.spawn(self._port_desc_loop)
        self.congestion_thread = hub.spawn(
            self._congestion_reoptimization_loop
        )
        self.vlan_map_thread = hub.spawn(self._vlan_port_map_loop)
        self.lb_health_thread = hub.spawn(self._lb_health_loop)

        self.logger.info("TopologyMonitor initialized")
        self.logger.info("Forwarding owner: TopologyMonitor")
        self.logger.info("CLFF: %s",
                         "available" if self.clff else "NOT available")

    def _lb_health_is_healthy(self, stats_file, now=None):
        """Return whether an LB heartbeat is recent; missing/bad JSON is down."""
        try:
            payload = json.loads(Path(stats_file).read_text(encoding="utf-8"))
            heartbeat = float(payload.get("heartbeat_at", 0))
        except (OSError, TypeError, ValueError, json.JSONDecodeError):
            return False
        now = time.time() if now is None else float(now)
        age = now - heartbeat
        return 0 <= age <= LB_HEALTH_TIMEOUT

    def _lb_health_loop(self):
        """Detect stale service LB heartbeats and steer new flows via VIPs."""
        while True:
            try:
                if not self.vlan_map_ready or not self.full_topology_discovered:
                    hub.sleep(LB_HEALTH_POLL_INTERVAL)
                    continue

                now = time.time()
                elapsed = time.monotonic() - self.lb_health_started_at
                for port, stats_file in LB_HEALTH_STATS_FILES.items():
                    healthy = self._lb_health_is_healthy(stats_file, now)
                    if (
                        port not in self.lb_health_states
                        and not healthy
                        and elapsed < LB_HEALTH_STARTUP_GRACE
                    ):
                        continue
                    self.lb_health_states[port] = healthy

                self.lb_health_failed_ports = {
                    port for port, healthy in self.lb_health_states.items()
                    if not healthy
                }
                if self.lb_health_failed_ports:
                    result = self.activate_vip_takeover(reason="lb_health")
                    if result.get("success"):
                        self.lb_health_takeover_active = True
                    else:
                        self.logger.warning(
                            "LB health VIP takeover pending: ports=%s result=%s",
                            sorted(self.lb_health_failed_ports), result,
                        )
                elif self.lb_health_takeover_active:
                    result = self.deactivate_vip_takeover(reason="lb_health")
                    if result.get("success"):
                        self.lb_health_takeover_active = False
                    else:
                        self.logger.warning(
                            "LB health VIP takeover cleanup pending: %s", result,
                        )
            except Exception:
                self.logger.exception("Load-balancer health monitor failed")
            hub.sleep(LB_HEALTH_POLL_INTERVAL)

    def _vlan_port_map_loop(self):
        last_signature = None
        while True:
            try:
                stat = VLAN_PORT_MAP_FILE.stat()
                signature = (stat.st_mtime_ns, stat.st_size)
                if signature != last_signature or not self.vlan_map_ready:
                    payload = json.loads(VLAN_PORT_MAP_FILE.read_text(encoding="utf-8"))
                    if payload.get("schema_version") != 3:
                        raise ValueError("unsupported VLAN map schema")
                    if int(payload.get("expected_switches", -1)) != EXPECTED_SWITCHES:
                        raise ValueError("switch-count mismatch in VLAN map")
                    if int(payload.get("expected_inter_switch_links", -1)) != EXPECTED_PHYSICAL_LINKS:
                        raise ValueError("link-count mismatch in VLAN map")
                    if set(int(value) for value in payload.get("allowed_vlans", [])) != set(ALLOWED_VLANS):
                        raise ValueError("allowed VLAN list mismatch")
                    if int(payload.get("host_count", -1)) != 38:
                        raise ValueError("expected 38-host topology map")
                    topology_id = str(payload.get("topology_id", ""))
                    if not re.fullmatch(r"[0-9a-f]{32}", topology_id):
                        raise ValueError("invalid topology ID")

                    networks = {
                        int(vlan_id): ipaddress.ip_network(cidr, strict=True)
                        for vlan_id, cidr in payload.get("networks", {}).items()
                    }
                    expected_networks = {
                        vlan_id: ipaddress.ip_network(cidr, strict=True)
                        for vlan_id, cidr in EXPECTED_VLAN_NETWORKS.items()
                    }
                    if networks != expected_networks:
                        raise ValueError("network/VLAN definitions mismatch")

                    port_map = {}
                    access_count = trunk_count = endpoint_count = gateway_count = 0
                    endpoint_host_ids = set()
                    inter_switch_trunk_count = gateway_trunk_count = 0
                    gateway_trunk_switches = set()
                    endpoint_vlan_counts = {vlan_id: 0 for vlan_id in ALLOWED_VLANS}
                    gateway_vlan_counts = {vlan_id: 0 for vlan_id in ALLOWED_VLANS}
                    switch_names_by_dpid = {}
                    dpids_by_switch_name = {}
                    for row in payload.get("ports", []):
                        dpid, port_no = int(row["dpid"]), int(row["port_no"])
                        switch_name = str(row.get("switch", ""))
                        if switch_name not in EXPECTED_SWITCH_NAMES:
                            raise ValueError("invalid switch identity in VLAN map")
                        if (dpid in switch_names_by_dpid and switch_names_by_dpid[dpid] != switch_name) or (
                            switch_name in dpids_by_switch_name and dpids_by_switch_name[switch_name] != dpid
                        ):
                            raise ValueError("inconsistent switch DPID mapping")
                        switch_names_by_dpid[dpid] = switch_name
                        dpids_by_switch_name[switch_name] = dpid
                        kind = row["kind"]
                        if dpid <= 0 or port_no <= 0 or kind not in ("access", "trunk"):
                            raise ValueError("invalid port-map entry")
                        key = (dpid, port_no)
                        if key in port_map:
                            raise ValueError("duplicate switch port in VLAN map")
                        if kind == "access":
                            if "role" not in row:
                                raise ValueError("access port role missing from VLAN map")
                            vlan_id = int(row["vlan_id"])
                            if vlan_id not in ALLOWED_VLANS:
                                raise ValueError("access port uses disallowed VLAN")
                            role = row.get("role", "endpoint")
                            if role not in ("endpoint", "gateway"):
                                raise ValueError("invalid access-port role")
                            host_id = str(row.get("host_id", "")).strip()
                            if role == "endpoint":
                                if (not host_id or host_id in endpoint_host_ids
                                        or ((vlan_id == SSH_MANAGEMENT_VLAN)
                                            != (host_id in SSH_MANAGEMENT_HOSTS))):
                                    raise ValueError("invalid access host identity or management VLAN assignment")
                                endpoint_host_ids.add(host_id)
                            else:
                                host_id = None
                            entry = {
                                "kind": kind, "role": role, "host_id": host_id,
                                "vlan_id": vlan_id,
                                "allowed_vlans": frozenset(),
                            }
                            access_count += 1
                            if role == "gateway":
                                gateway_count += 1
                                gateway_vlan_counts[vlan_id] += 1
                            else:
                                endpoint_count += 1
                                endpoint_vlan_counts[vlan_id] += 1
                        else:
                            allowed = frozenset(int(value) for value in row["allowed_vlans"])
                            if allowed != ALLOWED_VLANS or row.get("vlan_id") is not None:
                                raise ValueError("trunk VLAN set mismatch")
                            role = row.get("role", "endpoint")
                            if role not in ("endpoint", "gateway"):
                                raise ValueError("invalid trunk-port role")
                            entry = {
                                "kind": kind, "role": role, "vlan_id": None,
                                "allowed_vlans": allowed,
                            }
                            trunk_count += 1
                            if role == "gateway":
                                gateway_trunk_count += 1
                                gateway_trunk_switches.add(switch_name)
                            else:
                                inter_switch_trunk_count += 1
                        port_map[key] = entry

                    dpids = {dpid for dpid, _port in port_map}
                    expected_host_ids = {"h%d" % value for value in range(1, 39)}
                    if (len(dpids) != EXPECTED_SWITCHES or access_count != 38
                            or endpoint_count != 38 or gateway_count != 0
                            or endpoint_host_ids != expected_host_ids
                            or gateway_trunk_count != 1
                            or gateway_trunk_switches != {"s3"}
                            or inter_switch_trunk_count != EXPECTED_PHYSICAL_LINKS * 2
                            or trunk_count != EXPECTED_PHYSICAL_LINKS * 2 + 1
                            or len(port_map) != 38 + EXPECTED_PHYSICAL_LINKS * 2 + 1
                            or set(switch_names_by_dpid.values()) != EXPECTED_SWITCH_NAMES
                            or endpoint_vlan_counts != EXPECTED_ENDPOINTS_BY_VLAN
                            or gateway_vlan_counts != {vlan_id: 0 for vlan_id in ALLOWED_VLANS}):
                        raise ValueError("port-map inventory count mismatch")

                    if self.vlan_map_ready:
                        self._clear_tracked_forwarding_state()
                    self.vlan_map_ready = False
                    self._delete_ssh_policy_rules()
                    self.vlan_port_map = port_map
                    self.vlan_networks = networks
                    self.vlan_map_topology_id = topology_id
                    for datapath in list(self.datapaths.values()):
                        if not self._install_ssh_policy_rules(datapath):
                            raise RuntimeError(
                                "SSH frontend/backend policy installation failed on s%d"
                                % int(datapath.id))
                    self.vlan_map_ready = True
                    last_signature = signature
                    self.logger.info(
                        "VLAN map ready topology=%s access=%d trunks=%d",
                        self.vlan_map_topology_id, access_count, trunk_count)
            except FileNotFoundError:
                if self.vlan_map_ready:
                    self.logger.warning("VLAN map removed; data forwarding is fail-closed")
                    self._clear_tracked_forwarding_state()
                self._delete_ssh_policy_rules()
                self.vlan_port_map = {}
                self.vlan_networks = {}
                self.vlan_map_topology_id = None
                self.vlan_map_ready = False
                last_signature = None
            except Exception:
                self.logger.exception("Invalid VLAN map; data forwarding is fail-closed")
                if self.vlan_map_ready:
                    self._clear_tracked_forwarding_state()
                self._delete_ssh_policy_rules()
                self.vlan_port_map = {}
                self.vlan_networks = {}
                self.vlan_map_topology_id = None
                self.vlan_map_ready = False
                last_signature = None
            hub.sleep(VLAN_PORT_MAP_POLL_INTERVAL)

    def _clear_tracked_forwarding_state(self):
        """Delete tracked forwarding flows and learned VLAN identities."""
        for key, match in list(self.installed_flows.items()):
            dpid, priority, _track_key = key
            if priority not in (NORMAL_PRIORITY, REROUTE_PRIORITY):
                continue
            datapath = self.datapaths.get(dpid)
            if datapath is not None:
                parser, ofproto = datapath.ofproto_parser, datapath.ofproto
                datapath.send_msg(parser.OFPFlowMod(
                    datapath=datapath,
                    command=ofproto.OFPFC_DELETE_STRICT,
                    table_id=0,
                    priority=priority,
                    out_port=ofproto.OFPP_ANY,
                    out_group=ofproto.OFPG_ANY,
                    match=match))
            self.installed_flows.pop(key, None)
        self.host_location.clear()
        self.ip_to_mac.clear()
        self.mac_to_ip.clear()
        self.mac_vlan.clear()
        self.ip_vlan.clear()
        self.active_flows.clear()

    @staticmethod
    def _observed_vlan_id(msg, pkt):
        try:
            raw = msg.match.get("vlan_vid")
            if raw is not None:
                raw = int(raw)
                if raw & OFPVID_PRESENT:
                    return raw & 0x0FFF
                return None
        except (AttributeError, TypeError, ValueError):
            pass
        tag = pkt.get_protocol(vlan.vlan)
        return int(tag.vid) if tag is not None else None

    def _resolve_ingress_vlan(self, datapath, in_port, msg, pkt):
        if not self.vlan_map_ready:
            return None
        entry = self.vlan_port_map.get((int(datapath.id), int(in_port)))
        if entry is None:
            return None
        observed = self._observed_vlan_id(msg, pkt)
        if entry["kind"] == "access":
            expected = entry["vlan_id"]
            return expected if observed in (None, expected) else None
        if observed is None or observed not in entry["allowed_vlans"]:
            return None
        return observed

    def _source_ip_allowed(self, vlan_id, pkt, datapath, in_port):
        network = self.vlan_networks.get(vlan_id)
        if network is None:
            return False
        entry = self.vlan_port_map.get((int(datapath.id), int(in_port)), {})
        if entry.get("role") == "gateway":
            return True
        ip_pkt = pkt.get_protocol(ipv4.ipv4)
        if ip_pkt is not None:
            if ip_pkt.src == "0.0.0.0":
                return True
            try:
                return ipaddress.ip_address(ip_pkt.src) in network
            except ValueError:
                return False
        if pkt.get_protocol(ipv6.ipv6) is not None:
            return False
        arp_pkt = pkt.get_protocol(arp.arp)
        if arp_pkt is not None and arp_pkt.src_ip not in (None, "0.0.0.0"):
            try:
                return ipaddress.ip_address(arp_pkt.src_ip) in network
            except ValueError:
                return False
        return True

    # ============================================================
    # Switch connect / disconnect
    # ============================================================

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):

        datapath = ev.msg.datapath
        dpid = datapath.id

        self.datapaths[dpid] = datapath
        self.graph.add_node(dpid)

        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        # Table miss.
        self._add_flow(
            datapath, 0, parser.OFPMatch(),
            [parser.OFPActionOutput(
                ofproto.OFPP_CONTROLLER, ofproto.OFPCML_NO_BUFFER)]
        )

        # LLDP to controller.
        self._add_flow(
            datapath, NORMAL_PRIORITY,
            parser.OFPMatch(eth_type=ETH_TYPE_LLDP),
            [parser.OFPActionOutput(
                ofproto.OFPP_CONTROLLER, ofproto.OFPCML_NO_BUFFER)]
        )

        # Reinstall Security blocks before the switch handles traffic.
        for mac in list(self.blocked_devices):
            try:
                self._install_device_block_rule(datapath, mac)
            except Exception:
                self.logger.exception(
                    "Failed to restore device block on s%d for %s", dpid, mac)

        if getattr(self, "vip_takeover_active", False):
            try:
                self._restore_h38_vip_on_switch(datapath)
            except Exception:
                self.logger.exception("Failed to restore VIP takeover on s%d", dpid)

        if self.vlan_map_ready:
            self._delete_ssh_policy_rules(dpid)
            if not self._install_ssh_policy_rules(datapath):
                self.logger.error(
                    "SSH policy failed on s%d; forwarding is now fail-closed", dpid)
                self.vlan_map_ready = False
                self._clear_tracked_forwarding_state()
                self._delete_ssh_policy_rules()

        datapath.send_msg(parser.OFPPortDescStatsRequest(datapath, 0))

        self.logger.info("Switch connected: s%d", dpid)

    def _port_desc_loop(self):
        """Refresh port descriptions for late-created internal OVS ports."""
        while True:
            for datapath in list(self.datapaths.values()):
                try:
                    datapath.send_msg(
                        datapath.ofproto_parser.OFPPortDescStatsRequest(
                            datapath, 0
                        )
                    )
                except Exception:
                    self.logger.debug(
                        "PortDesc refresh failed for s%d",
                        datapath.id,
                        exc_info=True,
                    )
            hub.sleep(2)

    @set_ev_cls(ofp_event.EventOFPStateChange, DEAD_DISPATCHER)
    def state_change_handler(self, ev):

        datapath = ev.datapath

        if datapath is None:
            return

        dpid = datapath.id

        # Ignore if a newer connection already replaced this one.
        if self.datapaths.get(dpid) is not datapath:
            return

        self._fail_security_transactions_for_datapath(datapath)
        del self.datapaths[dpid]

        self.logger.warning("Switch disconnected: s%d", dpid)

        for key, info in list(self.lldp_links.items()):
            if key[0] == dpid or info["remote_dpid"] == dpid:
                del self.lldp_links[key]

        for key in [k for k in self.port_desc if k[0] == dpid]:
            del self.port_desc[key]
            self.port_hw_addr.pop(key, None)

        for key in [k for k in self.installed_flows if k[0] == dpid]:
            del self.installed_flows[key]

        self._update_topology_from_lldp()

    # ============================================================
    # Port description / port status
    # ============================================================

    @staticmethod
    def _decode_port_name(name):
        if isinstance(name, bytes):
            try:
                return name.decode("utf-8", errors="ignore")
            except Exception:
                return str(name)
        return str(name)

    @set_ev_cls(ofp_event.EventOFPPortDescStatsReply, MAIN_DISPATCHER)
    def port_desc_reply_handler(self, ev):

        dpid = ev.msg.datapath.id

        for port in ev.msg.body:
            port_no = int(port.port_no)
            key = (dpid, port_no)
            self.port_desc[key] = self._decode_port_name(port.name)
            hw_addr = getattr(port, "hw_addr", None)
            if hw_addr:
                self.port_hw_addr[key] = hw_addr

        # An isolated link must remain physically blocked if a switch
        # reconnects and its port configuration was reset by the switch.
        for endpoints in list(self.isolated_link_ports.values()):
            for endpoint_dpid, endpoint_port in endpoints:
                if endpoint_dpid == dpid:
                    self._set_port_admin_down(
                        endpoint_dpid, endpoint_port, down=True)

    @set_ev_cls(ofp_event.EventOFPPortStatsReply, MAIN_DISPATCHER)
    def port_stats_reply_handler(self, ev):
        """Convert inter-switch port counter deltas to link utilization."""
        dpid = ev.msg.datapath.id
        now = time.time()

        for stat in ev.msg.body:
            port_no = int(stat.port_no)
            counter = int(stat.rx_bytes) + int(stat.tx_bytes)
            key = (dpid, port_no)
            previous = self.port_stats_previous.get(key)
            self.port_stats_previous[key] = (counter, now)

            peer = self.port_to_link.get((dpid, port_no))

            if peer is None:
                continue

            if previous is None:
                continue

            old_counter, old_time = previous
            elapsed = now - old_time

            if elapsed <= 0 or counter < old_counter:
                continue

            rate_bps = ((counter - old_counter) * 8.0) / elapsed
            utilization = min(rate_bps / LINK_CAPACITY_BPS, 1.0)

            self.update_link_metric(
                dpid,
                peer[0],
                utilization=utilization,
                rate_bps=rate_bps,
                capacity_bps=LINK_CAPACITY_BPS
            )

            self.logger.info(
                "LINK UTILIZATION: s%d-s%d rate=%.2f Mbps utilization=%.1f%%",
                dpid,
                peer[0],
                rate_bps / 1_000_000.0,
                utilization * 100.0,
            )

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def flow_stats_reply_handler(self, ev):
        """Mark switches/hosts active when tracked ping, web, or SSH counters increase."""
        dpid = int(ev.msg.datapath.id)
        now = time.time()
        for stat in ev.msg.body:
            priority = int(getattr(stat, "priority", 0))
            if priority != ACTIVITY_TRACK_PRIORITY:
                continue
            match = getattr(stat, "match", {})
            try:
                ip_proto = int(match.get("ip_proto", -1))
                src_ip = match.get("ipv4_src")
                dst_ip = match.get("ipv4_dst")
                icmp_type = match.get("icmpv4_type")
                tcp_src = match.get("tcp_src")
                tcp_dst = match.get("tcp_dst")
                udp_src = match.get("udp_src")
                udp_dst = match.get("udp_dst")
            except (AttributeError, TypeError, ValueError):
                continue
            is_ping = ip_proto == 1 and str(icmp_type) == "8"
            try:
                tcp_ports = {int(port) for port in (tcp_src, tcp_dst) if port is not None}
                udp_ports = {int(port) for port in (udp_src, udp_dst) if port is not None}
            except (TypeError, ValueError):
                tcp_ports = set()
                udp_ports = set()
            is_web = ip_proto == 6 and bool(tcp_ports & HTTP_ACTIVITY_PORTS)
            is_ssh = ip_proto == 6 and bool(tcp_ports & SSH_ACTIVITY_PORTS)
            # Keep the handler usable by older isolated test adapters that
            # provide HTTP/SSH constants but not the newer service aggregate.
            service_ports = globals().get(
                "SERVICE_ACTIVITY_PORTS",
                HTTP_ACTIVITY_PORTS | SSH_ACTIVITY_PORTS | frozenset({53}),
            )
            is_service = ((ip_proto == 6 and bool(tcp_ports & service_ports))
                          or (ip_proto == 17 and bool(udp_ports & service_ports)))
            if not (is_ping or is_service):
                continue
            key = (
                dpid,
                int(getattr(stat, "table_id", 0)),
                priority,
                int(getattr(stat, "cookie", 0)),
                str(getattr(stat, "match", "")),
            )
            packets = int(getattr(stat, "packet_count", 0))
            byte_count = int(getattr(stat, "byte_count", 0))
            previous = self.flow_stats_previous.get(key)
            self.flow_stats_previous[key] = (packets, byte_count, now)
            if (previous is not None
                    and packets >= previous[0]
                    and byte_count >= previous[1]
                    and (packets > previous[0] or byte_count > previous[1])):
                self.switch_traffic_last_seen[dpid] = now
                for host_ip in (src_ip, dst_ip):
                    if host_ip:
                        host_ip = str(host_ip)
                        self.host_traffic_last_seen[host_ip] = now
                        if is_ping:
                            self.ping_traffic_last_seen[host_ip] = now
                        if is_web:
                            self.web_traffic_last_seen[host_ip] = now
                        if is_ssh:
                            self.ssh_traffic_last_seen[host_ip] = now
                        if is_service and hasattr(self, "service_traffic_last_seen"):
                            self.service_traffic_last_seen[host_ip] = now
                for flow in self.active_flows.values():
                    if not isinstance(flow, dict):
                        continue
                    same_pair = (flow.get("src_ip") == src_ip
                                 and flow.get("dst_ip") == dst_ip)
                    same_reverse_pair = (flow.get("src_ip") == dst_ip
                                         and flow.get("dst_ip") == src_ip)
                    if not (same_pair or same_reverse_pair):
                        continue
                    try:
                        flow_proto = int(flow.get("ip_proto", -1))
                    except (TypeError, ValueError):
                        continue
                    if is_ping and flow_proto != 1:
                        continue
                    try:
                        flow_ports = {
                            int(port) for port in (
                                flow.get("tcp_src_port"),
                                flow.get("tcp_dst_port"),
                            ) if port is not None
                        }
                    except (TypeError, ValueError):
                        flow_ports = set()
                    if is_web and (flow_proto != 6
                                   or not (flow_ports & tcp_ports)):
                        continue
                    if is_ssh and (flow_proto != 6
                                   or not (flow_ports & SSH_ACTIVITY_PORTS)):
                        continue
                    flow["last_seen"] = now
                    flow["activity_source"] = "openflow_counter_delta"

        # OpenFlow rules expire, so discard snapshots for rules not observed
        # recently to keep this map bounded during long-running experiments.
        cutoff = now - 60.0
        for key, sample in list(self.flow_stats_previous.items()):
            if key[0] == dpid and sample[2] < cutoff:
                self.flow_stats_previous.pop(key, None)

    @set_ev_cls(ofp_event.EventOFPPortStatus, MAIN_DISPATCHER)
    def port_status_handler(self, ev):
        """
        FAST failure detection (well below the LLDP timeout).
        """

        msg = ev.msg
        datapath = msg.datapath
        dpid = datapath.id
        ofp = datapath.ofproto
        desc = msg.desc
        port_no = desc.port_no

        port_name = self._decode_port_name(desc.name)
        if self._is_security_mirror_port(dpid, port_no, port_name):
            if msg.reason == ofp.OFPPR_DELETE:
                self.port_desc.pop((dpid, port_no), None)
            else:
                self.port_desc[(dpid, port_no)] = port_name
            return

        if self._is_special_port(port_no):
            return

        if msg.reason == ofp.OFPPR_DELETE:
            self.port_desc.pop((dpid, port_no), None)
            down = True
        else:
            self.port_desc[(dpid, port_no)] = port_name
            down = bool(desc.state & ofp.OFPPS_LINK_DOWN) or \
                bool(desc.config & ofp.OFPPC_PORT_DOWN)

        if down:
            self.logger.warning(
                "PortStatus: s%d:%d is DOWN", dpid, port_no)

            self._remove_lldp_for_port(dpid, port_no)
            self._update_topology_from_lldp()

        else:
            # Port came back: probe immediately instead of waiting.
            try:
                self._send_lldp(datapath, port_no)
            except Exception:
                pass

    def _remove_lldp_for_port(self, dpid, port_no):

        self.lldp_links.pop((dpid, port_no), None)

        for key, info in list(self.lldp_links.items()):
            if (info["remote_dpid"] == dpid
                    and info["remote_port"] == port_no):
                del self.lldp_links[key]

    # ============================================================
    # Packet-In
    # ============================================================

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):

        msg = ev.msg
        datapath = msg.datapath
        dpid = datapath.id

        if "in_port" not in msg.match:
            return

        try:
            in_port = int(msg.match["in_port"])
        except (TypeError, ValueError):
            return

        try:
            pkt = packet.Packet(msg.data)
        except Exception:
            return

        eth_pkt = pkt.get_protocol(ethernet.ethernet)

        if eth_pkt is None:
            return

        ipv4_pkt = pkt.get_protocol(ipv4.ipv4)
        tcp_pkt = pkt.get_protocol(tcp.tcp)
        if (ipv4_pkt is not None and tcp_pkt is not None
                and self._audit_denied_ssh_packet(
                    datapath, in_port, ipv4_pkt, tcp_pkt)):
            return

        # Forward a telemetry-only copy directly to the collector. Ryu's
        # observer queue does not reliably deliver this action-generated
        # Packet-In to every app, while TopologyMonitor already owns the event.
        # Policy-denied SSH is audited above but is not mixed into unrelated
        # packet-in training windows. No PacketOut is emitted here.
        collector = app_manager.lookup_service_brick("TrafficMonitorMerged")
        if collector is not None and not getattr(
                msg, "_secureiot_tm_forwarding_reentry", False):
            try:
                collector.packet_in_handler(EventPacketInObserved(msg))
            except Exception:
                self.logger.exception("Packet-In telemetry collector failed")

        # LLDP Packet-Ins generated by the controller's LLDP flow can be
        # reported by OVS with reason OFPR_ACTION.  They are topology control
        # traffic, not mirrored data-plane packets, so they must be parsed
        # before the OFPR_ACTION mirror suppression below.
        if eth_pkt.ethertype == ETH_TYPE_LLDP:
            self._handle_lldp(datapath, in_port, pkt)
            return

        # TrafficMonitorMerged may coordinate the forwarding pass by
        # re-entering this handler. The packet has already been handled by
        # this forwarding owner in that case, so do not emit it twice.
        if getattr(msg, "_secureiot_tm_forwarded", False):
            return

        # A forwarding flow may mirror a copy to the controller while its
        # normal output action already delivers the original packet. The
        # mirrored copy is telemetry-only; forwarding it again here duplicates
        # the packet at the destination and can produce apparent ICMP DUPs.
        # Policy/audit handling above still sees the packet, but action-generated
        # mirrors must not be routed again.
        if (PACKETIN_COLLECTION_MIRROR
                and getattr(msg, "reason", None)
                == datapath.ofproto.OFPR_ACTION):
            return

        src_mac = eth_pkt.src
        dst_mac = eth_pkt.dst

        if str(dst_mac).lower() == LLDP_MAC:
            return

        # Defense-in-depth if a packet reaches the controller before a
        # datapath drop rule has taken effect.
        if self.is_device_blocked(src_mac):
            self.logger.warning(
                "Packet dropped from explicitly blocked MAC %s on s%d",
                src_mac, dpid)
            return

        # Do not learn / forward before the baseline topology exists.
        # (Otherwise inter-switch ports look like host ports.)
        if not self.full_topology_discovered:
            return

        vlan_id = self._resolve_ingress_vlan(datapath, in_port, msg, pkt)
        if vlan_id is None:
            self.logger.warning(
                "Drop packet with unknown/invalid VLAN membership on s%d:%d",
                dpid, in_port)
            return
        if not self._source_ip_allowed(vlan_id, pkt, datapath, in_port):
            self.logger.warning(
                "Drop source IP outside VLAN %d subnet on s%d:%d",
                vlan_id, dpid, in_port)
            return

        if self._handle_vip_packet(datapath, msg, pkt, vlan_id, defer=True):
            return
        # ARP: learn, and answer from the controller when possible.
        arp_pkt = pkt.get_protocol(arp.arp)

        if arp_pkt is not None:
            if str(arp_pkt.src_mac).lower() != str(src_mac).lower():
                self.logger.warning("Drop ARP Ethernet/source MAC mismatch on s%d:%d", dpid, in_port)
                return

            self._learn_from_arp(dpid, in_port, arp_pkt, vlan_id)

            if (arp_pkt.opcode == arp.ARP_REQUEST
                    and self._try_proxy_arp(datapath, in_port, arp_pkt, vlan_id)):
                return

        # Host learning.
        if not self.is_inter_switch_port(dpid, in_port):
            self._learn_host(dpid, in_port, src_mac, pkt, vlan_id)
        if self.mac_vlan.get(src_mac) != vlan_id:
            self.logger.warning("Drop source MAC %s outside learned VLAN %d", src_mac, vlan_id)
            return

        # Register real IPv4 source traffic before forwarding. This also
        # covers gateway ping flows whose destination MAC is not a learned
        # endpoint MAC. Known health-check probes are filtered in the helper.
        self._observe_ipv4_flow(dpid, in_port, src_mac, pkt, vlan_id)

        # Broadcast / multicast -> CLFF.
        if self._is_broadcast_or_multicast(dst_mac):
            self._flood_ethernet(datapath, msg, in_port, vlan_id)
            return

        # Known destination.
        destination = self.host_location.get(dst_mac)

        if destination is None:
            self._flood_ethernet(datapath, msg, in_port, vlan_id)
            return

        if self.mac_vlan.get(dst_mac) != vlan_id:
            self.logger.warning(
                "Drop cross-VLAN unicast VLAN %d -> learned VLAN %s MAC %s",
                vlan_id, self.mac_vlan.get(dst_mac), dst_mac)
            return

        dst_dpid, dst_port = destination
        src_loc = self.host_location.get(src_mac)

        # Same-switch means the source host and destination host are
        # attached to the same switch, not merely that the current PacketIn
        # arrived at the destination switch after traversing a path.
        if src_loc is not None and dst_dpid == src_loc[0]:

            if dst_port == in_port and dpid == src_loc[0]:
                return

            if dpid != src_loc[0]:
                # This packet is already on an inter-switch hop; do not
                # overwrite the source flow with a false same-switch path.
                return

            self._install_output_flow(
                datapath, in_port, dst_mac, dst_port, vlan_id,
                extra_match=self._ipv4_flow_match_fields(pkt))
            self.register_active_flow(
                ("vlan_mac", vlan_id, src_mac, dst_mac),
                {
                    "src_mac": src_mac, "dst_mac": dst_mac,
                    "vlan_id": vlan_id,
                    "src_ip": self.mac_to_ip.get(src_mac),
                    "dst_ip": self.mac_to_ip.get(dst_mac),
                    "path": [int(src_loc[0])],
                    "path_type": "same_switch",
                    "path_status": "active",
                }
            )
            self._packet_out(datapath, msg, dst_port, vlan_id)
            return

        # Different switch: prefer the full path from the source's switch.

        path = None

        if src_loc is not None:
            candidate = self._shortest_path(src_loc[0], dst_dpid)
            if candidate and dpid in candidate:
                path = candidate

        if path is None:
            path = self._shortest_path(dpid, dst_dpid)

        if not path:
            self.logger.warning(
                "No path from s%d to s%d for %s", dpid, dst_dpid, dst_mac)
            return

        out_port = self._next_port_on_path(path, dpid, dst_port)

        if out_port is None:
            self.logger.warning(
                "No forwarding port on s%d towards s%d", dpid, dst_dpid)
            return

        self._install_path(
            path, src_mac, dst_mac, vlan_id,
            extra_match=self._ipv4_flow_match_fields(pkt))

        self.register_active_flow(
            ("vlan_mac", vlan_id, src_mac, dst_mac),
            {
                "src_mac": src_mac,
                "dst_mac": dst_mac,
                "vlan_id": vlan_id,
                "src_ip": self.mac_to_ip.get(src_mac),
                "dst_ip": self.mac_to_ip.get(dst_mac),
                "path": list(path),
                "path_type": "inter_switch",
                "path_status": "active",
            }
        )

        self._packet_out(datapath, msg, out_port, vlan_id)

    # ============================================================
    # LLDP receive
    # ============================================================

    def _handle_lldp(self, datapath, in_port, pkt):

        if lldp is None or not self.vlan_map_ready:
            return
        ingress = self.vlan_port_map.get((int(datapath.id), int(in_port)))
        if ingress is None or ingress["kind"] != "trunk":
            return

        dpid = datapath.id

        lldp_pkt = pkt.get_protocol(lldp.lldp)

        if lldp_pkt is None:
            return

        remote_dpid = None
        remote_port = None

        for tlv in lldp_pkt.tlvs:

            if isinstance(tlv, lldp.ChassisID):
                try:
                    remote_dpid = int(tlv.chassis_id.decode())
                except Exception:
                    try:
                        remote_dpid = int(tlv.chassis_id)
                    except Exception:
                        pass

            elif isinstance(tlv, lldp.PortID):
                try:
                    remote_port = int(tlv.port_id.decode())
                except Exception:
                    try:
                        remote_port = int(tlv.port_id)
                    except Exception:
                        pass

        if remote_dpid is None or remote_port is None:
            return

        if remote_dpid == dpid:
            return

        # Remember forever: these are inter-switch ports.
        self.known_switch_ports.add((dpid, in_port))
        self.known_switch_ports.add((remote_dpid, remote_port))

        self.lldp_links[(dpid, in_port)] = {
            "remote_dpid": remote_dpid,
            "remote_port": remote_port,
            "last_seen": time.time(),
        }

        self._update_topology_from_lldp()

    # ============================================================
    # Topology signature / readiness
    # ============================================================

    @staticmethod
    def _calculate_topology_signature(edges):
        """Order-independent signature of the physical links."""

        normalized = set()

        for a, b in edges:
            try:
                edge = tuple(sorted((int(a), int(b))))
            except (TypeError, ValueError):
                continue

            if edge[0] != edge[1]:
                normalized.add(edge)

        return tuple(sorted(normalized))

    def _check_topology_readiness(self):
        """
        Baseline (first time): 6 switches + 11 links + connected.
        After baseline: only "connected" matters, so the network stays
        operational (and CLFF keeps being rebuilt) while degraded.
        """

        node_count = self.graph.number_of_nodes()

        if node_count == 0:
            return False

        if not self.full_topology_discovered:

            if node_count != EXPECTED_SWITCHES:
                return False

            if self.graph.number_of_edges() != EXPECTED_PHYSICAL_LINKS:
                return False

            if not nx.is_connected(self.graph):
                return False

            self.full_topology_discovered = True
            return True

        return nx.is_connected(self.graph)

    # ============================================================
    # Update topology from LLDP state
    # ============================================================

    def _update_topology_from_lldp(self):

        now = time.time()

        # Drop stale LLDP entries.
        for key in [k for k, v in self.lldp_links.items()
                    if now - v["last_seen"] > LLDP_STALE_TIMEOUT]:
            del self.lldp_links[key]

        new_port_to_link = {}
        new_link_to_port = {}
        new_edges = set()

        for (ldpid, lport), info in list(self.lldp_links.items()):

            rdpid = info["remote_dpid"]
            rport = info["remote_port"]

            if ldpid == rdpid:
                continue

            # Both ends must be connected switches.
            if ldpid not in self.datapaths or rdpid not in self.datapaths:
                continue

            # Require a reciprocal LLDP observation. A single stale
            # observation from one side must not recreate a failed link.
            reverse = self.lldp_links.get((rdpid, rport))

            if reverse is None:
                continue

            if (
                reverse["remote_dpid"] != ldpid
                or reverse["remote_port"] != lport
            ):
                continue

            new_port_to_link[(ldpid, lport)] = (rdpid, rport)
            new_port_to_link[(rdpid, rport)] = (ldpid, lport)

            new_edges.add(tuple(sorted((ldpid, rdpid))))

            new_link_to_port[(ldpid, rdpid)] = (lport, rport)
            new_link_to_port[(rdpid, ldpid)] = (rport, lport)

        old_edges = set(self.edges)
        previous_signature = self.topology_signature
        new_signature = self._calculate_topology_signature(new_edges)

        topology_changed = new_signature != previous_signature
        was_discovered = self.full_topology_discovered
        was_ready = self.topology_ready

        # Publish new physical state.
        self.graph.clear()

        for dpid in self.datapaths:
            self.graph.add_node(dpid)

        for a, b in new_edges:
            self.graph.add_edge(a, b, weight=1)

        self.port_to_link = new_port_to_link
        self.link_to_port = new_link_to_port
        self.edges = new_edges
        self.topology_signature = new_signature

        self._rebuild_operational_graph()

        self.topology_ready = self._check_topology_readiness()

        became_ready = self.topology_ready and not was_ready

        # A "real" change = after the baseline was established.
        real_change = topology_changed and was_discovered

        added = new_edges - old_edges
        removed = old_edges - new_edges

        # Keep a disconnected link visible to the runtime API as isolated
        # until LLDP observes the same physical link again.  Do not add these
        # links back to either routing graph.
        for (src, dst), ports in new_link_to_port.items():
            if src < dst:
                self.known_link_to_port[(src, dst)] = ports
        if real_change:
            self.disconnected_links.update(removed)
            self.disconnected_links.difference_update(added)

        if became_ready and not was_discovered:
            self.logger.info(
                "NETWORK READY: switches=%d links=%d connected=True",
                self.graph.number_of_nodes(),
                self.graph.number_of_edges())

        if real_change:

            self.topology_change_count += 1

            self.logger.warning(
                "PHYSICAL TOPOLOGY CHANGED (#%d): added=%s removed=%s",
                self.topology_change_count, sorted(added), sorted(removed))

            # Rules built on the old topology may point to dead ports.
            if removed:
                self._flush_forwarding_flows()

            # Preserve the active data-plane path alongside every link-state
            # transition. A restore can change the available topology without
            # moving an already-installed flow back to its former route.
            link_change = {
                "added": [list(edge) for edge in sorted(added)],
                "removed": [list(edge) for edge in sorted(removed)],
            }
            for flow_id, flow in list(self.active_flows.items()):
                if not isinstance(flow, dict) or not flow.get("path"):
                    continue
                current_path = list(flow.get("path") or [])
                self._record_path_history(
                    flow_id, flow, current_path, current_path,
                    "link_failure" if removed else "link_restore",
                    force=True, topology_change=link_change,
                )

        if real_change or became_ready:
            self._refresh_clff()

        if real_change:
            self.send_event_to_observers(
                EventTopologyChanged(
                    previous_signature,
                    new_signature,
                    added,
                    removed,
                    topology_ready=self.topology_ready
                )
            )

        if was_ready and not self.topology_ready:
            self.logger.warning(
                "NETWORK NO LONGER READY (graph disconnected): "
                "switches=%d links=%d",
                self.graph.number_of_nodes(),
                self.graph.number_of_edges())

    # ============================================================
    # Explicit Security device enforcement (MAC identity)
    # ============================================================

    @staticmethod
    def normalize_device_mac(mac):
        if not isinstance(mac, str):
            raise ValueError("mac is required and must be a string")
        mac = mac.strip().lower()
        if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac):
            raise ValueError("mac must be a colon-separated 6-byte address")
        return mac

    def is_device_blocked(self, mac):
        try:
            return self.normalize_device_mac(mac) in self.blocked_devices
        except ValueError:
            return False

    def _delete_ssh_policy_rules(self, dpid=None):
        """Remove the exact SSH policy flows before replacing the VLAN map."""
        for (flow_dpid, rule_key), match in list(self.ssh_policy_flows.items()):
            if dpid is not None and int(flow_dpid) != int(dpid):
                continue
            datapath = self.datapaths.get(flow_dpid)
            if datapath is not None:
                ofproto = datapath.ofproto
                parser = datapath.ofproto_parser
                datapath.send_msg(parser.OFPFlowMod(
                    datapath=datapath,
                    command=ofproto.OFPFC_DELETE_STRICT,
                    table_id=0,
                    priority=SSH_POLICY_PRIORITY,
                    out_port=ofproto.OFPP_ANY,
                    out_group=ofproto.OFPG_ANY,
                    match=match))
            self.ssh_policy_flows.pop((flow_dpid, rule_key), None)
        if dpid is None:
            self.ssh_policy_switches.clear()
            self.ssh_policy_failed_switches.clear()
        else:
            self.ssh_policy_switches.discard(int(dpid))
            self.ssh_policy_failed_switches.discard(int(dpid))

    def _purge_legacy_ssh_vlan_drop_rules(self, datapath):
        """Delete prior VLAN-tagged and subnet-based SSH trunk drops."""
        dpid = int(datapath.id)
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        try:
            for (port_dpid, port_no), entry in self.vlan_port_map.items():
                if int(port_dpid) != dpid or entry["kind"] != "trunk":
                    continue
                for vlan_id, network in sorted(self.vlan_networks.items()):
                    source_network = (
                        str(network.network_address), str(network.netmask)
                    )
                    matches = [
                        parser.OFPMatch(
                            in_port=int(port_no), eth_type=0x0800,
                            ipv4_src=source_network, ipv4_dst=server_ip,
                            ip_proto=6, tcp_dst=SSH_ACTIVITY_PORT)
                        for server_ip in SSH_PROTECTED_SERVERS.values()
                    ]
                    if vlan_id in SSH_DENIED_VLANS:
                        matches.extend(
                            parser.OFPMatch(
                                in_port=int(port_no), eth_type=0x0800,
                                ipv4_dst=server_ip, ip_proto=6,
                                tcp_dst=SSH_ACTIVITY_PORT,
                                vlan_vid=OFPVID_PRESENT | vlan_id)
                            for server_ip in SSH_PROTECTED_SERVERS.values()
                        )
                        matches.append(parser.OFPMatch(
                            in_port=int(port_no), eth_type=0x86DD,
                            ip_proto=6, tcp_dst=SSH_ACTIVITY_PORT,
                            vlan_vid=OFPVID_PRESENT | vlan_id))
                    for match in matches:
                        datapath.send_msg(parser.OFPFlowMod(
                            datapath=datapath,
                            command=ofproto.OFPFC_DELETE_STRICT,
                            table_id=0,
                            priority=SSH_POLICY_PRIORITY,
                            out_port=ofproto.OFPP_ANY,
                            out_group=ofproto.OFPG_ANY,
                            match=match))
        except Exception:
            self.logger.exception(
                "Failed to remove legacy SSH trunk rules on s%d", dpid)
            return False
        return True

    def _is_ssh_policy_denial(self, datapath, in_port, ip_pkt, tcp_pkt):
        """Identify SSH frontend/backend traffic denied by the host/VLAN ACL."""
        destination_port = getattr(tcp_pkt, "dst_port", None)
        destination_ip = getattr(ip_pkt, "dst", None)
        if getattr(ip_pkt, "proto", None) != 6:
            return False
        entry = self.vlan_port_map.get((int(datapath.id), int(in_port)))
        if not entry:
            return False
        if entry.get("kind") == "access":
            host_id = entry.get("host_id")
            if (destination_port == SSH_ACTIVITY_PORT
                    and destination_ip in SSH_PROTECTED_SERVERS.values()):
                return host_id != SSH_FRONTEND_HOST_ID
            if (destination_port == SSH_FRONTEND_PORT
                    and destination_ip == SSH_FRONTEND_IP):
                return host_id not in SSH_MANAGEMENT_HOSTS
            return False
        if entry.get("kind") == "trunk":
            try:
                source_ip = ipaddress.ip_address(ip_pkt.src)
            except (TypeError, ValueError):
                return False
            in_lab_network = any(
                source_ip in network for network in self.vlan_networks.values()
            )
            if (destination_port == SSH_ACTIVITY_PORT
                    and destination_ip in SSH_PROTECTED_SERVERS.values()):
                return in_lab_network and str(source_ip) != SSH_BACKEND_SOURCE_IP
            if (destination_port == SSH_FRONTEND_PORT
                    and destination_ip == SSH_FRONTEND_IP):
                return in_lab_network and str(source_ip) not in set(
                    SSH_MANAGEMENT_HOSTS.values())
        return False

    def _audit_denied_ssh_packet(self, datapath, in_port, ip_pkt, tcp_pkt):
        """Record a denied frontend/backend attempt and cache its exact drop."""
        if not self._is_ssh_policy_denial(datapath, in_port, ip_pkt, tcp_pkt):
            return False

        now = time.time()
        source_ip = str(ip_pkt.src)
        destination_ip = str(ip_pkt.dst)
        destination_port = int(tcp_pkt.dst_port)
        audit_key = (source_ip, destination_ip, destination_port)
        last_seen = self.ssh_deny_audit_last_seen.get(audit_key)
        if last_seen is None or now - last_seen >= SSH_DENY_AUDIT_INTERVAL:
            server_host = next(
                (host_id for host_id, address in SSH_PROTECTED_SERVERS.items()
                 if address == destination_ip),
                SSH_FRONTEND_HOST_ID if destination_ip == SSH_FRONTEND_IP else "unknown",
            )
            entry = self.vlan_port_map.get((int(datapath.id), int(in_port)), {})
            frontend_attempt = destination_port == SSH_FRONTEND_PORT
            event = {
                "event_type": "ssh_access_denied",
                "action": "DROP",
                "rule_id": (
                    "ssh-frontend-nonmanagement-drop-h38" if frontend_attempt
                    else "ssh-backend-not-load-balancer-drop-" + server_host
                ),
                "source_ip": source_ip,
                "source_host_id": entry.get("host_id"),
                "destination_ip": destination_ip,
                "destination_host_id": server_host,
                "protocol": "TCP",
                "destination_port": destination_port,
                "switch_id": int(datapath.id),
                "ingress_port": int(in_port),
                "reason": (
                    "source host is not in the SSH frontend allow-list"
                    if frontend_attempt else
                    "backend SSH is allowed only from the SSH load balancer"
                ),
                "timestamp": now,
            }
            self.firewall_events.append(event)
            self.firewall_events[:] = self.firewall_events[-200:]
            self.ssh_deny_audit_last_seen[audit_key] = now
            if len(self.ssh_deny_audit_last_seen) > 4096:
                oldest_key = next(iter(self.ssh_deny_audit_last_seen))
                self.ssh_deny_audit_last_seen.pop(oldest_key, None)
            self.logger.warning(
                "SSH_ACCESS_DENIED source=%s destination=%s port=%d switch=s%d in_port=%d",
                source_ip, destination_ip, destination_port,
                int(datapath.id), int(in_port))

        match = datapath.ofproto_parser.OFPMatch(
            in_port=int(in_port), eth_type=0x0800,
            ipv4_src=source_ip, ipv4_dst=destination_ip,
            ip_proto=6, tcp_src=int(tcp_pkt.src_port),
            tcp_dst=destination_port)
        try:
            self._add_flow(
                datapath, SSH_DENY_CACHE_PRIORITY, match, [],
                idle_timeout=SSH_DENY_CACHE_IDLE_TIMEOUT,
                hard_timeout=SSH_DENY_CACHE_HARD_TIMEOUT,
                track_key=None)
        except Exception:
            self.logger.exception(
                "Failed to cache denied SSH flow from %s to %s",
                source_ip, destination_ip)
        return True

    def _install_ssh_policy_rules(self, datapath):
        """Restrict SSH clients to h38:2222 and backend TCP/2222 to h38.

        Access rules use the validated host identities. Trunk guards use
        original source IPv4 subnets because the gateway rewrites VLAN tags
        when routing from VLAN 40 to the Services VLAN.
        """
        dpid = int(datapath.id)
        parser = datapath.ofproto_parser
        failures = []

        def subnets_except(network, excluded_ips):
            remaining = [network]
            for excluded_ip in excluded_ips:
                address = ipaddress.ip_address(excluded_ip)
                address_network = ipaddress.ip_network(
                    "%s/%d" % (address, address.max_prefixlen)
                )
                next_remaining = []
                for candidate in remaining:
                    if (address in candidate
                            and candidate.prefixlen == address.max_prefixlen
                            and candidate.network_address == address):
                        # A prior exclusion can leave this address as an
                        # exact /32. Drop it instead of retaining a hole in
                        # the management allow-list.
                        continue
                    if address in candidate and candidate.prefixlen < address.max_prefixlen:
                        next_remaining.extend(candidate.address_exclude(address_network))
                    else:
                        next_remaining.append(candidate)
                remaining = next_remaining
            return sorted(remaining, key=lambda item: int(item.network_address))

        if not self._purge_legacy_ssh_vlan_drop_rules(datapath):
            self.ssh_policy_switches.discard(dpid)
            self.ssh_policy_failed_switches.add(dpid)
            return False
        for (port_dpid, port_no), entry in sorted(self.vlan_port_map.items()):
            if int(port_dpid) != dpid:
                continue
            targets = []
            if entry["kind"] == "access":
                host_id = entry.get("host_id")
                vlan_id = int(entry.get("vlan_id", -1))
                if host_id != SSH_FRONTEND_HOST_ID:
                    targets.extend(
                        ("backend-" + server_host, 0x0800, SSH_ACTIVITY_PORT,
                         {"ipv4_dst": server_ip})
                        for server_host, server_ip in sorted(SSH_PROTECTED_SERVERS.items())
                    )
                if host_id not in SSH_MANAGEMENT_HOSTS:
                    targets.append((
                        "frontend-nonmanagement", 0x0800, SSH_FRONTEND_PORT,
                        {"ipv4_dst": SSH_FRONTEND_IP},
                    ))
                # No IPv6 SSH service is published; prevent an address-family bypass.
                targets.append(("ipv6-any", 0x86DD, SSH_ACTIVITY_PORT, {}))
                rule_targets = [(vlan_id, target) for target in targets]
            else:
                rule_targets = []
                for vlan_id, network in sorted(self.vlan_networks.items()):
                    for source_subnet in subnets_except(
                            network, (SSH_BACKEND_SOURCE_IP,)):
                        source_match = (
                            str(source_subnet.network_address),
                            str(source_subnet.netmask),
                        )
                        for server_host, server_ip in sorted(SSH_PROTECTED_SERVERS.items()):
                            rule_targets.append((vlan_id, (
                                "backend-%s-%s" % (server_host, source_subnet),
                                0x0800, SSH_ACTIVITY_PORT,
                                {"ipv4_src": source_match, "ipv4_dst": server_ip},
                            )))
                    for source_subnet in subnets_except(
                            network, SSH_MANAGEMENT_HOSTS.values()):
                        source_match = (
                            str(source_subnet.network_address),
                            str(source_subnet.netmask),
                        )
                        rule_targets.append((vlan_id, (
                            "frontend-nonmanagement-%s" % source_subnet,
                            0x0800, SSH_FRONTEND_PORT,
                            {"ipv4_src": source_match,
                             "ipv4_dst": SSH_FRONTEND_IP},
                        )))

            for vlan_id, target in rule_targets:
                target_id, eth_type, destination_port, destination_match = target
                fields = {
                    "in_port": int(port_no),
                    "eth_type": eth_type,
                    "ip_proto": 6,
                    "tcp_dst": destination_port,
                }
                fields.update(destination_match)
                if entry["kind"] == "access":
                    fields["vlan_vid"] = OFPVID_NONE
                match = parser.OFPMatch(**fields)
                rule_key = (
                    int(port_no), entry["kind"], vlan_id, target_id,
                    destination_port,
                )
                try:
                    actions = []
                    if eth_type == 0x0800:
                        actions = [parser.OFPActionOutput(
                            datapath.ofproto.OFPP_CONTROLLER,
                            datapath.ofproto.OFPCML_NO_BUFFER)]
                    self._add_flow(
                        datapath, SSH_POLICY_PRIORITY, match, actions,
                        track_key=None)
                    self.ssh_policy_flows[(dpid, rule_key)] = match
                except Exception:
                    failures.append(rule_key)
                    self.logger.exception(
                        "Failed to install SSH policy on s%d:%d for VLAN %d -> %s:%d",
                        dpid, port_no, vlan_id, target_id, destination_port)
        if failures:
            self._delete_ssh_policy_rules(dpid)
            self.ssh_policy_failed_switches.add(dpid)
            return False
        self.ssh_policy_failed_switches.discard(dpid)
        self.ssh_policy_switches.add(dpid)
        return True

    def _install_device_block_rule(self, datapath, mac):
        mac = self.normalize_device_mac(mac)
        parser = datapath.ofproto_parser
        match = parser.OFPMatch(eth_src=mac)
        # Empty actions are an OpenFlow drop. Priority overrides every
        # normal/reroute flow, and the source-MAC match is IP-independent.
        self._add_flow(
            datapath, DEVICE_BLOCK_PRIORITY, match, [],
            track_key=None)

    def _delete_device_block_rule(self, datapath, mac):
        mac = self.normalize_device_mac(mac)
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        datapath.send_msg(parser.OFPFlowMod(
            datapath=datapath,
            command=ofproto.OFPFC_DELETE_STRICT,
            table_id=0,
            priority=DEVICE_BLOCK_PRIORITY,
            out_port=ofproto.OFPP_ANY,
            out_group=ofproto.OFPG_ANY,
            match=parser.OFPMatch(eth_src=mac)))



    def _record_firewall_event(self, result, reason=None):
        """Record a dashboard-safe security action without raw packet data."""
        event = dict(result)
        event.update({"event_type": "firewall_action", "reason": reason,
                      "timestamp": time.time()})
        self.firewall_events.append(event)
        self.firewall_events[:] = self.firewall_events[-200:]

    def get_firewall_events(self):
        """Return recent block/unblock actions for the runtime dashboard."""
        return [dict(event) for event in self.firewall_events[-200:]]

    def get_firewall_rules(self):
        """Project installed device blocks into the dashboard rule schema."""
        rules = [{"rule_id": "default-deny", "priority": 1000,
                  "action": "DROP", "direction": "both", "source": "any",
                  "destination": "any", "enabled": True, "status": "installed",
                  "source_provider": "TopologyMonitor"}]
        policy_status = (
            "installed"
            if (self.vlan_map_ready and self.datapaths
                and set(self.datapaths).issubset(self.ssh_policy_switches)
                and not self.ssh_policy_failed_switches)
            else "pending"
        )
        rules.append({
            "rule_id": "ssh-management-frontend-allow",
            "priority": SSH_POLICY_PRIORITY,
            "action": "ALLOW",
            "direction": "ingress",
            "source": "Allow-list: h36,h37 (10.10.40.36, 10.10.40.37)",
            "source_vlan": SSH_MANAGEMENT_VLAN,
            "source_ips": sorted(SSH_MANAGEMENT_HOSTS.values()),
            "destination": SSH_FRONTEND_IP,
            "destination_host_id": SSH_FRONTEND_HOST_ID,
            "protocol": "TCP",
            "destination_port": SSH_FRONTEND_PORT,
            "enabled": True,
            "status": policy_status,
            "source_provider": "TopologyMonitor",
        })
        rules.append({
            "rule_id": "ssh-frontend-nonmanagement-drop-h38",
            "priority": SSH_POLICY_PRIORITY,
            "action": "DROP",
            "direction": "ingress",
            "source": "All hosts except h36,h37",
            "destination": SSH_FRONTEND_IP,
            "destination_host_id": SSH_FRONTEND_HOST_ID,
            "protocol": "TCP",
            "destination_port": SSH_FRONTEND_PORT,
            "enabled": True,
            "status": policy_status,
            "source_provider": "TopologyMonitor",
        })
        for server_host, server_ip in sorted(SSH_PROTECTED_SERVERS.items()):
            rules.append({
                "rule_id": "ssh-backend-load-balancer-allow-" + server_host,
                "priority": SSH_POLICY_PRIORITY,
                "action": "ALLOW",
                "direction": "egress",
                "source": SSH_FRONTEND_IP,
                "source_host_id": SSH_FRONTEND_HOST_ID,
                "destination": server_ip,
                "destination_host_id": server_host,
                "protocol": "TCP",
                "destination_port": SSH_ACTIVITY_PORT,
                "enabled": True,
                "status": policy_status,
                "source_provider": "TopologyMonitor",
            })
            rules.append({
                "rule_id": "ssh-backend-not-load-balancer-drop-" + server_host,
                "priority": SSH_POLICY_PRIORITY,
                "action": "DROP",
                "direction": "ingress",
                "source": "All hosts except SSH load balancer h38 (10.10.20.100)",
                "destination": server_ip,
                "destination_host_id": server_host,
                "protocol": "TCP",
                "destination_port": SSH_ACTIVITY_PORT,
                "enabled": True,
                "status": policy_status,
                "source_provider": "TopologyMonitor",
            })
        rules.append({
            "rule_id": "ssh-ipv6-drop",
            "priority": SSH_POLICY_PRIORITY,
            "action": "DROP",
            "direction": "ingress",
            "source": "All access ports",
            "destination": "IPv6 (all destinations)",
            "protocol": "TCP",
            "destination_port": SSH_ACTIVITY_PORT,
            "enabled": True,
            "status": policy_status,
            "source_provider": "TopologyMonitor",
        })
        for mac, block in sorted(self.blocked_devices.items()):
            rules.append({"rule_id": "device-block-" + mac.replace(":", ""),
                          "priority": DEVICE_BLOCK_PRIORITY, "action": "DROP",
                          "direction": "ingress", "source": mac,
                          "destination": "any", "enabled": True,
                          "status": "installed", "ip": block.get("ip"),
                          "switches": sorted(int(dpid) for dpid in self.datapaths),
                          "reason": block.get("reason"),
                          "request_id": block.get("request_id"),
                          "blocked_at": block.get("blocked_at"),
                          "source_provider": "TopologyMonitor"})
        return rules

    # ============================================================
    # Operational graph / link isolation (called by Person 3)
    # ============================================================

    def _rebuild_operational_graph(self):

        self.operational_graph = self.graph.copy()

        unavailable = set(self.isolated_links)
        unavailable.update(self.security_quarantined_links)
        for edge in unavailable:
            if self.operational_graph.has_edge(*edge):
                self.operational_graph.remove_edge(*edge)

        self.path_engine.set_graph(self.operational_graph)

    def _device_active_flow_links(self, mac, ip=None, attack_flow=None):
        """Return inter-switch edges for the exact recent attack flow only."""
        if not isinstance(attack_flow, dict):
            # A device-level decision is not enough to identify a physical
            # link: the endpoint may have several simultaneous flows.  Only
            # accept the compatibility case where exactly one active flow can
            # be associated with the device.  Otherwise the caller must send
            # an explicit attack_flow 5-tuple; guessing here used to isolate
            # every matching path and caused collateral link failures.
            candidates = []
            ip_value = str(ip).strip() if ip is not None else ""
            for flow in self.active_flows.values():
                if not isinstance(flow, dict):
                    continue
                if (mac not in (flow.get("src_mac"), flow.get("dst_mac"))
                        and ip_value not in (flow.get("src_ip"), flow.get("dst_ip"))):
                    continue
                path = flow.get("path") or []
                links = set()
                for index in range(len(path) - 1):
                    try:
                        edge = tuple(sorted((int(path[index]), int(path[index + 1]))))
                    except (TypeError, ValueError):
                        continue
                    if edge[0] != edge[1]:
                        links.add(edge)
                if links:
                    candidates.append(links)
            if len(candidates) != 1:
                return set()
            return candidates[0]
        src_ip = str(attack_flow.get("src_ip") or ip or "").strip()
        dst_ip = str(attack_flow.get("dst_ip") or "").strip()
        try:
            protocol = int(attack_flow.get("ip_proto"))
        except (TypeError, ValueError):
            # The live Shadow response may contain only src_ip/dst_ip.  In
            # that case infer protocol and port from the exact active flow
            # with this endpoint pair below; never broaden the match to all
            # flows belonging to the device.
            protocol = None
        try:
            dst_port = (None if attack_flow.get("dst_port") in (None, "")
                        else int(attack_flow.get("dst_port")))
        except (TypeError, ValueError):
            dst_port = None
        if not src_ip or not dst_ip:
            return set()

        candidates = []
        now = time.time()
        for flow in self.active_flows.values():
            if not isinstance(flow, dict):
                continue
            if (str(flow.get("src_ip") or "") != src_ip
                    or str(flow.get("dst_ip") or "") != dst_ip):
                continue
            if protocol is not None:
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

    def _fail_device_flow_links(self, mac, record, recovery_after=None):
        """Isolate only the link(s) carrying the identified attack flow.

        Security decisions identify an endpoint, but a physical link failure
        must identify one flow as well.  Explicit ``attack_flow`` is preferred;
        a single unambiguous active flow is retained only for compatibility.
        Ambiguous requests fail closed without touching any link.
        """
        attack_flow = record.get("attack_flow")
        links = self._device_active_flow_links(
            mac, record.get("ip"), attack_flow)
        flow_source = ("security_attack_flow" if isinstance(attack_flow, dict)
                       else "controller_active_flows")
        if not links:
            # The MAC drop rule is still an effective block.  Do not invent a
            # link failure when the attack flow is missing or ambiguous.
            result = {
                "success": True,
                "status": "no_active_path",
                "failed_links": [],
                "isolated_links": [],
                "preexisting_failures": [],
                "recovery_after": None,
                "restore_policy": "manual_only",
                "flow_source": flow_source,
                "strict_scope": "attack_flow_only",
            }
            record["security_link_failure"] = result
            return result
        isolated, preexisting, failed = [], [], []
        for edge in sorted(links):
            if edge in self.isolated_links:
                preexisting.append(list(edge))
                continue
            if edge not in self.edges:
                failed.append(list(edge))
                continue
            # Security BLOCK isolation is persistent. No timer is scheduled;
            # UNBLOCK_DEVICE also deliberately does not restore physical links.
            if self.isolate_link(*edge, recovery_after=0):
                isolated.append(list(edge))
            else:
                failed.append(list(edge))
        result = {
            "success": not failed,
            "status": "executed" if not failed else "partial_failure",
            "failed_links": failed,
            "isolated_links": isolated,
            "preexisting_failures": preexisting,
            "recovery_after": None,
            "restore_policy": "manual_only",
            "flow_source": flow_source,
            "strict_scope": "attack_flow_only",
        }
        record["security_link_failure"] = result
        # Do not schedule _auto_restore_security_flow_links.
        return result

    def _auto_restore_security_flow_links(self, mac, record):
        """Record post-recovery state after physical ports are restored."""
        if self.blocked_devices.get(mac) is not record:
            return {"success": True, "status": "stale_block_record"}
        links = record.get("security_link_failure", {}).get("isolated_links", [])
        restored = [
            list(edge) for edge in links
            if tuple(sorted((int(edge[0]), int(edge[1]))))
            not in self.isolated_links
        ]
        pending = [
            list(edge) for edge in links
            if tuple(sorted((int(edge[0]), int(edge[1]))))
            in self.isolated_links
        ]
        result = {
            "success": not pending,
            "status": "auto_restored" if not pending else "restore_pending",
            "restored": restored,
            "failed": pending,
        }
        record["security_link_recovery_result"] = result
        self.logger.info(
            "Physical security link recovery for %s: restored=%s pending=%s",
            mac, restored, pending,
        )
        return result

    def _quarantine_device_flow_links(self, mac, record):
        """Logically fail host-flow links and reroute innocent flows."""
        links = self._device_active_flow_links(mac)
        record["security_quarantined_links"] = [list(edge) for edge in sorted(links)]
        for flow_id, flow in self.active_flows.items():
            if not isinstance(flow, dict):
                continue
            if mac in (flow.get("src_mac"), flow.get("dst_mac")):
                continue
            if self._path_uses_failed_link(flow.get("path") or [], links):
                self.security_original_flow_paths.setdefault(
                    flow_id, list(flow.get("path") or [])
                )
        for edge in links:
            self.security_quarantined_links.setdefault(edge, set()).add(mac)
        if links:
            self._rebuild_operational_graph()
            record["security_reroute_result"] = self.reroute_active_flows(
                failed_links=links
            )
        else:
            record["security_reroute_result"] = {
                "success": True, "rerouted": 0, "failed": 0
            }
        return set(links)

    def _restore_device_flow_links(self, mac, record):
        """Restore eligible links and return displaced flows when possible."""
        links = {
            tuple(sorted((int(edge[0]), int(edge[1]))))
            for edge in record.get("security_quarantined_links", [])
            if isinstance(edge, (list, tuple)) and len(edge) == 2
        }
        for edge in links:
            owners = self.security_quarantined_links.get(edge)
            if owners is None:
                continue
            owners.discard(mac)
            if not owners:
                self.security_quarantined_links.pop(edge, None)
        if links:
            self._rebuild_operational_graph()
        restored, skipped, failed = [], [], []
        for flow_id, old_path in list(self.security_original_flow_paths.items()):
            flow = self.active_flows.get(flow_id)
            if not isinstance(flow, dict):
                skipped.append(flow_id)
                continue
            src_mac, dst_mac = flow.get("src_mac"), flow.get("dst_mac")
            if ((src_mac and self.is_device_blocked(src_mac)) or
                    (dst_mac and self.is_device_blocked(dst_mac))):
                skipped.append(flow_id)
                continue
            path_edges = {
                tuple(sorted((int(old_path[i]), int(old_path[i + 1]))))
                for i in range(len(old_path) - 1)
            }
            if any(not self.operational_graph.has_edge(*edge) for edge in path_edges):
                skipped.append(flow_id)
                continue
            src_location = self.host_location.get(src_mac)
            dst_location = self.host_location.get(dst_mac)
            if not src_location or not dst_location:
                skipped.append(flow_id)
                continue
            try:
                installed = self._install_path(
                    old_path, src_mac, dst_mac, flow.get("vlan_id"),
                    dst_location=dst_location,
                )
            except Exception:
                self.logger.exception(
                    "SECURITY UNBLOCK: failed to restore flow=%s", flow_id
                )
                installed = False
            if installed:
                previous_path = list(flow.get("path") or [])
                self._record_path_history(
                    flow_id, flow, previous_path, old_path,
                    "security_unblock_restore",
                )
                flow["path"] = list(old_path)
                restored.append(flow_id)
                self.security_original_flow_paths.pop(flow_id, None)
            else:
                failed.append(flow_id)
        return {"success": not failed, "restored": restored,
                "skipped": skipped, "failed": failed}

    def update_link_metric(
        self,
        src_dpid,
        dst_dpid,
        utilization=None,
        rate_bps=None,
        capacity_bps=None
    ):
        """Update traffic cost for a currently operational link."""
        self.path_engine.update_link_metric(
            src_dpid,
            dst_dpid,
            utilization=utilization,
            rate_bps=rate_bps,
            capacity_bps=capacity_bps
        )
        self.operational_graph = self.path_engine.graph.copy()

    def get_path_engine_status(self):
        return self.path_engine.status()

    def _set_port_admin_down(self, dpid, port_no, down):
        """Set/clear OpenFlow's administrative PORT_DOWN bit."""
        datapath = self.datapaths.get(int(dpid))
        key = (int(dpid), int(port_no))
        hw_addr = self.port_hw_addr.get(key)

        if datapath is None:
            self.logger.warning(
                "Cannot change port state: switch s%d is disconnected", dpid)
            return False

        if not hw_addr:
            self.logger.warning(
                "Cannot change port state: missing hardware address for s%d:%d",
                dpid, port_no)
            return False

        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        port_down = ofproto.OFPPC_PORT_DOWN
        config = port_down if down else 0

        try:
            datapath.send_msg(parser.OFPPortMod(
                datapath,
                int(port_no),
                hw_addr,
                config,
                port_down,
                0
            ))
            return True
        except Exception:
            self.logger.exception(
                "OFPPortMod failed for s%d:%d (down=%s)",
                dpid, port_no, down)
            return False

    def isolate_link(self, dpid_a, dpid_b, recovery_after=None):
        """Disable both ports, then auto-restore unless recovery is disabled.

        ``recovery_after`` is seconds; ``0`` disables automatic recovery.
        Physical failures discovered from switch events are never overridden.
        """
        edge = tuple(sorted((int(dpid_a), int(dpid_b))))

        if edge not in self.edges:
            self.logger.warning("Cannot isolate unknown link %s", edge)
            return False

        if edge in self.isolated_links:
            return True

        dpid_a, dpid_b = edge
        ports = self.link_to_port.get((dpid_a, dpid_b))
        if ports is None:
            self.logger.warning(
                "Cannot physically isolate %s: LLDP port mapping unavailable",
                edge)
            return False

        endpoints = (
            (dpid_a, int(ports[0])),
            (dpid_b, int(ports[1])),
        )
        for dpid, port_no in endpoints:
            if dpid not in self.datapaths or not self.port_hw_addr.get(
                    (dpid, port_no)):
                self.logger.warning(
                    "Cannot physically isolate %s: missing switch/port data "
                    "for s%d:%d", edge, dpid, port_no)
                return False

        self.isolated_link_ports[edge] = endpoints
        changed = []
        for dpid, port_no in endpoints:
            if not self._set_port_admin_down(dpid, port_no, down=True):
                for old_dpid, old_port in reversed(changed):
                    self._set_port_admin_down(
                        old_dpid, old_port, down=False)
                self.isolated_link_ports.pop(edge, None)
                return False
            changed.append((dpid, port_no))

        self.isolated_links.add(edge)
        self._rebuild_operational_graph()
        self._flush_forwarding_flows()
        self._refresh_clff()
        # ResilienceEngine owns recovery execution and its result history.
        # Do not reroute here as well: the topology-change event below would
        # otherwise invoke recovery a second time and overwrite a successful
        # reroute count with zero after the flow has already moved.

        self.logger.warning(
            "Link PHYSICALLY ISOLATED: %s ports=%s", edge, endpoints)
        delay = (LINK_AUTO_RECOVERY_SECONDS if recovery_after is None
                 else float(recovery_after))
        if delay > 0:
            timer = hub.spawn_after(delay, self._auto_restore_isolated_link, edge)
            self.isolated_link_recovery_timers[edge] = timer
        self._record_topology_event({
            "event_type": "link_isolation", "status": "executed",
            "failed_link": list(edge), "recovery_after": delay,
            "timestamp": time.time(),
        })
        return True
    def _auto_restore_isolated_link(self, edge):
        """Restore an administratively isolated link after its recovery delay."""
        edge = tuple(sorted((int(edge[0]), int(edge[1]))))
        self.isolated_link_recovery_timers.pop(edge, None)
        restored = self.restore_link(*edge, _from_timer=True)
        if not restored and edge in self.isolated_links:
            retry_delay = max(float(LINK_AUTO_RECOVERY_SECONDS), 1.0)
            self.isolated_link_recovery_timers[edge] = hub.spawn_after(
                retry_delay, self._auto_restore_isolated_link, edge)
        return restored
    def _manual_link_restore_loop(self):
        """Consume local one-shot requests to restore isolated links manually."""
        request_file = Path(MANUAL_LINK_RESTORE_FILE)
        while True:
            try:
                if request_file.exists():
                    # Remove first so a malformed request cannot be replayed forever.
                    payload = json.loads(request_file.read_text(encoding="utf-8"))
                    request_file.unlink(missing_ok=True)
                    links = payload.get("links", []) if isinstance(payload, dict) else []
                    if not isinstance(links, list):
                        raise ValueError("links must be a list of [dpid_a, dpid_b]")
                    for item in links:
                        if not isinstance(item, (list, tuple)) or len(item) != 2:
                            self.logger.warning("Manual link restore ignored invalid edge: %r", item)
                            continue
                        try:
                            edge = tuple(sorted((int(item[0]), int(item[1]))))
                        except (TypeError, ValueError):
                            self.logger.warning("Manual link restore ignored invalid edge: %r", item)
                            continue
                        if self.restore_link(*edge):
                            self.logger.warning("Manual physical link restore completed: %s", edge)
                        else:
                            self.logger.error("Manual physical link restore failed or link is not isolated: %s", edge)
            except FileNotFoundError:
                pass
            except Exception:
                self.logger.exception("Manual link restore request processing failed")
            hub.sleep(0.5)

    def restore_link(self, dpid_a, dpid_b, _from_timer=False):
        """Re-enable both link ports without changing Zero-Trust state.
        Existing flows are not moved back automatically, avoiding route
        flapping. LLDP will rediscover the physical link after ports return.
        """
        edge = tuple(sorted((int(dpid_a), int(dpid_b))))
        if edge not in self.isolated_links:
            return False
        timer = self.isolated_link_recovery_timers.pop(edge, None)
        if timer is not None and not _from_timer:
            try:
                hub.kill(timer)
            except Exception:
                self.logger.debug("Could not cancel recovery timer for %s", edge)
        endpoints = self.isolated_link_ports.get(edge)
        if not endpoints:
            self.logger.warning(
                "Cannot restore %s: saved endpoint port mapping is missing",
                edge)
            return False

        for dpid, port_no in endpoints:
            if dpid not in self.datapaths or not self.port_hw_addr.get(
                    (dpid, port_no)):
                self.logger.warning(
                    "Cannot restore %s: missing switch/port data for s%d:%d",
                    edge, dpid, port_no)
                return False

        restored = []
        for dpid, port_no in endpoints:
            if not self._set_port_admin_down(dpid, port_no, down=False):
                for old_dpid, old_port in reversed(restored):
                    self._set_port_admin_down(
                        old_dpid, old_port, down=True)
                return False
            restored.append((dpid, port_no))

        self.isolated_links.discard(edge)
        self.isolated_link_ports.pop(edge, None)
        self._rebuild_operational_graph()
        self._refresh_clff()

        self.logger.info(
            "Link physically restored: %s ports=%s; LLDP will rediscover it",
            edge, endpoints)
        self._record_topology_event({
            "event_type": "link_restore", "status": "executed",
            "restored_link": list(edge),
            "automatic": bool(_from_timer), "timestamp": time.time(),
        })
        return True

    def _record_topology_event(self, event):
        self.topology_events.append(dict(event))
        self.topology_events[:] = self.topology_events[-200:]

    def get_network_events(self):
        return [dict(event) for event in self.topology_events[-200:]]

    # ============================================================
    # CLFF management
    # ============================================================

    def _refresh_clff(self):
        """Drop old packet state, then rebuild or invalidate CLFF."""

        self.clff_packet_state.clear()
        self._clff_last_rebuild_reason = (
            "isolated_link_change" if self.isolated_links else "topology_change"
        )

        usable = (
            self.topology_ready
            and self.operational_graph.number_of_nodes() > 0
            and nx.is_connected(self.operational_graph)
        )

        if usable:
            self._rebuild_clff()
        else:
            self._invalidate_clff()

    def _rebuild_clff(self):

        if self.clff is None:
            return False

        try:
            success = self.clff.build_trees(
                self.operational_graph.copy(),
                dict(self.link_to_port))

            self._clff_valid = bool(success)
            self._clff_last_rebuild_at = time.time()
            self._clff_last_error = None if success else "CLFF rebuild failed"

            if success:
                self.logger.info("CLFF rebuilt: %s", self.clff.summary())
            else:
                self.logger.warning("CLFF rebuild failed")

            return bool(success)

        except Exception as exc:
            self._clff_valid = False
            self._clff_last_rebuild_at = time.time()
            self._clff_last_error = str(exc)
            self.logger.exception("CLFF rebuild error: %s", exc)
            return False

    def _invalidate_clff(self):

        self._clff_valid = False
        self._clff_last_rebuild_at = time.time()
        self._clff_last_error = "operational graph is not connected"

        if self.clff is None:
            return

        for name in ("invalidate", "clear", "reset"):
            fn = getattr(self.clff, name, None)

            if callable(fn):
                try:
                    fn()
                except Exception as exc:
                    self.logger.exception("CLFF %s() failed: %s", name, exc)
                break

        self.logger.warning("CLFF invalidated")

    def _clff_usable(self):
        return (
            self.clff is not None
            and self._clff_valid
            and self.clff.is_ready()
        )

    def _flush_forwarding_flows(self):
        """Strict-delete only the rules this app installed."""

        count = 0

        for (dpid, priority, _key), match in list(
                self.installed_flows.items()):

            datapath = self.datapaths.get(dpid)

            if datapath is None:
                continue

            ofproto = datapath.ofproto
            parser = datapath.ofproto_parser

            datapath.send_msg(parser.OFPFlowMod(
                datapath=datapath,
                command=ofproto.OFPFC_DELETE_STRICT,
                out_port=ofproto.OFPP_ANY,
                out_group=ofproto.OFPG_ANY,
                priority=priority,
                match=match))

            count += 1

        self.installed_flows.clear()

        self.logger.info("Flushed %d forwarding rule(s)", count)

    # ============================================================
    # Host learning / ARP
    # ============================================================

    def _learn_ip(self, ip, mac, vlan_id):

        if not ip or ip == "0.0.0.0" or not mac:
            return

        if ip in self.ip_vlan and (
            self.ip_vlan[ip] != vlan_id or self.ip_to_mac.get(ip) != mac
        ):
            self.logger.warning("Ignoring conflicting IP learning for %s", ip)
            return

        self.ip_to_mac[ip] = mac
        self.mac_to_ip[mac] = ip
        self.ip_vlan[ip] = vlan_id

    def _learn_host(self, dpid, in_port, src_mac, pkt=None, vlan_id=None):

        try:
            dpid, in_port = int(dpid), int(in_port)
        except (TypeError, ValueError):
            return False

        if self.is_inter_switch_port(dpid, in_port):
            return False

        if vlan_id not in ALLOWED_VLANS:
            return False

        profile = getattr(self, "vlan_port_map", {}).get((dpid, in_port))
        if not isinstance(profile, dict):
            return False
        if profile.get("role") == "security_mirror":
            return False
        if profile.get("kind") == "access":
            if profile.get("vlan_id") != vlan_id:
                return False
            if profile.get("role") not in {"endpoint", "infrastructure"}:
                return False
        elif profile.get("kind") == "trunk":
            if profile.get("role") != "gateway":
                return False
            if vlan_id not in profile.get("allowed_vlans", frozenset()):
                return False
        else:
            return False

        known_vlan = self.mac_vlan.get(src_mac)
        if known_vlan is not None and known_vlan != vlan_id:
            self.logger.warning(
                "Ignoring MAC %s seen in VLAN %d; already learned in VLAN %d",
                src_mac, vlan_id, known_vlan)
            return False

        if src_mac and src_mac.startswith("02:00:00:00:00:"):
            return False

        if self._is_broadcast_or_multicast(src_mac):
            return False

        new_location = (dpid, in_port)
        old_location = self.host_location.get(src_mac)

        if old_location is not None and old_location != new_location:

            if old_location[0] != dpid:
                self.logger.debug(
                    "Ignoring MAC flap: %s s%d:%d -> s%d:%d",
                    src_mac, old_location[0], old_location[1],
                    dpid, in_port)
                return False

            self.logger.warning(
                "Host MAC moved: %s s%d:%d -> s%d:%d",
                src_mac, old_location[0], old_location[1], dpid, in_port)

        if old_location != new_location:
            self.host_location[src_mac] = new_location
            self.logger.info(
                "Host learned: %s VLAN %d -> s%d:%d", src_mac, vlan_id, dpid, in_port)
        self.mac_vlan[src_mac] = vlan_id

        if pkt is not None:
            ipv4_pkt = pkt.get_protocol(ipv4.ipv4)

            if ipv4_pkt is not None:
                self._learn_ip(ipv4_pkt.src, src_mac, vlan_id)
        return True

    def _observe_ipv4_flow(self, dpid, in_port, src_mac, pkt, vlan_id):
        """Register IPv4 paths and install ICMP/HTTP activity rules."""
        ip_pkt = pkt.get_protocol(ipv4.ipv4)
        if ip_pkt is None:
            return

        tcp_pkt = pkt.get_protocol(tcp.tcp)
        # Do not register the Web/API sensor poll as a generic reroute flow.
        # Successful telemetry is surfaced from SQLite by the API; this avoids
        # treating an unclassified TCP/8081 connection as arbitrary activity.
        if (ip_pkt.src == "10.10.20.2" and tcp_pkt is not None
                and int(tcp_pkt.dst_port) == 8081):
            return

        src_loc = self.host_location.get(src_mac)
        if src_loc is None:
            ingress = self.vlan_port_map.get((int(dpid), int(in_port)), {})
            if (isinstance(ingress, dict)
                    and ingress.get("kind") == "access"
                    and ingress.get("role") == "endpoint"
                    and int(ingress.get("vlan_id", -1)) == int(vlan_id)):
                src_loc = (int(dpid), int(in_port))
                self.host_location[src_mac] = src_loc
                self.mac_vlan[src_mac] = int(vlan_id)
                self.logger.info(
                    "Flow observation learned source %s VLAN %d -> s%d:%d",
                    src_mac, vlan_id, dpid, in_port)
        if src_loc is None:
            return

        dst_mac = self.ip_to_mac.get(ip_pkt.dst)
        if dst_mac is None:
            eth_pkt = pkt.get_protocol(ethernet.ethernet)
            dst_mac = eth_pkt.dst if eth_pkt is not None else None
        dst_loc = self.host_location.get(dst_mac) if dst_mac else None
        dst_dpid = dst_loc[0] if dst_loc is not None else None
        gateway_loc = None

        if dst_dpid is None:
            for (candidate_dpid, candidate_port), entry in self.vlan_port_map.items():
                if not isinstance(entry, dict) or entry.get("role") != "gateway":
                    continue
                if entry.get("kind") == "trunk":
                    allowed_vlans = {
                        int(value) for value in entry.get("allowed_vlans", ())
                    }
                    gateway_matches_vlan = int(vlan_id) in allowed_vlans
                else:
                    entry_vlan = entry.get("vlan_id")
                    gateway_matches_vlan = (
                        entry_vlan is not None
                        and int(entry_vlan) == int(vlan_id)
                    )
                if gateway_matches_vlan:
                    dst_dpid = int(candidate_dpid)
                    gateway_loc = (int(candidate_dpid), int(candidate_port))
                    break

        path = []
        path_type = "none"
        if dst_dpid is not None and src_loc is not None:
            candidate = self._shortest_path(src_loc[0], dst_dpid)
            if candidate:
                path = list(candidate)
                path_type = (
                    "gateway" if gateway_loc is not None
                    else ("same_switch" if len(path) == 1 else "inter_switch")
                )

        icmp_pkt = pkt.get_protocol(icmp.icmp)
        icmp_type = getattr(icmp_pkt, "type", None) if icmp_pkt is not None else None
        if icmp_type is not None and int(icmp_pkt.type) == 8 and path:
            destination_location = gateway_loc or dst_loc
            if destination_location is not None:
                self._install_direction(
                    path, src_mac, dst_mac, destination_location[1], vlan_id,
                    extra_match={
                        "eth_type": 0x0800,
                        "ip_proto": 1,
                        "ipv4_src": ip_pkt.src,
                        "ipv4_dst": ip_pkt.dst,
                        "icmpv4_type": 8,
                    },
                    priority=ACTIVITY_TRACK_PRIORITY,
                    track_key=("activity-icmp-echo", int(vlan_id), src_mac,
                               dst_mac, ip_pkt.src, ip_pkt.dst),
                )

        tcp_src_port = int(tcp_pkt.src_port) if tcp_pkt is not None else None
        tcp_dst_port = int(tcp_pkt.dst_port) if tcp_pkt is not None else None
        udp_pkt = pkt.get_protocol(udp.udp)
        udp_src_port = int(udp_pkt.src_port) if udp_pkt is not None else None
        udp_dst_port = int(udp_pkt.dst_port) if udp_pkt is not None else None
        tracked_ssh_port = next(
            (port for port in (tcp_dst_port, tcp_src_port)
             if port in SSH_ACTIVITY_PORTS),
            None,
        )
        tracked_web_port = next(
            (port for port in (tcp_dst_port, tcp_src_port)
             if port in HTTP_ACTIVITY_PORTS),
            None,
        )
        if tracked_web_port is not None and path:
            destination_location = gateway_loc or dst_loc
            if destination_location is not None:
                port_field = "tcp_dst" if tcp_dst_port == tracked_web_port else "tcp_src"
                self._install_direction(
                    path, src_mac, dst_mac, destination_location[1], vlan_id,
                    extra_match={
                        "eth_type": 0x0800,
                        "ip_proto": 6,
                        "ipv4_src": ip_pkt.src,
                        "ipv4_dst": ip_pkt.dst,
                        port_field: tracked_web_port,
                    },
                    priority=ACTIVITY_TRACK_PRIORITY,
                    track_key=("activity-http", int(vlan_id), src_mac,
                               dst_mac, ip_pkt.src, ip_pkt.dst,
                               port_field, tracked_web_port),
                )

        tracked_dns_port = next(
            (port for port in (udp_dst_port, udp_src_port)
             if port in DNS_ACTIVITY_PORTS),
            None,
        )
        if tracked_dns_port is not None and path:
            destination_location = gateway_loc or dst_loc
            if destination_location is not None:
                port_field = "udp_dst" if udp_dst_port == tracked_dns_port else "udp_src"
                self._install_direction(
                    path, src_mac, dst_mac, destination_location[1], vlan_id,
                    extra_match={
                        "eth_type": 0x0800,
                        "ip_proto": 17,
                        "ipv4_src": ip_pkt.src,
                        "ipv4_dst": ip_pkt.dst,
                        port_field: tracked_dns_port,
                    },
                    priority=ACTIVITY_TRACK_PRIORITY,
                    track_key=("activity-dns", int(vlan_id), src_mac,
                               dst_mac, ip_pkt.src, ip_pkt.dst,
                               port_field, tracked_dns_port),
                )

        if tracked_ssh_port is not None and path:
            destination_location = gateway_loc or dst_loc
            if destination_location is not None:
                port_field = "tcp_dst" if tcp_dst_port == tracked_ssh_port else "tcp_src"
                self._install_direction(
                    path, src_mac, dst_mac, destination_location[1], vlan_id,
                    extra_match={
                        "eth_type": 0x0800,
                        "ip_proto": 6,
                        "ipv4_src": ip_pkt.src,
                        "ipv4_dst": ip_pkt.dst,
                        port_field: tracked_ssh_port,
                    },
                    priority=ACTIVITY_TRACK_PRIORITY,
                    track_key=("activity-ssh", int(vlan_id), src_mac,
                               dst_mac, ip_pkt.src, ip_pkt.dst,
                               port_field, tracked_ssh_port),
                )

        protocol = int(ip_pkt.proto)
        dst_port = (int(tcp_pkt.dst_port) if tcp_pkt is not None else
                    int(udp_pkt.dst_port) if udp_pkt is not None else None)
        flow_id = ("ipv4", int(vlan_id), src_mac, ip_pkt.dst, protocol, dst_port)
        self.register_active_flow(
            flow_id,
            {
                "src_mac": src_mac,
                "dst_mac": dst_mac,
                "vlan_id": int(vlan_id),
                "src_ip": ip_pkt.src,
                "dst_ip": ip_pkt.dst,
                "ip_proto": int(ip_pkt.proto),
                "tcp_src_port": tcp_src_port,
                "tcp_dst_port": tcp_dst_port,
                "udp_src_port": udp_src_port,
                "udp_dst_port": udp_dst_port,
                "icmp_type": int(icmp_pkt.type) if icmp_pkt is not None else None,
                "path": path,
                "path_type": path_type,
                "path_status": "active",
                "dst_dpid": gateway_loc[0] if gateway_loc is not None else (
                    dst_loc[0] if dst_loc is not None else None),
                "dst_port": gateway_loc[1] if gateway_loc is not None else (
                    dst_loc[1] if dst_loc is not None else None),
                "destination_type": (
                    "gateway" if gateway_loc is not None else "host"
                ),
            }
        )

    def _learn_from_arp(self, dpid, in_port, arp_pkt, vlan_id):

        learned = self._learn_host(
            dpid, in_port, arp_pkt.src_mac, vlan_id=vlan_id
        )
        if not learned:
            return False

        profile = getattr(self, "vlan_port_map", {}).get(
            (int(dpid), int(in_port)), {}
        )
        if profile.get("kind") == "access":
            self._learn_ip(arp_pkt.src_ip, arp_pkt.src_mac, vlan_id)
        return True

    def _try_proxy_arp(self, datapath, in_port, arp_pkt, vlan_id):
        """Answer ARP requests, including the takeover-safe VIP identity."""

        if arp_pkt.dst_ip == arp_pkt.src_ip:
            return False

        # When h38 is blocked, its learned MAC must not remain the ARP owner
        # of the VIP.  Use a stable virtual MAC that is not subject to the
        # h38 source-MAC drop.  The normal VIP PacketIn path consumes this MAC
        # as the frontend identity and rewrites traffic toward the backend.
        if (
            arp_pkt.opcode == arp.ARP_REQUEST
            and arp_pkt.dst_ip == "10.10.20.100"
            and getattr(self, "vip_takeover_active", False)
            and int(vlan_id) == 20
        ):
            target_mac = VIP_TAKEOVER_MAC
            self._send_arp_reply(
                datapath, in_port,
                arp_pkt.src_mac, arp_pkt.src_ip,
                target_mac, arp_pkt.dst_ip, vlan_id)
            self.logger.info(
                "VIP takeover proxy ARP reply: vip=%s mac=%s switch=s%d in_port=%s",
                arp_pkt.dst_ip, target_mac, int(datapath.id), in_port,
            )
            return True

        target_mac = self.ip_to_mac.get(arp_pkt.dst_ip)

        if (target_mac is None or target_mac not in self.host_location
                or self.ip_vlan.get(arp_pkt.dst_ip) != vlan_id
                or self.mac_vlan.get(target_mac) != vlan_id):
            return False

        self._send_arp_reply(
            datapath, in_port,
            arp_pkt.src_mac, arp_pkt.src_ip,
            target_mac, arp_pkt.dst_ip, vlan_id)

        return True

    def _send_arp_reply(self, datapath, out_port,
                        requester_mac, requester_ip,
                        target_mac, target_ip, vlan_id):

        pkt = packet.Packet()

        pkt.add_protocol(ethernet.ethernet(
            dst=requester_mac, src=target_mac, ethertype=ETH_TYPE_ARP))

        pkt.add_protocol(arp.arp(
            hwtype=1, proto=0x0800, hlen=6, plen=4,
            opcode=arp.ARP_REPLY,
            src_mac=target_mac, src_ip=target_ip,
            dst_mac=requester_mac, dst_ip=requester_ip))

        pkt.serialize()

        self._send_packet_out_bytes(
            datapath, datapath.ofproto.OFPP_CONTROLLER, out_port,
            pkt.data, vlan_id, data_has_vlan=False)

    # ============================================================
    # Broadcast / unknown unicast  (CLFF)
    # ============================================================

    def _port_allows_vlan(self, dpid, port_no, vlan_id):
        entry = self.vlan_port_map.get((int(dpid), int(port_no)))
        if entry is None:
            return False
        if entry["kind"] == "trunk":
            return vlan_id in entry["allowed_vlans"]
        return entry["vlan_id"] == vlan_id

    def _flow_output_actions(self, datapath, in_port, out_port, vlan_id,
                             source_mac=None):
        """Build fail-closed VLAN-aware actions for one installed flow hop."""
        dpid = int(datapath.id)
        ingress = self.vlan_port_map.get((dpid, int(in_port)))
        egress = self.vlan_port_map.get((dpid, int(out_port)))
        if (ingress is None or egress is None
                or not self._port_allows_vlan(dpid, in_port, vlan_id)
                or not self._port_allows_vlan(dpid, out_port, vlan_id)):
            return None

        parser = datapath.ofproto_parser
        data_has_vlan = ingress["kind"] == "trunk"
        actions = []
        if egress["kind"] == "trunk" and not data_has_vlan:
            actions.extend((
                parser.OFPActionPushVlan(0x8100),
                parser.OFPActionSetField(vlan_vid=OFPVID_PRESENT | vlan_id),
            ))
        elif egress["kind"] == "access" and data_has_vlan:
            actions.append(parser.OFPActionPopVlan())
        # Mirror only at the source access ingress. Mirroring trunk hops would
        # multiply every packet by the path length and can overwhelm Ryu during
        # a collection run, while the source copy is sufficient for features.
        if (PACKETIN_COLLECTION_MIRROR and not data_has_vlan
                and (not PACKETIN_COLLECTION_SOURCE_MACS
                     or str(source_mac).lower() in PACKETIN_COLLECTION_SOURCE_MACS)):
            actions.append(parser.OFPActionOutput(
                datapath.ofproto.OFPP_CONTROLLER,
                datapath.ofproto.OFPCML_NO_BUFFER,
            ))
        actions.append(parser.OFPActionOutput(int(out_port)))
        return actions

    def _flood_ethernet(self, datapath, msg, in_port, vlan_id):

        dpid = datapath.id

        self._cleanup_clff_packet_state()

        key = (vlan_id, self._get_clff_packet_key(msg))
        state = self.clff_packet_state.get(key)

        if state is None:
            state = {
                "root": self._get_clff_root(dpid, msg),
                "created": time.time(),
            }
            self.clff_packet_state[key] = state

        processed_switches = state.setdefault(
            "processed_switches",
            set()
        )

        if dpid in processed_switches:
            self.logger.debug(
                "CLFF duplicate suppressed: packet=%s switch=s%d",
                key,
                dpid
            )
            return

        processed_switches.add(dpid)

        root = state["root"]

        ports = set(self._collect_host_ports(dpid, in_port))
        try:
            destination = ":".join(
                f"{byte:02x}" for byte in bytes(msg.data)[:6]
            )
        except Exception:
            destination = ""
        if self._is_broadcast_or_multicast(destination):
            ports.update(self._get_gateway_trunk_ports(
                dpid, in_port=in_port, vlan_id=vlan_id
            ))

        if self._clff_usable() and self.clff.get_tree(root) is not None:

            for port_no in self.clff.get_forward_ports(root, dpid):

                try:
                    port_no = int(port_no)
                except (TypeError, ValueError):
                    continue

                if port_no == in_port or port_no <= 0:
                    continue

                if self._is_special_port(port_no):
                    continue

                # Only LIVE inter-switch ports.
                if (dpid, port_no) not in self.port_to_link:
                    continue

                ports.add(port_no)

        else:
            self.logger.debug(
                "CLFF unusable on s%d (root=s%d): host ports only",
                dpid, root)

        ports = {
            port_no for port_no in ports
            if self._port_allows_vlan(dpid, port_no, vlan_id)
        }
        if not ports:
            return

        self._packet_out(datapath, msg, sorted(ports), vlan_id)

    def _collect_host_ports(self, dpid, in_port):

        ports = set(self._get_host_ports_from_desc(dpid))

        for _mac, (host_dpid, host_port) in list(
                self.host_location.items()):

            if (host_dpid == dpid
                    and self._is_forwarding_access_port(dpid, host_port)):
                ports.add(host_port)

        ports.discard(in_port)

        return ports

    def _get_host_ports_from_desc(self, dpid):

        ports = set()

        for (port_dpid, port_no) in list(self.port_desc.keys()):

            if port_dpid != dpid:
                continue

            if self._is_forwarding_access_port(dpid, port_no):
                ports.add(port_no)

        return ports

    def _get_clff_packet_key(self, msg):
        """Same packet -> same key on every switch."""

        try:
            data = bytes(msg.data)
        except Exception:
            data = str(msg.data).encode("utf-8", errors="ignore")

        src = dst = ethertype = None

        try:
            eth = packet.Packet(data).get_protocol(ethernet.ethernet)
            if eth is not None:
                src, dst, ethertype = eth.src, eth.dst, eth.ethertype
        except Exception:
            pass

        return (src, dst, ethertype, hash(data))

    def _get_clff_root(self, ingress_dpid, msg):
        """Root = switch where the source host is attached."""

        try:
            eth = packet.Packet(msg.data).get_protocol(ethernet.ethernet)
        except Exception:
            return ingress_dpid

        if eth is not None:
            location = self.host_location.get(eth.src)

            if location is not None and location[0] in self.graph:
                return location[0]

        return ingress_dpid

    def _cleanup_clff_packet_state(self):

        now = time.time()

        for key in [k for k, s in self.clff_packet_state.items()
                    if now - s.get("created", now)
                    > CLFF_PACKET_STATE_TIMEOUT]:
            self.clff_packet_state.pop(key, None)

    # ============================================================
    # Port classification
    # ============================================================

    def _is_security_mirror_port(self, dpid, port_no, port_name=None):
        profile = getattr(self, "vlan_port_map", {}).get((int(dpid), int(port_no)))
        if isinstance(profile, dict) and profile.get("role") == "security_mirror":
            return True
        if port_name is None:
            port_name = getattr(self, "port_desc", {}).get((int(dpid), int(port_no)), "")
        return "sec-mir-" in str(port_name).lower()

    def is_inter_switch_port(self, dpid, port_no):

        try:
            port_no = int(port_no)
        except (TypeError, ValueError):
            return False

        return (
            (dpid, port_no) in self.port_to_link
            or (dpid, port_no) in self.known_switch_ports
        )

    def is_host_port(self, dpid, port_no):

        try:
            port_no = int(port_no)
        except (TypeError, ValueError):
            return False

        if port_no <= 0 or self._is_special_port(port_no):
            return False

        if self.is_inter_switch_port(dpid, port_no):
            return False
        if self._is_security_mirror_port(dpid, port_no):
            return False
        profile = getattr(self, "vlan_port_map", {}).get((int(dpid), port_no))
        return (
            isinstance(profile, dict)
            and profile.get("kind") == "access"
            and profile.get("role") == "endpoint"
        )

    def _is_forwarding_access_port(self, dpid, port_no):
        try:
            dpid, port_no = int(dpid), int(port_no)
        except (TypeError, ValueError):
            return False
        if port_no <= 0 or self._is_special_port(port_no):
            return False
        if self.is_inter_switch_port(dpid, port_no):
            return False
        if self._is_security_mirror_port(dpid, port_no):
            return False
        profile = getattr(self, "vlan_port_map", {}).get((dpid, port_no))
        return (
            isinstance(profile, dict)
            and profile.get("kind") == "access"
            and profile.get("role") in {"endpoint", "infrastructure"}
        )

    def _get_gateway_trunk_ports(self, dpid, in_port=None, vlan_id=None):
        if not getattr(self, "vlan_map_ready", False):
            return set()
        ports = set()
        for (port_dpid, port_no), profile in getattr(self, "vlan_port_map", {}).items():
            if int(port_dpid) != int(dpid) or not isinstance(profile, dict):
                continue
            if profile.get("kind") != "trunk" or profile.get("role") != "gateway":
                continue
            if in_port is not None and int(port_no) == int(in_port):
                continue
            if vlan_id is not None and int(vlan_id) not in profile.get("allowed_vlans", frozenset()):
                continue
            ports.add(int(port_no))
        return ports

    def _is_special_port(self, port_no):

        try:
            port_no = int(port_no)
        except Exception:
            return False

        return (
            port_no >= ofproto_v1_3.OFPP_MAX
            or port_no == ofproto_v1_3.OFPP_LOCAL
        )

    def _is_broadcast_or_multicast(self, mac):

        mac = str(mac).lower()

        if mac == "ff:ff:ff:ff:ff:ff":
            return True

        try:
            return bool(int(mac.split(":")[0], 16) & 1)
        except Exception:
            return False

    # ============================================================
    # Shortest path (operational graph)
    # ============================================================

    def _shortest_path(self, src_dpid, dst_dpid):
        """Return the best operational path, including live utilization."""
        result = self.path_engine.get_best_path(
            src=src_dpid,
            dst=dst_dpid,
            graph=self.operational_graph,
            network_state=self.path_engine.network_state,
        )
        return result.get("path") if result.get("success") else None

    def get_forwarding_port(self, src_dpid, dst_dpid):

        if src_dpid == dst_dpid:
            return None

        path = self._shortest_path(src_dpid, dst_dpid)

        if not path or len(path) < 2:
            return None

        link = self.link_to_port.get((src_dpid, path[1]))

        return link[0] if link else None

    def _next_port_on_path(self, path, dpid, dst_port):
        """Output port on `dpid` for a path that contains it."""

        if dpid not in path:
            return None

        index = path.index(dpid)

        if index == len(path) - 1:
            return dst_port

        link = self.link_to_port.get((dpid, path[index + 1]))

        return link[0] if link else None

    # ============================================================
    # Flow installation
    # ============================================================

    @staticmethod
    def _ipv4_flow_match_fields(pkt):
        """Return exact L3/L4 fields for a real IPv4 packet, if available."""
        ip_pkt = pkt.get_protocol(ipv4.ipv4)
        if ip_pkt is None:
            return {}
        fields = {
            "eth_type": 0x0800,
            "ip_proto": int(ip_pkt.proto),
            "ipv4_src": ip_pkt.src,
            "ipv4_dst": ip_pkt.dst,
        }
        tcp_pkt = pkt.get_protocol(tcp.tcp)
        udp_pkt = pkt.get_protocol(udp.udp)
        if tcp_pkt is not None:
            fields.update({
                "tcp_src": int(tcp_pkt.src_port),
                "tcp_dst": int(tcp_pkt.dst_port),
            })
        elif udp_pkt is not None:
            fields.update({
                "udp_src": int(udp_pkt.src_port),
                "udp_dst": int(udp_pkt.dst_port),
            })
        return fields

    def _install_path(self, path, src_mac, dst_mac, vlan_id=None,
                      dst_location=None, extra_match=None,
                      confirm_install=False):
        """Install a path; optionally require BarrierReply on every switch."""
        if vlan_id is None:
            vlan_id = self.mac_vlan.get(src_mac)

        if vlan_id not in ALLOWED_VLANS:
            return {
                "success": False,
                "status": "invalid_vlan",
                "switch_results": [],
            } if confirm_install else False

        dst_loc = dst_location or self.host_location.get(dst_mac)
        src_loc = self.host_location.get(src_mac)

        if not path or dst_loc is None:
            return {
                "success": False,
                "status": "missing_path_or_destination",
                "switch_results": [],
            } if confirm_install else False

        path = list(path)

        if path[-1] != int(dst_loc[0]):
            return {
                "success": False,
                "status": "destination_switch_mismatch",
                "switch_results": [],
            } if confirm_install else False

        if confirm_install:
            return self._install_path_confirmed(
                path, src_mac, dst_mac, vlan_id,
                dst_loc, src_loc, extra_match
            )

        forward_ok = self._install_direction(
            path, src_mac, dst_mac, dst_loc[1], vlan_id,
            extra_match=extra_match,
        )

        if not forward_ok:
            return False

        if (
            src_loc is not None
            and int(src_loc[0]) == int(path[0])
            and self.host_location.get(dst_mac) is not None
        ):
            reverse_ok = self._install_direction(
                list(reversed(path)),
                dst_mac,
                src_mac,
                src_loc[1],
                vlan_id,
            )

            if not reverse_ok:
                return False

        return True

    def _install_direction(self, path, eth_src, eth_dst, final_port, vlan_id,
                           extra_match=None, priority=REROUTE_PRIORITY,
                           track_key=None):
        """Match untagged access ingress and VLAN-tagged trunk ingress."""

        hops = []
        src_loc = self.host_location.get(eth_src)
        if src_loc is None:
            return False

        for i in range(len(path) - 1):
            link = self.link_to_port.get((path[i], path[i + 1]))

            if link is None:
                self.logger.warning(
                    "Missing port mapping s%d->s%d", path[i], path[i + 1])
                return False

            ingress_port = src_loc[1] if i == 0 else self.link_to_port[(path[i - 1], path[i])][1]
            hops.append((path[i], ingress_port, link[0]))

        last_ingress = src_loc[1] if len(path) == 1 else self.link_to_port[(path[-2], path[-1])][1]
        hops.append((path[-1], last_ingress, final_port))

        flow_rules = []
        for dpid, in_port, out_port in hops:
            datapath = self.datapaths.get(dpid)
            if datapath is None:
                self.logger.warning("Cannot install path: s%d is disconnected", dpid)
                return False

            parser = datapath.ofproto_parser
            actions = self._flow_output_actions(
                datapath, in_port, out_port, vlan_id, source_mac=eth_src)
            if actions is None:
                self.logger.warning(
                    "Cannot install VLAN %d path on s%d:%d -> %d",
                    vlan_id, dpid, in_port, out_port)
                return False
            match_fields = {
                "in_port": in_port,
                "eth_src": eth_src,
                "eth_dst": eth_dst,
                "vlan_vid": (
                    OFPVID_PRESENT | vlan_id
                    if self.vlan_port_map[(int(dpid), int(in_port))]["kind"] == "trunk"
                    else OFPVID_NONE
                ),
            }
            match_fields.update(extra_match or {})
            match = parser.OFPMatch(**match_fields)
            flow_rules.append((datapath, match, actions))

        for datapath, match, actions in flow_rules:
            self._add_flow(
                datapath, priority, match, actions,
                idle_timeout=HOST_FLOW_IDLE_TIMEOUT,
                hard_timeout=HOST_FLOW_HARD_TIMEOUT,
                track_key=track_key or ("path", vlan_id, eth_src, eth_dst))

        return True

    def _install_path_confirmed(self, path, src_mac, dst_mac, vlan_id,
                                dst_loc, src_loc, extra_match=None):
        """Build both path directions, then confirm each switch batch by barrier."""
        pending = {}

        def collect_direction(
            route, eth_src, eth_dst, final_port, match_extra=None
        ):
            source_location = self.host_location.get(eth_src)

            if source_location is None:
                return False

            hops = []

            for index in range(len(route) - 1):
                out_link = self.link_to_port.get(
                    (route[index], route[index + 1])
                )

                if out_link is None:
                    self.logger.warning(
                        "Missing port mapping s%d->s%d",
                        route[index], route[index + 1]
                    )
                    return False

                if index == 0:
                    ingress = source_location[1]
                else:
                    in_link = self.link_to_port.get(
                        (route[index - 1], route[index])
                    )

                    if in_link is None:
                        self.logger.warning(
                            "Missing ingress mapping s%d->s%d",
                            route[index - 1], route[index]
                        )
                        return False

                    ingress = in_link[1]

                hops.append((route[index], ingress, out_link[0]))

            if len(route) == 1:
                final_ingress = source_location[1]
            else:
                last_link = self.link_to_port.get(
                    (route[-2], route[-1])
                )

                if last_link is None:
                    self.logger.warning(
                        "Missing final ingress mapping s%d->s%d",
                        route[-2], route[-1]
                    )
                    return False

                final_ingress = last_link[1]

            hops.append((route[-1], final_ingress, final_port))

            track_key = ("path", vlan_id, eth_src, eth_dst)

            for dpid, in_port, out_port in hops:
                datapath = self.datapaths.get(dpid)

                if datapath is None:
                    self.logger.warning(
                        "Cannot confirm path: s%d is disconnected", dpid
                    )
                    return False

                actions = self._flow_output_actions(
                    datapath, in_port, out_port,
                    vlan_id, source_mac=eth_src
                )

                if actions is None:
                    self.logger.warning(
                        "Cannot build VLAN %d action on s%d:%d->%d",
                        vlan_id, dpid, in_port, out_port
                    )
                    return False

                port_info = self.vlan_port_map.get(
                    (int(dpid), int(in_port))
                )

                if not isinstance(port_info, dict):
                    self.logger.warning(
                        "Missing VLAN metadata on s%d:%d",
                        dpid, in_port
                    )
                    return False

                match_fields = {
                    "in_port": in_port,
                    "eth_src": eth_src,
                    "eth_dst": eth_dst,
                    "vlan_vid": (
                        OFPVID_PRESENT | vlan_id
                        if port_info.get("kind") == "trunk"
                        else OFPVID_NONE
                    ),
                }

                match_fields.update(match_extra or {})

                parser = datapath.ofproto_parser
                match = parser.OFPMatch(**match_fields)
                ofproto = datapath.ofproto

                flow_mod = parser.OFPFlowMod(
                    datapath=datapath,
                    priority=REROUTE_PRIORITY,
                    match=match,
                    instructions=[
                        parser.OFPInstructionActions(
                            ofproto.OFPIT_APPLY_ACTIONS,
                            actions
                        )
                    ],
                    idle_timeout=HOST_FLOW_IDLE_TIMEOUT,
                    hard_timeout=HOST_FLOW_HARD_TIMEOUT,
                )

                pending.setdefault(int(dpid), []).append({
                    "datapath": datapath,
                    "message": flow_mod,
                    "match": match,
                    "priority": REROUTE_PRIORITY,
                    "track_key": track_key,
                })

            return True

        if not collect_direction(
            path, src_mac, dst_mac, dst_loc[1], extra_match
        ):
            return {
                "success": False,
                "status": "forward_rule_build_failed",
                "confirmed_switches": [],
                "failed_switches": [],
                "switch_results": [],
            }

        if (
            src_loc is not None
            and int(src_loc[0]) == int(path[0])
            and self.host_location.get(dst_mac) is not None
        ):
            if not collect_direction(
                list(reversed(path)),
                dst_mac,
                src_mac,
                src_loc[1]
            ):
                return {
                    "success": False,
                    "status": "reverse_rule_build_failed",
                    "confirmed_switches": [],
                    "failed_switches": [],
                    "switch_results": [],
                }

        if not pending:
            return {
                "success": False,
                "status": "empty_path_batch",
                "confirmed_switches": [],
                "failed_switches": [],
                "switch_results": [],
            }

        switch_results = []
        confirmed = []
        failed = []

        for switch_id in sorted(pending):
            entries = pending[switch_id]
            datapath = self.datapaths.get(switch_id)

            if datapath is None:
                result = {
                    "success": False,
                    "status": "disconnected",
                    "barrier_received": False,
                    "openflow_errors": [],
                    "error": "datapath unavailable",
                }
            else:
                try:
                    result = self._send_security_flow_batch(
                        datapath,
                        [entry["message"] for entry in entries]
                    )
                except Exception as exc:
                    self.logger.exception(
                        "Path FlowMod confirmation raised on s%d",
                        switch_id
                    )
                    result = {
                        "success": False,
                        "status": "exception",
                        "barrier_received": False,
                        "openflow_errors": [],
                        "error": str(exc),
                    }

            ok = bool(result.get("success"))

            switch_results.append({
                "dpid": int(switch_id),
                "success": ok,
                "status": result.get("status", "unknown"),
                "barrier_received": bool(
                    result.get("barrier_received")
                ),
                "barrier_error_received": bool(
                    result.get("barrier_error_received")
                ),
                "openflow_errors": list(
                    result.get("openflow_errors") or []
                ),
                "error": result.get("error"),
                "flow_mod_count": len(entries),
            })

            if ok:
                confirmed.append(int(switch_id))

                for entry in entries:
                    self.installed_flows[(
                        int(switch_id),
                        entry["priority"],
                        entry["track_key"]
                    )] = entry["match"]
            else:
                failed.append(int(switch_id))

        success = (
            not failed
            and len(confirmed) == len(pending)
        )

        return {
            "success": success,
            "status": "confirmed" if success else "partial_install",
            "flow_mod_count": sum(
                len(entries) for entries in pending.values()
            ),
            "confirmed_switches": confirmed,
            "failed_switches": failed,
            "switch_results": switch_results,
        }

    def _install_output_flow(self, datapath, in_port, dst_mac, out_port, vlan_id,
                             extra_match=None):

        parser = datapath.ofproto_parser

        src_mac = None
        for mac, location in self.host_location.items():
            if location == (datapath.id, in_port):
                src_mac = mac
                break
        if src_mac is None:
            return
        match_fields = {
            "in_port": in_port, "eth_src": src_mac, "eth_dst": dst_mac,
            "vlan_vid": OFPVID_PRESENT | vlan_id,
        }
        match_fields.update(extra_match or {})
        match = parser.OFPMatch(**match_fields)

        actions = self._flow_output_actions(
            datapath, in_port, out_port, vlan_id, source_mac=src_mac)
        if actions is None:
            self.logger.warning(
                "Cannot install VLAN %d output flow on s%d:%d -> %d",
                vlan_id, datapath.id, in_port, out_port)
            return

        self._add_flow(
            datapath, NORMAL_PRIORITY, match, actions,
            idle_timeout=HOST_FLOW_IDLE_TIMEOUT,
            hard_timeout=HOST_FLOW_HARD_TIMEOUT,
            track_key=("out", vlan_id, in_port, src_mac, dst_mac))

    def _add_flow(self, datapath, priority, match, actions,
                  idle_timeout=0, hard_timeout=0, track_key=None):

        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        datapath.send_msg(parser.OFPFlowMod(
            datapath=datapath,
            priority=priority,
            match=match,
            instructions=[parser.OFPInstructionActions(
                ofproto.OFPIT_APPLY_ACTIONS, actions)],
            idle_timeout=idle_timeout,
            hard_timeout=hard_timeout))

        if track_key is not None:
            self.installed_flows[
                (datapath.id, priority, track_key)] = match

    def _packet_out(self, datapath, msg, out_port, vlan_id):
        in_port = int(msg.match["in_port"])
        ingress = self.vlan_port_map.get((int(datapath.id), in_port), {})
        data_has_vlan = ingress.get("kind") == "trunk"
        ports = out_port if isinstance(out_port, (list, tuple, set)) else [out_port]
        self._send_packet_out_bytes(
            datapath, in_port, ports, msg.data, vlan_id,
            data_has_vlan=data_has_vlan)

    def _send_packet_out_bytes(self, datapath, in_port, out_ports,
                               data, vlan_id, data_has_vlan):
        parser = datapath.ofproto_parser
        ofproto = datapath.ofproto
        if not isinstance(out_ports, (list, tuple, set)):
            out_ports = [out_ports]
        for port_no in out_ports:
            if not self._port_allows_vlan(datapath.id, port_no, vlan_id):
                continue
            entry = self.vlan_port_map[(int(datapath.id), int(port_no))]
            actions = []
            if entry["kind"] == "trunk" and not data_has_vlan:
                actions.extend((
                    parser.OFPActionPushVlan(0x8100),
                    parser.OFPActionSetField(vlan_vid=OFPVID_PRESENT | vlan_id),
                ))
            elif entry["kind"] == "access" and data_has_vlan:
                actions.append(parser.OFPActionPopVlan())
            actions.append(parser.OFPActionOutput(int(port_no)))
            datapath.send_msg(parser.OFPPacketOut(
                datapath=datapath,
                buffer_id=ofproto.OFP_NO_BUFFER,
                in_port=in_port,
                actions=actions,
                data=data))

    # ============================================================
    # PortStats sampler
    # ============================================================

    def _port_stats_loop(self):
        while True:
            try:
                for datapath in list(self.datapaths.values()):
                    parser = datapath.ofproto_parser
                    ofproto = datapath.ofproto
                    datapath.send_msg(
                        parser.OFPPortStatsRequest(
                            datapath,
                            0,
                            ofproto.OFPP_ANY
                        )
                    )
                    datapath.send_msg(parser.OFPFlowStatsRequest(datapath))
            except Exception as exc:
                self.logger.debug("PortStats loop error: %s", exc)

            hub.sleep(PORT_STATS_INTERVAL)

    def _congestion_reoptimization_loop(self):
        """Re-evaluate active paths using the latest link utilization.

        This is deliberately a network decision only: security components may
        request isolation/rerouting, but this worker never classifies traffic
        or changes trust/security state.  Physical failure recovery remains
        handled by the topology-change/resilience workflow.
        """
        while True:
            try:
                if self.topology_ready and self.active_flows:
                    self._reroute_congested_flows()
            except Exception:
                self.logger.exception(
                    "Congestion reoptimization loop error"
                )

            hub.sleep(CONGESTION_REEVAL_INTERVAL)

    def _reroute_congested_flows(self):
        """Move active flows only when the new path materially improves cost."""
        rerouted = 0

        for flow_id, flow in list(self.active_flows.items()):
            if not isinstance(flow, dict):
                continue

            last_reroute = self.congestion_last_reroute.get(flow_id)
            if (
                last_reroute is not None
                and time.time() - last_reroute
                < CONGESTION_REROUTE_COOLDOWN
            ):
                continue

            src_mac = flow.get("src_mac")
            dst_mac = flow.get("dst_mac")
            src_location = self.host_location.get(src_mac)
            dst_location = self.host_location.get(dst_mac)
            current_path = flow.get("path") or []

            if (
                not src_location
                or not dst_location
                or not current_path
            ):
                continue

            proposed_path = self._shortest_path(
                src_location[0], dst_location[0]
            )

            if not proposed_path or not self.path_engine.should_reroute(
                current_path,
                proposed_path,
                network_state=self.path_engine.network_state,
                graph=self.operational_graph,
            ):
                continue

            current_eval = self.path_engine.evaluate_path(
                current_path,
                network_state=self.path_engine.network_state,
            )
            proposed_eval = self.path_engine.evaluate_path(
                proposed_path,
                network_state=self.path_engine.network_state,
            )

            # Hysteresis gate: do not migrate a flow merely because another
            # path is marginally cheaper.  A congestion migration starts only
            # when the currently used path is actually above the configured
            # congestion threshold.  This prevents oscillation such as
            # direct-path -> alternate-path -> direct-path at 40-50% load.
            if (
                current_eval.max_utilization
                < self.path_engine.congestion_threshold
            ):
                continue

            # Do not move congestion from one saturated path to another.
            # If every available alternative is also above the threshold,
            # keep the current route and wait for the next telemetry sample.
            if (
                proposed_eval.max_utilization
                >= self.path_engine.congestion_threshold
            ):
                self.logger.debug(
                    "CONGESTION REROUTE skipped flow=%s: "
                    "current=%.1f%% proposed=%.1f%%",
                    flow_id,
                    current_eval.max_utilization * 100.0,
                    proposed_eval.max_utilization * 100.0,
                )
                continue

            if not self._install_path(proposed_path, src_mac, dst_mac):
                self.logger.warning(
                    "CONGESTION REROUTE failed flow=%s proposed=%s",
                    flow_id,
                    proposed_path,
                )
                continue

            flow["path"] = list(proposed_path)
            self.congestion_last_reroute[flow_id] = time.time()
            rerouted += 1
            self.logger.warning(
                "CONGESTION REROUTE flow=%s old_path=%s new_path=%s "
                "old_cost=%.3f new_cost=%.3f old_max_util=%.1f%% "
                "new_max_util=%.1f%%",
                flow_id,
                current_path,
                proposed_path,
                current_eval.cost,
                proposed_eval.cost,
                current_eval.max_utilization * 100.0,
                proposed_eval.max_utilization * 100.0,
            )

        if rerouted:
            self.logger.info(
                "CONGESTION REOPTIMIZATION completed rerouted=%d",
                rerouted,
            )

    # ============================================================
    # LLDP sender
    # ============================================================

    def _lldp_loop(self):

        while True:

            try:
                self._send_lldp_once()

                # Also prune stale links even if no LLDP arrives.
                self._update_topology_from_lldp()

            except Exception as exc:
                self.logger.exception("LLDP loop error: %s", exc)

            hub.sleep(LLDP_INTERVAL)

    def _send_lldp_once(self):

        if lldp is None or not self.vlan_map_ready:
            return

        for dpid, datapath in list(self.datapaths.items()):

            for port_no in self._get_valid_physical_ports(dpid):
                entry = self.vlan_port_map.get((int(dpid), int(port_no)))
                if entry is None or entry["kind"] != "trunk":
                    continue

                try:
                    self._send_lldp(datapath, port_no)
                except Exception as exc:
                    self.logger.debug(
                        "LLDP send failed s%d:%d: %s", dpid, port_no, exc)

    def _get_valid_physical_ports(self, dpid):

        return {
            port_no
            for (port_dpid, port_no) in list(self.port_desc.keys())
            if port_dpid == dpid
            and port_no > 0
            and not self._is_special_port(port_no)
        }

    def _send_lldp(self, datapath, port_no):

        if lldp is None or not self.vlan_map_ready:
            return
        entry = self.vlan_port_map.get((int(datapath.id), int(port_no)))
        if entry is None or entry["kind"] != "trunk":
            return

        dpid = datapath.id

        lldp_pkt = lldp.lldp(tlvs=[
            lldp.ChassisID(
                subtype=lldp.ChassisID.SUB_LOCALLY_ASSIGNED,
                chassis_id=str(dpid).encode()),
            lldp.PortID(
                subtype=lldp.PortID.SUB_PORT_COMPONENT,
                port_id=str(port_no).encode()),
            lldp.TTL(ttl=LLDP_INTERVAL * 2),
            lldp.End(),
        ])

        pkt = packet.Packet()

        pkt.add_protocol(ethernet.ethernet(
            dst=LLDP_MAC,
            src=self._get_switch_mac(dpid),
            ethertype=ETH_TYPE_LLDP))

        pkt.add_protocol(lldp_pkt)
        pkt.serialize()

        parser = datapath.ofproto_parser
        ofproto = datapath.ofproto

        datapath.send_msg(parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=ofproto.OFP_NO_BUFFER,
            in_port=ofproto.OFPP_CONTROLLER,
            actions=[parser.OFPActionOutput(port_no)],
            data=pkt.data))

    @staticmethod
    def _get_switch_mac(dpid):

        return "02:%02x:%02x:%02x:%02x:%02x" % (
            (dpid >> 32) & 0xff,
            (dpid >> 24) & 0xff,
            (dpid >> 16) & 0xff,
            (dpid >> 8) & 0xff,
            dpid & 0xff)

    # ============================================================
    # Reroute host event
    # ============================================================

    @set_ev_cls(EventRerouteHost)
    def handle_reroute_host(self, ev):

        host_ip = ev.host_ip
        request_id = ev.request_id

        mac = self.ip_to_mac.get(host_ip)

        if mac is None or mac not in self.host_location:
            self.logger.warning(
                "Reroute: unknown host %s (request_id=%s)",
                host_ip, request_id)
            return

        self.logger.info(
            "Reroute requested for %s (request_id=%s)", host_ip, request_id)

        rerouted = 0

        for _fid, flow in list(self.active_flows.items()):

            if not isinstance(flow, dict):
                continue

            if host_ip not in (flow.get("src_ip"), flow.get("dst_ip")):
                continue

            src_mac = flow.get("src_mac")
            dst_mac = flow.get("dst_mac")

            src_loc = self.host_location.get(src_mac)
            dst_loc = self.host_location.get(dst_mac)

            if src_loc is None or dst_loc is None:
                continue

            current_path = None
            for flow in self.active_flows.values():
                if isinstance(flow, dict) and flow.get("src_mac") == src_mac and flow.get("dst_mac") == dst_mac:
                    current_path = flow.get("path") or []
                    break
            if not current_path:
                current_path = [src_loc[0], dst_loc[0]]

            decision = self.path_engine.get_backup_path(
                current_path=current_path,
                src=src_loc[0],
                dst=dst_loc[0],
                graph=self.operational_graph,
                network_state=self.path_engine.network_state,
            )
            path = decision.get("path") if decision.get("success") else None

            if path and self._install_path(path, src_mac, dst_mac):
                rerouted += 1

        self.logger.info(
            "Reroute done for %s: %d flow(s) (request_id=%s)",
            host_ip, rerouted, request_id)

    @staticmethod
    def _path_uses_failed_link(path, failed_links):
        """Return True when a flow path traverses one of the failed edges."""
        if not path or not failed_links:
            return False

        failed = {
            tuple(sorted((int(src), int(dst))))
            for src, dst in failed_links
        }
        path_edges = {
            tuple(sorted((int(path[index]), int(path[index + 1]))))
            for index in range(len(path) - 1)
        }
        return bool(path_edges & failed)

    def reroute_active_flows(self, failed_links=None, confirm_install=False):
        """Reroute affected flows and return per-flow installation evidence."""
        active_items = list(self.active_flows.items())

        if not active_items:
            # RECOVERY_RETURN_COMPAT_EARLY
            if not confirm_install:
                return {"success": True, "rerouted": 0, "failed": 0}
            return {
                "success": True,
                "status": "no_active_flows",
                "active_flows": 0,
                "considered": 0,
                "skipped": 0,
                "rerouted": 0,
                "failed": 0,
                "confirm_install": bool(confirm_install),
                "flow_results": [],
            }

        rerouted = 0
        failed = 0
        skipped = 0
        considered = 0
        flow_results = []

        normalized_links = sorted(
            tuple(sorted((int(a), int(b))))
            for a, b in (failed_links or ())
        )

        self.logger.warning(
            "SELF-HEALING: Starting recovery for %d active flow(s) "
            "failed_links=%s confirm_install=%s",
            len(active_items), normalized_links, confirm_install,
        )

        def add_result(flow_id, flow, old_path, status, **extra):
            row = {
                "flow_id": str(flow_id),
                "source_ip": (
                    flow.get("src_ip") if isinstance(flow, dict) else None
                ),
                "destination_ip": (
                    flow.get("dst_ip") if isinstance(flow, dict) else None
                ),
                "source_mac": (
                    flow.get("src_mac") if isinstance(flow, dict) else None
                ),
                "destination_mac": (
                    flow.get("dst_mac") if isinstance(flow, dict) else None
                ),
                "vlan_id": (
                    flow.get("vlan_id") if isinstance(flow, dict) else None
                ),
                "old_path": list(old_path or []),
                "new_path": None,
                "status": status,
            }

            row.update(extra)
            flow_results.append(row)

        for flow_id, flow in active_items:
            if not isinstance(flow, dict):
                failed += 1
                add_result(
                    flow_id, None, [], "invalid_flow_record"
                )
                continue

            src_mac = flow.get("src_mac")
            dst_mac = flow.get("dst_mac")
            src_ip = flow.get("src_ip")
            dst_ip = flow.get("dst_ip")
            old_path = list(flow.get("path") or [])

            if (
                (src_mac and self.is_device_blocked(src_mac))
                or (dst_mac and self.is_device_blocked(dst_mac))
            ):
                skipped += 1
                add_result(
                    flow_id, flow, old_path,
                    "skipped_blocked_endpoint"
                )
                continue

            if (
                failed_links is not None
                and not self._path_uses_failed_link(
                    old_path, failed_links
                )
            ):
                skipped += 1
                add_result(
                    flow_id, flow, old_path, "skipped_unaffected"
                )
                continue

            considered += 1

            if not src_mac:
                failed += 1
                add_result(
                    flow_id, flow, old_path, "missing_source_mac"
                )
                continue

            src_loc = self.host_location.get(src_mac)
            dst_loc = self.host_location.get(dst_mac)

            if (
                dst_loc is None
                and flow.get("destination_type") == "gateway"
            ):
                try:
                    dst_loc = (
                        int(flow["dst_dpid"]),
                        int(flow["dst_port"])
                    )
                except (KeyError, TypeError, ValueError):
                    dst_loc = None

            if not src_loc or not dst_loc:
                failed += 1
                add_result(
                    flow_id, flow, old_path,
                    "endpoint_location_unavailable",
                    error="cannot locate source or destination"
                )
                continue

            backup = self.path_engine.get_backup_path(
                current_path=old_path,
                src=src_loc[0],
                dst=dst_loc[0],
                graph=self.operational_graph,
                network_state=self.path_engine.network_state,
            )

            new_path = (
                backup.get("path")
                if isinstance(backup, dict)
                else None
            )

            if not new_path:
                failed += 1
                add_result(
                    flow_id, flow, old_path,
                    "no_operational_backup_path"
                )
                continue

            new_path = list(new_path)

            if new_path == old_path:
                skipped += 1
                add_result(
                    flow_id, flow, old_path,
                    "skipped_unchanged_path",
                    new_path=new_path
                )
                continue

            try:
                if confirm_install:
                    install_result = self._install_path(
                        new_path,
                        src_mac,
                        dst_mac,
                        flow.get("vlan_id"),
                        dst_location=dst_loc,
                        confirm_install=True,
                    )

                    installed = (
                        isinstance(install_result, dict)
                        and bool(install_result.get("success"))
                    )
                else:
                    # Preserve the legacy signature for existing callers.
                    installed = bool(self._install_path(
                        new_path,
                        src_mac,
                        dst_mac,
                        flow.get("vlan_id"),
                        dst_location=dst_loc,
                    ))

                    install_result = {
                        "success": installed,
                        "status": (
                            "sent_unconfirmed"
                            if installed else "install_failed"
                        ),
                        "switch_results": [],
                    }

            except Exception as exc:
                self.logger.exception(
                    "SELF-HEALING: Failed to install flow=%s",
                    flow_id
                )
                installed = False
                install_result = {
                    "success": False,
                    "status": "exception",
                    "error": str(exc),
                    "switch_results": [],
                }

            if installed:
                self._record_path_history(
                    flow_id, flow, old_path,
                    new_path, "link_failure"
                )

                flow["path"] = list(new_path)
                rerouted += 1

                add_result(
                    flow_id, flow, old_path,
                    "confirmed" if confirm_install else "sent_unconfirmed",
                    new_path=new_path,
                    install_success=True,
                    install_status=install_result.get("status"),
                    confirmed_switches=install_result.get(
                        "confirmed_switches", []
                    ),
                    failed_switches=install_result.get(
                        "failed_switches", []
                    ),
                    switch_results=install_result.get(
                        "switch_results", []
                    ),
                )
            else:
                failed += 1

                add_result(
                    flow_id, flow, old_path,
                    "install_not_confirmed",
                    new_path=new_path,
                    install_success=False,
                    install_status=install_result.get("status"),
                    confirmed_switches=install_result.get(
                        "confirmed_switches", []
                    ),
                    failed_switches=install_result.get(
                        "failed_switches", []
                    ),
                    switch_results=install_result.get(
                        "switch_results", []
                    ),
                    error=install_result.get("error"),
                )

        success = failed == 0

        if failed:
            status = "partial_failure"
        elif rerouted and confirm_install:
            status = "confirmed_recovery"
        elif rerouted:
            status = "install_sent_unconfirmed"
        else:
            status = "no_affected_flows"

        self.logger.warning(
            "SELF-HEALING: completed status=%s "
            "rerouted=%d failed=%d skipped=%d",
            status, rerouted, failed, skipped,
        )

        # RECOVERY_RETURN_COMPAT_FINAL
        if not confirm_install:
            return {
                "success": success,
                "rerouted": rerouted,
                "failed": failed,
            }
        return {
            "success": success,
            "status": status,
            "active_flows": len(active_items),
            "considered": considered,
            "skipped": skipped,
            "rerouted": rerouted,
            "failed": failed,
            "confirm_install": bool(confirm_install),
            "failed_links": [
                list(edge) for edge in normalized_links
            ],
            "flow_results": flow_results,
        }

    def _record_path_history(self, flow_id, flow, old_path, new_path, reason,
                             force=False, topology_change=None):
        """Append a JSON-safe path observation or route transition."""
        old_nodes = list(old_path or [])
        new_nodes = list(new_path or [])

        if not force and old_nodes == new_nodes:
            return

        if not new_nodes and not old_nodes:
            return

        self.path_history_sequence += 1

        entry = {
            "event_id": "path_%06d" % self.path_history_sequence,
            "timestamp": time.time(),
            "flow_id": (
                str(flow_id) if flow_id is not None else None
            ),
            "source_ip": (
                flow.get("src_ip") if isinstance(flow, dict) else None
            ),
            "destination_ip": (
                flow.get("dst_ip") if isinstance(flow, dict) else None
            ),
            "vlan_id": (
                flow.get("vlan_id") if isinstance(flow, dict) else None
            ),
            "old_path": old_nodes,
            "new_path": new_nodes,
            "reason": reason,
            "path_status": (
                flow.get("path_status", "active")
                if isinstance(flow, dict) else "active"
            ),
        }

        if topology_change is not None:
            entry["topology_change"] = topology_change

        self.path_history.append(entry)
        self.path_history[:] = self.path_history[-500:]

    def register_active_flow(self, flow_id, flow_data):
        # Attach activity to the logical host flow rather than generic switch
        # counters; the dashboard uses this timestamp with the flow path.
        if isinstance(flow_data, dict):
            flow_data["last_seen"] = time.time()
        # The same packet can be observed by the IPv4 observer and by the
        # known-destination forwarding path. Keep one logical host flow, not
        # two records with different internal keys.
        src_ip = flow_data.get("src_ip") if isinstance(flow_data, dict) else None
        dst_ip = flow_data.get("dst_ip") if isinstance(flow_data, dict) else None
        vlan_id = flow_data.get("vlan_id") if isinstance(flow_data, dict) else None
        try:
            ip_proto = int(flow_data.get("ip_proto", -1))
            icmp_type = int(flow_data.get("icmp_type", -1))
        except (TypeError, ValueError):
            ip_proto = icmp_type = -1
        try:
            web_ports = {
                int(port) for port in (
                    flow_data.get("tcp_src_port"),
                    flow_data.get("tcp_dst_port"),
                ) if port is not None
            }
        except (TypeError, ValueError):
            web_ports = set()
        is_ssh = ip_proto == 6 and bool(web_ports & SSH_ACTIVITY_PORTS)
        is_selected_activity = (
            (ip_proto == 1 and icmp_type == 8)
            or (ip_proto == 6 and bool(web_ports & HTTP_ACTIVITY_PORTS))
            or is_ssh
        )
        if is_selected_activity:
            observed_at = float(flow_data.get("last_seen", time.time()))
            for host_ip in (src_ip, dst_ip):
                if host_ip:
                    self.host_traffic_last_seen[str(host_ip)] = observed_at
                    if is_ssh:
                        self.ssh_traffic_last_seen[str(host_ip)] = observed_at
                    elif ip_proto == 6:
                        self.web_traffic_last_seen[str(host_ip)] = observed_at
                    else:
                        self.ping_traffic_last_seen[str(host_ip)] = observed_at
            for switch_dpid in flow_data.get("path") or []:
                try:
                    self.switch_traffic_last_seen[int(switch_dpid)] = observed_at
                except (TypeError, ValueError):
                    continue
        previous_flow = self.active_flows.get(flow_id)
        if src_ip and dst_ip and vlan_id is not None:
            for existing_id, existing in list(self.active_flows.items()):
                if existing_id == flow_id or not isinstance(existing, dict):
                    continue
                same_protocol = (
                    existing.get("ip_proto") is None
                    or flow_data.get("ip_proto") is None
                    or existing.get("ip_proto") == flow_data.get("ip_proto")
                )
                same_ports = all(
                    existing.get(field) is None
                    or flow_data.get(field) is None
                    or existing.get(field) == flow_data.get(field)
                    for field in (
                        "tcp_src_port", "tcp_dst_port",
                        "udp_src_port", "udp_dst_port",
                    )
                )
                if (existing.get("src_ip") == src_ip
                        and existing.get("dst_ip") == dst_ip
                        and existing.get("vlan_id") == vlan_id
                        and same_protocol and same_ports):
                    # Prefer the richer gateway-aware IPv4 observation when
                    # the forwarding path reports the same packet afterward.
                    if (existing.get("destination_type") == "gateway"
                            and flow_data.get("destination_type") != "gateway"):
                        return
                    for field in (
                        "ip_proto", "icmp_type", "tcp_src_port",
                        "tcp_dst_port", "udp_src_port", "udp_dst_port",
                    ):
                        if field not in flow_data and field in existing:
                            flow_data[field] = existing[field]
                    if previous_flow is None:
                        previous_flow = existing
                    self.active_flows.pop(existing_id, None)
        old_path = list(previous_flow.get("path") or []) if isinstance(previous_flow, dict) else []
        new_path = list(flow_data.get("path") or []) if isinstance(flow_data, dict) else []
        if new_path:
            self._record_path_history(
                flow_id, flow_data, old_path, new_path,
                "forwarding_update" if old_path else "flow_observed",
            )
        self.active_flows[flow_id] = flow_data

    def remove_active_flow(self, flow_id):
        self.active_flows.pop(flow_id, None)
        self.security_original_flow_paths.pop(flow_id, None)
        self.congestion_last_reroute.pop(flow_id, None)

    def clear_all_flows(self):
        """Delete every forwarding rule this app installed."""
        self._flush_forwarding_flows()
        self.congestion_last_reroute.clear()

    def reset_for_dataset_collection(self):
        """Start a collection run with no stale reactive forwarding rules."""
        self._clear_tracked_forwarding_state()
        self.congestion_last_reroute.clear()
        self.switch_traffic_last_seen.clear()
        self.ping_traffic_last_seen.clear()
        self.host_traffic_last_seen.clear()
        self.web_traffic_last_seen.clear()
        self.ssh_traffic_last_seen.clear()
        self.service_traffic_last_seen.clear()
        self.flow_stats_previous.clear()
        self.logger.info("Reset tracked forwarding state for dataset collection")

    # ============================================================
    # Status / queries
    # ============================================================

    def get_topology_status(self):

        return {
            "topology_ready": self.topology_ready,
            "full_topology_discovered": self.full_topology_discovered,
            "switch_count": self.graph.number_of_nodes(),
            "link_count": self.graph.number_of_edges(),
            "host_count": len(self.host_location),
            "blocked_device_count": len(self.blocked_devices),
            "blocked_macs": sorted(self.blocked_devices),
            "switches": sorted(self.graph.nodes()),
            "links": [list(e) for e in sorted(self.edges)],
            "isolated_links": [list(e) for e in sorted(self.isolated_links)],
            "security_quarantined_links": [
                {"link": list(edge), "blocked_by": sorted(owners)}
                for edge, owners in sorted(self.security_quarantined_links.items())
            ],
            "operational_links": [
                list(e) for e in sorted(self.operational_graph.edges())],
            "path_engine": self.get_path_engine_status(),
            "topology_signature": self.topology_signature,
            "topology_change_count": self.topology_change_count,
            "clff_ready": self._clff_usable(),
            "clff_trees": (
                len(self.clff.trees)
                if self.clff is not None and hasattr(self.clff, "trees")
                else 0),
        }

    def get_clff_status(self):
        """Return live CLFF state for the runtime dashboard."""
        summary = self.clff.summary() if self.clff is not None else {}
        return {
            "enabled": self.clff is not None,
            "ready": bool(self._clff_usable()),
            "algorithm": "bfs_per_root",
            "root_count": len(self.clff.trees) if self.clff is not None and hasattr(self.clff, "trees") else 0,
            "tree_count": summary.get("trees", 0),
            "broadcast_ports": summary.get("broadcast_ports", 0),
            "uses_ofpp_flood": False,
            "uses_stp": False,
            "physical_graph_nodes": self.graph.number_of_nodes(),
            "physical_graph_edges": self.graph.number_of_edges(),
            "operational_graph_nodes": self.operational_graph.number_of_nodes(),
            "operational_graph_edges": self.operational_graph.number_of_edges(),
            "last_rebuild_at": self._clff_last_rebuild_at,
            "last_rebuild_reason": self._clff_last_rebuild_reason,
            "last_error": self._clff_last_error,
        }

    def get_host_status(self):
        result = {}
        for mac, loc in list(self.host_location.items()):
            flows = []
            for flow in self.active_flows.values():
                if not isinstance(flow, dict) or flow.get("src_mac") != mac:
                    continue
                item = dict(flow)
                item.pop("src_mac", None)
                item.pop("dst_mac", None)
                flows.append(item)
            result[mac] = {
                "ip": self.mac_to_ip.get(mac),
                "dpid": loc[0],
                "port": loc[1],
                "active_flows": flows,
            }
        return result

    def get_active_flow_paths(self):
        """Return flow-specific paths currently known by the controller."""
        result = []
        for flow in self.active_flows.values():
            if not isinstance(flow, dict):
                continue
            item = dict(flow)
            item.pop("src_mac", None)
            item.pop("dst_mac", None)
            result.append(item)
        return result

    def get_path_history(self):
        """Return the bounded, chronological path and topology-change history."""
        return [dict(event) for event in self.path_history]

    def get_graph(self):
        return self.graph.copy()

    def get_operational_graph(self):
        return self.operational_graph.copy()

    def get_links(self):

        result = []
        # Keep isolated physical links visible in the API.  They are removed
        # from the operational graph for CLFF/routing, but remain part of the
        # discovered physical topology and must be reported as isolated=true.
        discovered_edges = {
            tuple(sorted((int(a), int(b))))
            for a, b in self.graph.edges()
        }
        physical_edges = {
            tuple(sorted((int(a), int(b))))
            for a, b in self.edges
        }
        physical_edges.update(self.disconnected_links)
        physical_edges.update(discovered_edges)
        physical_edges.update(self.isolated_links)

        for a, b in sorted(physical_edges):
            ports = self.link_to_port.get((a, b))
            if ports is None:
                ports = self.known_link_to_port.get((a, b))
            if ports is None:
                ports = self.isolated_link_ports.get((a, b))
            isolated = (
                (a, b) in self.isolated_links
                or (a, b) in self.disconnected_links
            )

            result.append({
                "src_dpid": a,
                "dst_dpid": b,
                "src_port": ports[0] if ports else None,
                "dst_port": ports[1] if ports else None,
                "isolated": isolated,
            })

        # LLDP removes administratively isolated links from the physical graph
        # after the port-down event. Keep them in the API response so clients
        # can observe the dynamic transition instead of seeing the link vanish.
        represented = {tuple(sorted((row["src_dpid"], row["dst_dpid"]))) for row in result}
        for edge in sorted(self.isolated_links):
            if edge in represented:
                continue
            ports = self.isolated_link_ports.get(edge)
            result.append({
                "src_dpid": edge[0],
                "dst_dpid": edge[1],
                "src_port": ports[0][1] if ports else None,
                "dst_port": ports[1][1] if ports else None,
                "isolated": True,
            })

        return result



    # Restored from iot-simulator-integration; reconciled with API runtime.
    def _send_security_flow_batch(self, datapath, messages, timeout=None):
        """Send FlowMods and confirm the complete batch with a BarrierReply."""
        messages = list(messages or [])
        if not messages:
            return {
                "success": False,
                "status": "empty_batch",
                "barrier_received": False,
                "barrier_error_received": False,
                "openflow_errors": [],
            }

        transaction = {
            "datapath_id": int(datapath.id),
            "event": hub.Event(),
            "xids": [],
            "barrier_xid": None,
            "barrier_received": False,
            "barrier_error_received": False,
            "openflow_errors": [],
            "send_failed": False,
            "send_error": None,
            "disconnected": False,
        }

        lock = self._security_pending_lock
        xid_map = self._security_xid_transactions
        parser = datapath.ofproto_parser

        try:
            # Register every XID before sending any message. This also
            # handles test doubles and fast switches that reply immediately.
            with lock:
                for message in messages:
                    assigned = datapath.set_xid(message)
                    xid = getattr(message, "xid", assigned)
                    if xid is None:
                        raise RuntimeError("FlowMod XID was not assigned")
                    transaction["xids"].append(xid)
                    xid_map[(int(datapath.id), xid)] = transaction

                barrier = parser.OFPBarrierRequest(datapath)
                assigned = datapath.set_xid(barrier)
                barrier_xid = getattr(barrier, "xid", assigned)
                if barrier_xid is None:
                    raise RuntimeError("Barrier XID was not assigned")

                transaction["barrier_xid"] = barrier_xid
                transaction["xids"].append(barrier_xid)
                xid_map[(int(datapath.id), barrier_xid)] = transaction

        except Exception as exc:
            transaction["send_failed"] = True
            transaction["send_error"] = str(exc)

        if not transaction["send_failed"]:
            try:
                for message in messages:
                    result = datapath.send_msg(message)
                    if result is False:
                        raise RuntimeError("FlowMod send_msg returned False")

                result = datapath.send_msg(barrier)
                if result is False:
                    raise RuntimeError("Barrier send_msg returned False")

            except Exception as exc:
                transaction["send_failed"] = True
                transaction["send_error"] = str(exc)
                transaction["event"].set()

        if not transaction["send_failed"]:
            wait_timeout = (
                self._security_openflow_timeout
                if timeout is None else max(0.01, float(timeout))
            )
            try:
                transaction["event"].wait(wait_timeout)
            except Exception as exc:
                transaction["send_failed"] = True
                transaction["send_error"] = "wait failed: %s" % exc

        # A transaction is complete only after a BarrierReply and without
        # an OpenFlow error. A barrier error is not a successful reply.
        if transaction["send_failed"]:
            status = "send_failed"
        elif transaction["disconnected"]:
            status = "disconnected"
        elif (transaction["openflow_errors"]
              or transaction["barrier_error_received"]):
            status = "openflow_error"
        elif transaction["barrier_received"]:
            status = "confirmed"
        else:
            status = "timeout"

        # Remove only this transaction's XID registrations.
        with lock:
            for xid in transaction["xids"]:
                key = (int(datapath.id), xid)
                if xid_map.get(key) is transaction:
                    xid_map.pop(key, None)

        return {
            "success": status == "confirmed",
            "status": status,
            "barrier_received": transaction["barrier_received"],
            "barrier_error_received": transaction["barrier_error_received"],
            "openflow_errors": list(transaction["openflow_errors"]),
            "error": transaction["send_error"],
        }

    @set_ev_cls(ofp_event.EventOFPErrorMsg, MAIN_DISPATCHER)
    def security_openflow_error_handler(self, ev):
        """Associate an OpenFlow error with its pending batch."""
        message = ev.msg
        datapath_id = int(message.datapath.id)
        xid = getattr(message, "xid", None)

        with self._security_pending_lock:
            transaction = self._security_xid_transactions.get(
                (datapath_id, xid)
            )
            if transaction is None:
                return

            if xid == transaction["barrier_xid"]:
                transaction["barrier_error_received"] = True
            else:
                transaction["openflow_errors"].append({
                    "xid": xid,
                    "type": getattr(message, "type", None),
                    "code": getattr(message, "code", None),
                    "data": repr(getattr(message, "data", None)),
                })

            transaction["event"].set()

    @set_ev_cls(ofp_event.EventOFPBarrierReply, MAIN_DISPATCHER)
    def security_barrier_reply_handler(self, ev):
        """Complete a batch only when its matching BarrierReply arrives."""
        message = ev.msg
        key = (int(message.datapath.id), getattr(message, "xid", None))

        with self._security_pending_lock:
            transaction = self._security_xid_transactions.get(key)
            if transaction is None:
                return
            if key[1] != transaction["barrier_xid"]:
                return

            transaction["barrier_received"] = True
            transaction["event"].set()

    def _fail_security_transactions_for_datapath(self, datapath):
        """Wake all pending batches when a switch disconnects."""
        datapath_id = int(datapath.id)
        with self._security_pending_lock:
            pending = {
                id(transaction): transaction
                for (dpid, _xid), transaction
                in self._security_xid_transactions.items()
                if dpid == datapath_id
            }

            for transaction in pending.values():
                transaction["disconnected"] = True
                transaction["event"].set()

    def _vip_dispatch_mod(self, datapath, service):
        """Build one controller-dispatch rule for a VIP service."""
        vip_ip, vlan_id, protocol, port = service
        parser = datapath.ofproto_parser
        ofproto = datapath.ofproto

        transport_field = "tcp_dst" if int(protocol) == 6 else "udp_dst"

        match_fields = {
            "eth_type": 0x0800,
            "ipv4_dst": vip_ip,
            "vlan_vid": OFPVID_PRESENT | int(vlan_id),
            "ip_proto": int(protocol),
            transport_field: int(port),
        }

        match = parser.OFPMatch(**match_fields)
        actions = [
            parser.OFPActionOutput(
                ofproto.OFPP_CONTROLLER,
                ofproto.OFPCML_NO_BUFFER
            )
        ]

        return parser.OFPFlowMod(
            datapath=datapath,
            table_id=0,
            priority=self.VIP_TAKEOVER_PRIORITY,
            match=match,
            instructions=[
                parser.OFPInstructionActions(
                    ofproto.OFPIT_APPLY_ACTIONS, actions
                )
            ],
            idle_timeout=0,
            hard_timeout=0,
        )

    def _vip_direction_flows(
        self, path, in_port, final_port, vlan_id,
        src_mac, dst_mac, output_mac,
        src_ip, dst_ip, ip_dst_rest, protocol,
        src_port, dst_port,
        rewrite_dst=None, rewrite_src=None,
        rewrite_eth_dst=None, ip_src_rest=None, output_vlan=None
    ):
        """Build one direction of a stateful, two-way VIP flow path.

        Returns:
            ([(dpid, FlowMod), ...], first_hop_packetout_actions)
        """
        entries = []
        first_actions = []

        if not path:
            return entries, first_actions

        protocol = int(protocol)
        vlan_id = int(vlan_id)
        transit_vlan = int(
            vlan_id if output_vlan is None else output_vlan
        )
        src_port = int(src_port)
        dst_port = int(dst_port)
        transport = "tcp" if protocol == 6 else "udp"

        for index, switch_id in enumerate(path):
            switch_id = int(switch_id)
            datapath = self.datapaths.get(switch_id)

            if datapath is None:
                return [], []

            if index == 0:
                current_in_port = int(in_port)
            else:
                previous_switch = int(path[index - 1])
                link = self.link_to_port.get((previous_switch, switch_id))
                if not link:
                    return [], []
                current_in_port = int(link[1])

            if index == len(path) - 1:
                out_port = int(final_port)
            else:
                next_switch = int(path[index + 1])
                link = self.link_to_port.get((switch_id, next_switch))
                if not link:
                    return [], []
                out_port = int(link[0])

            current_vlan = (
                vlan_id if index == 0 else transit_vlan
            )

            ingress_entry = self.vlan_port_map.get(
                (switch_id, current_in_port)
            )
            if not isinstance(ingress_entry, dict):
                return [], []

            if not self._port_allows_vlan(
                switch_id, current_in_port, current_vlan
            ):
                return [], []

            ingress_kind = ingress_entry.get("kind")
            if ingress_kind == "access":
                match_vlan = OFPVID_NONE
            elif ingress_kind == "trunk":
                match_vlan = OFPVID_PRESENT | current_vlan
            else:
                return [], []

            output_actions = self._vip_flow_output_actions(
                datapath,
                current_in_port,
                out_port,
                current_vlan,
                transit_vlan,
            )
            if output_actions is None:
                return [], []

            fields = {
                "in_port": current_in_port,
                "eth_src": src_mac,
                "eth_dst": dst_mac if index == 0 else output_mac,
                "eth_type": 0x0800,
                "vlan_vid": match_vlan,
                "ip_proto": protocol,
                "ipv4_src": (
                    src_ip if index == 0 else (ip_src_rest or src_ip)
                ),
                "ipv4_dst": (
                    dst_ip if index == 0 else (ip_dst_rest or dst_ip)
                ),
            }

            fields[transport + "_src"] = src_port
            fields[transport + "_dst"] = dst_port

            parser = datapath.ofproto_parser
            ofproto = datapath.ofproto
            match = parser.OFPMatch(**fields)

            actions = []

            if index == 0:
                if rewrite_src is not None:
                    actions.append(
                        parser.OFPActionSetField(ipv4_src=rewrite_src)
                    )
                if rewrite_dst is not None:
                    actions.append(
                        parser.OFPActionSetField(ipv4_dst=rewrite_dst)
                    )
                if rewrite_eth_dst is not None:
                    actions.append(
                        parser.OFPActionSetField(eth_dst=rewrite_eth_dst)
                    )

            actions.extend(output_actions)

            flow_mod = parser.OFPFlowMod(
                datapath=datapath,
                table_id=0,
                priority=self.VIP_STEERING_PRIORITY,
                match=match,
                instructions=[
                    parser.OFPInstructionActions(
                        ofproto.OFPIT_APPLY_ACTIONS, actions
                    )
                ],
                idle_timeout=self.VIP_FLOW_IDLE_TIMEOUT,
                hard_timeout=self.VIP_FLOW_HARD_TIMEOUT,
            )

            entries.append((switch_id, flow_mod))

            if index == 0:
                first_actions = actions

        return entries, first_actions

    def _vip_backend(self, service, backup_first=False):
        """Select an eligible backend using its actual backend VLAN."""
        backend_pairs = {
            ("10.10.20.100", 20, 6, 5000):
                ("10.10.20.2", "10.10.20.8"),
            ("10.10.20.100", 20, 6, 443):
                ("10.10.20.3", "10.10.20.19"),
            ("10.10.20.100", 20, 6, 2222):
                ("10.10.20.4", "10.10.20.20"),
            ("10.10.20.100", 20, 6, 53):
                ("10.10.30.2", "10.10.30.17"),
            ("10.10.20.100", 20, 17, 53):
                ("10.10.30.2", "10.10.30.17"),
        }

        candidates = backend_pairs.get(tuple(service))
        if not candidates:
            return None

        port = int(service[3])
        backend_vlan = (
            30 if port == 53 and service[0] == "10.10.20.100"
            else int(service[1])
        )

        candidates = tuple(reversed(candidates)) if backup_first else candidates
        for backend_ip in candidates:
            backend_mac = self.ip_to_mac.get(backend_ip)
            if not backend_mac:
                continue

            if self.mac_vlan.get(backend_mac) != backend_vlan:
                continue

            if self.host_location.get(backend_mac) is None:
                continue

            if self.is_device_blocked(backend_mac):
                continue

            return backend_ip, backend_mac, port

        return None

    def _handle_vip_packet(self, datapath, msg, pkt, vlan_id, defer=False):
        """Install a bidirectional VIP path and rewrite the first packet."""
        ip_pkt = pkt.get_protocol(ipv4.ipv4)
        eth_pkt = pkt.get_protocol(ethernet.ethernet)

        if ip_pkt is None or eth_pkt is None:
            return False

        transport_pkt = pkt.get_protocol(tcp.tcp)
        protocol = 6

        if transport_pkt is None:
            transport_pkt = pkt.get_protocol(udp.udp)
            protocol = 17

        if transport_pkt is None:
            return False

        service = (
            str(ip_pkt.dst),
            int(vlan_id),
            protocol,
            int(transport_pkt.dst_port),
        )

        if service not in self.VIP_DISPATCH_SERVICES:
            return False
        if (
            not self.vip_takeover_active
            and int(service[3]) not in getattr(self, "lb_health_failed_ports", set())
        ):
            return False

        # The PacketIn event loop must remain free to process BarrierReply
        # events while the VIP worker waits for OpenFlow confirmation.
        if defer:
            try:
                hub.spawn(
                    self._handle_vip_packet,
                    datapath,
                    msg,
                    pkt,
                    vlan_id,
                )
                self.logger.info(
                    "LB VIP PacketIn deferred to worker: "
                    "service=%s switch=s%d",
                    service,
                    int(datapath.id),
                )
            except Exception:
                self.logger.exception(
                    "Failed to start VIP worker for %s", service
                )
            return True

        self.logger.info(
            "LB VIP PacketIn received: service=%s switch=s%d in_port=%s "
            "src_ip=%s src_mac=%s dst_mac=%s",
            service,
            int(datapath.id),
            msg.match.get("in_port"),
            ip_pkt.src,
            eth_pkt.src,
            eth_pkt.dst,
        )

        selected = self._vip_backend(
            service,
            backup_first=int(service[3]) in getattr(
                self, "lb_health_failed_ports", set()
            ),
        )
        if selected is None:
            self.logger.warning(
                "VIP takeover has no eligible backend for %s", service
            )
            return True

        backend_ip, backend_mac, backend_port = selected

        self.logger.info(
            "LB VIP backend selected: service=%s backend=%s mac=%s vlan=%s location=%s",
            service,
            backend_ip,
            backend_mac,
            self.mac_vlan.get(backend_mac),
            self.host_location.get(backend_mac),
        )

        backend_vlan = (
            30 if backend_port == 53 and service[0] == "10.10.20.100"
            else int(service[1])
        )

        try:
            in_port = int(msg.match["in_port"])
            client_mac = str(eth_pkt.src).lower()
            vip_mac = str(eth_pkt.dst).lower()
            client_ip = str(ip_pkt.src)
            client_port = int(transport_pkt.src_port)

            client_location = self.host_location.get(
                client_mac, (int(datapath.id), in_port)
            )
            backend_location = self.host_location.get(backend_mac)

            if backend_location is None:
                self.logger.warning(
                    "VIP backend location is unknown: %s", backend_ip
                )
                return True

            forward_path = self._shortest_path(
                int(datapath.id), int(backend_location[0])
            )
            reverse_path = self._shortest_path(
                int(backend_location[0]), int(client_location[0])
            )

            if not forward_path or not reverse_path:
                self.logger.error(
                    "LB VIP path unavailable: service=%s "
                    "forward_path=%s reverse_path=%s "
                    "client_location=%s backend_location=%s",
                    service,
                    forward_path,
                    reverse_path,
                    client_location,
                    backend_location,
                )
                return True

            self.logger.info(
                "LB VIP paths built: service=%s forward=%s reverse=%s "
                "backend_vlan=%s",
                service,
                forward_path,
                reverse_path,
                backend_vlan,
            )

            forward = self._vip_direction_flows(
                forward_path,
                in_port,
                int(backend_location[1]),
                vlan_id,
                client_mac,
                vip_mac,
                backend_mac,
                client_ip,
                service[0],
                backend_ip,
                protocol,
                client_port,
                backend_port,
                rewrite_dst=backend_ip,
                rewrite_eth_dst=backend_mac,
                output_vlan=backend_vlan,
            )

            reverse_match_dst_mac = client_mac
            reverse_output_mac = client_mac
            reverse_rewrite_eth_dst = None

            # DNS replies arrive from VLAN 30, but must return through
            # the gateway's VLAN 20 interface after VIP translation.
            if int(backend_port) == 53 and int(backend_vlan) == 30:
                gateway_macs = []

                for candidate_mac, candidate_vlan in self.mac_vlan.items():
                    if int(candidate_vlan) != int(backend_vlan):
                        continue

                    candidate_location = self.host_location.get(candidate_mac)
                    if not candidate_location:
                        continue

                    candidate_entry = self.vlan_port_map.get(
                        (
                            int(candidate_location[0]),
                            int(candidate_location[1]),
                        ),
                        {},
                    )

                    if candidate_entry.get("role") == "gateway":
                        gateway_macs.append(candidate_mac)

                gateway_macs = sorted(set(gateway_macs))

                if len(gateway_macs) != 1:
                    self.logger.error(
                        "DNS VIP reverse path cannot resolve VLAN %d "
                        "gateway MAC: candidates=%s",
                        backend_vlan,
                        gateway_macs,
                    )
                    return True

                # Match the actual destination MAC used by h1 on VLAN 30.
                reverse_match_dst_mac = gateway_macs[0]

                # Translate Ethernet destination to the VLAN 20 gateway MAC
                # before forwarding the response toward s3.
                reverse_rewrite_eth_dst = client_mac

            reverse = self._vip_direction_flows(
                reverse_path,
                int(backend_location[1]),
                int(client_location[1]),
                backend_vlan,
                backend_mac,
                reverse_match_dst_mac,
                reverse_output_mac,
                backend_ip,
                client_ip,
                client_ip,
                protocol,
                backend_port,
                client_port,
                rewrite_src=service[0],
                ip_src_rest=service[0],
                rewrite_eth_dst=reverse_rewrite_eth_dst,
                output_vlan=int(service[1]),
            )

            # Keep both directions together so partial installation can
            # be rolled back before the first packet is released.
            flow_entries = forward[0] + reverse[0]

            if not forward[0] or not reverse[0]:
                self.logger.error(
                    "LB VIP flow construction failed: service=%s "
                    "forward_entries=%d reverse_entries=%d",
                    service,
                    len(forward[0]),
                    len(reverse[0]),
                )
                return True

            self.logger.info(
                "LB VIP flow construction complete: service=%s "
                "forward_entries=%d reverse_entries=%d",
                service,
                len(forward[0]),
                len(reverse[0]),
            )

            messages_by_switch = {}
            for switch_id, flow_mod in flow_entries:
                messages_by_switch.setdefault(switch_id, []).append(flow_mod)

            install_ok = True
            install_results = []

            for switch_id in sorted(messages_by_switch):
                switch = self.datapaths.get(switch_id)
                if switch is None:
                    install_ok = False
                    break

                result = self._send_security_flow_batch(
                    switch, messages_by_switch[switch_id]
                )
                install_results.append((switch_id, result))

                if not result.get("success"):
                    install_ok = False
                    break

            if not install_ok:
                self.logger.error(
                    "LB VIP OpenFlow installation failed: service=%s "
                    "results=%s",
                    service,
                    install_results,
                )
                # Delete every generated tuple, including entries on the
                # switch whose batch failed after partially sending.
                rollback_by_switch = {}
                for switch_id, flow_mod in flow_entries:
                    switch = self.datapaths.get(switch_id)
                    if switch is None:
                        continue
                    parser = switch.ofproto_parser
                    ofproto = switch.ofproto
                    delete_mod = parser.OFPFlowMod(
                        datapath=switch,
                        command=ofproto.OFPFC_DELETE_STRICT,
                        table_id=0,
                        priority=flow_mod.priority,
                        out_port=ofproto.OFPP_ANY,
                        out_group=ofproto.OFPG_ANY,
                        match=flow_mod.match,
                    )
                    rollback_by_switch.setdefault(
                        switch_id, []
                    ).append(delete_mod)

                for switch_id, delete_messages in rollback_by_switch.items():
                    switch = self.datapaths.get(switch_id)
                    if switch is not None:
                        self._send_security_flow_batch(
                            switch, delete_messages
                        )
                return True

            for switch_id, flow_mod in flow_entries:
                flow_key = (
                    switch_id,
                    flow_mod.priority,
                    repr(flow_mod.match),
                )
                self.vip_takeover_flows[flow_key] = (
                    switch_id, flow_mod.match
                )

            self.logger.info(
                "LB VIP OpenFlow installation confirmed: service=%s "
                "switches=%s flow_entries=%d",
                service,
                sorted(messages_by_switch),
                len(flow_entries),
            )

            parser = datapath.ofproto_parser
            ofproto = datapath.ofproto
            packet_out = parser.OFPPacketOut(
                datapath=datapath,
                buffer_id=ofproto.OFP_NO_BUFFER,
                in_port=in_port,
                actions=forward[1],
                data=msg.data,
            )
            datapath.send_msg(packet_out)

            self.logger.info(
                "LB VIP first packet forwarded by Ryu: service=%s switch=s%d",
                service,
                int(datapath.id),
            )
            return True

        except Exception:
            self.logger.exception(
                "VIP packet handling failed for %s", service
            )
            return True

    def _install_vip_dispatch_on_switch(self, datapath):
        """Restore VIP dispatch rules on one reconnected switch."""
        services = sorted(self.VIP_DISPATCH_SERVICES)
        messages = []
        records = []

        for service in services:
            flow_mod = self._vip_dispatch_mod(datapath, service)
            messages.append(flow_mod)
            records.append((service, flow_mod.match))

        result = self._send_security_flow_batch(datapath, messages)

        if not result.get("success"):
            self.logger.error(
                "VIP dispatch restore failed on s%d: %s",
                datapath.id, result
            )
            return result

        self.vip_takeover_dispatch[int(datapath.id)] = records
        return {"success": True, "status": "confirmed"}

    def _restore_h38_vip_on_switch(self, datapath):
        """Confirm the h38 MAC drop, then restore dispatch on reconnect."""
        dpid = int(datapath.id)
        expected = set(range(1, EXPECTED_SWITCHES + 1))

        matching = [
            (mac, record)
            for mac, record in self.blocked_devices.items()
            if (record or {}).get("ip") == "10.10.20.100"
        ]

        if not matching:
            return

        mac, record = matching[0]
        parser = datapath.ofproto_parser
        ofproto = datapath.ofproto

        block_mod = parser.OFPFlowMod(
            datapath=datapath,
            table_id=0,
            priority=DEVICE_BLOCK_PRIORITY,
            match=parser.OFPMatch(eth_src=mac),
            instructions=[
                parser.OFPInstructionActions(
                    ofproto.OFPIT_APPLY_ACTIONS, []
                )
            ],
        )

        result = self._send_security_flow_batch(datapath, [block_mod])

        if not result.get("success"):
            self.logger.error(
                "h38 MAC block was not confirmed after s%d reconnect: %s",
                dpid, result
            )
            return

        confirmed = set(
            int(value) for value in record.get("confirmed_switches", [])
        )
        confirmed.add(dpid)

        record["confirmed_switches"] = sorted(confirmed)

        if confirmed == expected:
            record["enforcement_status"] = "executed"
        else:
            record["enforcement_status"] = "partial_failure"
            return

        if not all(switch_id in self.datapaths for switch_id in expected):
            return

        if self.vip_takeover_active:
            for candidate in sorted(
                self.datapaths.values(), key=lambda item: int(item.id)
            ):
                candidate_id = int(candidate.id)
                if candidate_id in self.vip_takeover_dispatch:
                    continue

                restored = self._install_vip_dispatch_on_switch(candidate)
                if not restored.get("success"):
                    self.logger.error(
                        "VIP dispatch restore failed on s%d: %s",
                        candidate_id, restored
                    )
        else:
            result = self.activate_vip_takeover()
            if not result.get("success"):
                self.logger.error(
                    "VIP takeover activation after reconnect failed: %s",
                    result
                )

    def activate_vip_takeover(self, reason="security"):
        """Activate VIP dispatch for a confirmed Security block or LB failure."""
        if reason not in ("security", "lb_health"):
            return {
                "success": False,
                "status": "invalid_takeover_reason",
                "reason": reason,
            }

        reasons = set(getattr(self, "vip_takeover_reasons", set()))

        # Security takeover still requires a fully confirmed h38 MAC block.
        # A Load Balancer process failure does not create or imply a device block.
        if reason == "security":
            expected_switches = set(
                range(1, int(EXPECTED_SWITCHES) + 1)
            )
            h38_block_confirmed = False

            for owner_mac, record in self.blocked_devices.items():
                record = record or {}
                confirmed = set(
                    int(value)
                    for value in record.get("confirmed_switches", [])
                )
                record_macs = record.get("macs", [owner_mac])

                if (
                    record.get("ip") == "10.10.20.100"
                    and record.get("enforcement_status")
                    in ("executed", "confirmed")
                    and confirmed == expected_switches
                    and record_macs
                ):
                    h38_block_confirmed = True
                    break

            if not h38_block_confirmed:
                return {
                    "success": False,
                    "status": "h38_block_not_fully_confirmed",
                }

        if reason in reasons:
            return {
                "success": True,
                "status": "already_active",
                "reason": reason,
            }

        # If another independent reason already installed the rules, retain
        # them and record this reason rather than reinstalling duplicate flows.
        if self.vip_takeover_active:
            reasons.add(reason)
            self.vip_takeover_reasons = reasons
            return {
                "success": True,
                "status": "already_active",
                "reason": reason,
                "active_reasons": sorted(reasons),
            }

        if not self.vlan_map_ready or not self.full_topology_discovered:
            return {
                "success": False,
                "status": "topology_not_ready",
            }

        expected_switches = set(
            range(1, int(EXPECTED_SWITCHES) + 1)
        )

        services = sorted(self.VIP_DISPATCH_SERVICES)
        failed_switches = []
        installed = {}

        for switch_id in sorted(expected_switches):
            switch = self.datapaths.get(switch_id)

            if switch is None:
                failed_switches.append(switch_id)
                continue

            messages = []
            records = []

            for service in services:
                flow_mod = self._vip_dispatch_mod(switch, service)
                messages.append(flow_mod)
                records.append((service, flow_mod.match))

            result = self._send_security_flow_batch(switch, messages)

            if result.get("success"):
                installed[switch_id] = records
            else:
                failed_switches.append(switch_id)

        if failed_switches:
            cleanup_failed_switches = []
            remaining_dispatch = {}

            # Roll back on every connected switch. This also covers a
            # switch whose batch failed after some FlowMods were sent.
            for switch_id in sorted(expected_switches):
                switch = self.datapaths.get(switch_id)

                if switch is None:
                    continue

                parser = switch.ofproto_parser
                ofproto = switch.ofproto
                delete_messages = []
                records = []

                for service in services:
                    add_mod = self._vip_dispatch_mod(switch, service)
                    delete_messages.append(parser.OFPFlowMod(
                        datapath=switch,
                        command=ofproto.OFPFC_DELETE_STRICT,
                        table_id=0,
                        priority=self.VIP_TAKEOVER_PRIORITY,
                        out_port=ofproto.OFPP_ANY,
                        out_group=ofproto.OFPG_ANY,
                        match=add_mod.match,
                    ))
                    records.append((service, add_mod.match))

                cleanup = self._send_security_flow_batch(
                    switch, delete_messages
                )

                if not cleanup.get("success"):
                    cleanup_failed_switches.append(switch_id)
                    remaining_dispatch[switch_id] = records

            self.vip_takeover_dispatch = remaining_dispatch
            self.vip_takeover_active = False

            if cleanup_failed_switches:
                return {
                    "success": False,
                    "status": "dispatch_rollback_failed",
                    "failed_switches": sorted(set(failed_switches)),
                    "cleanup_failed_switches": sorted(
                        set(cleanup_failed_switches)
                    ),
                }

            return {
                "success": False,
                "status": "dispatch_install_failed",
                "failed_switches": sorted(set(failed_switches)),
            }

        self.vip_takeover_dispatch = installed
        self.vip_takeover_reasons = set(
            getattr(self, "vip_takeover_reasons", set())
        ) | {reason}
        self.vip_takeover_active = True

        return {
            "success": True,
            "status": "active",
            "reason": reason,
            "active_reasons": sorted(self.vip_takeover_reasons),
            "switches": sorted(installed),
            "services": len(services),
        }

    def deactivate_vip_takeover(self, reason="security"):
        """Remove VIP steering only when no independent takeover reason remains."""
        if reason not in ("security", "lb_health"):
            return {
                "success": False,
                "status": "invalid_takeover_reason",
                "reason": reason,
            }

        reasons = set(getattr(self, "vip_takeover_reasons", set()))
        other_reasons = reasons - {reason}

        if other_reasons:
            reasons.discard(reason)
            self.vip_takeover_reasons = reasons
            self.vip_takeover_active = True
            return {
                "success": True,
                "status": "takeover_still_required",
                "active_reasons": sorted(reasons),
            }

        dispatch = self.vip_takeover_dispatch or {}
        flow_records = self.vip_takeover_flows or {}

        if (
            not dispatch
            and not flow_records
            and not self.vip_takeover_active
        ):
            reasons.discard(reason)
            self.vip_takeover_reasons = reasons
            return {
                "success": True,
                "status": "not_active",
            }

        messages_by_switch = {}
        dispatch_by_switch = {}
        flow_keys_by_switch = {}

        for switch_id, records in dispatch.items():
            switch_id = int(switch_id)
            switch = self.datapaths.get(switch_id)

            if switch is None:
                dispatch_by_switch[switch_id] = records
                continue

            parser = switch.ofproto_parser
            ofproto = switch.ofproto

            for service, match in records:
                delete_mod = parser.OFPFlowMod(
                    datapath=switch,
                    command=ofproto.OFPFC_DELETE_STRICT,
                    table_id=0,
                    priority=self.VIP_TAKEOVER_PRIORITY,
                    out_port=ofproto.OFPP_ANY,
                    out_group=ofproto.OFPG_ANY,
                    match=match,
                )
                messages_by_switch.setdefault(
                    switch_id, []
                ).append(delete_mod)

        for flow_key, flow_record in flow_records.items():
            switch_id, match = flow_record
            switch_id = int(switch_id)
            switch = self.datapaths.get(switch_id)

            if switch is None:
                flow_keys_by_switch.setdefault(
                    switch_id, {}
                )[flow_key] = flow_record
                continue

            parser = switch.ofproto_parser
            ofproto = switch.ofproto
            delete_mod = parser.OFPFlowMod(
                datapath=switch,
                command=ofproto.OFPFC_DELETE_STRICT,
                table_id=0,
                priority=self.VIP_TAKEOVER_PRIORITY + 1,
                out_port=ofproto.OFPP_ANY,
                out_group=ofproto.OFPG_ANY,
                match=match,
            )
            messages_by_switch.setdefault(
                switch_id, []
            ).append(delete_mod)
            flow_keys_by_switch.setdefault(
                switch_id, {}
            )[flow_key] = flow_record

        failed_switches = []
        remaining_dispatch = dict(dispatch_by_switch)
        remaining_flows = {}

        for switch_id in sorted(messages_by_switch):
            switch = self.datapaths.get(switch_id)
            if switch is None:
                failed_switches.append(switch_id)
                if switch_id in dispatch:
                    remaining_dispatch[switch_id] = dispatch[switch_id]
                remaining_flows.update(
                    flow_keys_by_switch.get(switch_id, {})
                )
                continue

            result = self._send_security_flow_batch(
                switch, messages_by_switch[switch_id]
            )

            if not result.get("success"):
                failed_switches.append(switch_id)

                if switch_id in dispatch:
                    remaining_dispatch[switch_id] = dispatch[switch_id]

                remaining_flows.update(
                    flow_keys_by_switch.get(switch_id, {})
                )

        self.vip_takeover_dispatch = remaining_dispatch
        self.vip_takeover_flows = remaining_flows

        if failed_switches:
            # Keep the reason and takeover active so cleanup can be retried.
            self.vip_takeover_reasons = reasons
            self.vip_takeover_active = True
            return {
                "success": False,
                "status": "dispatch_cleanup_failed",
                "failed_switches": sorted(set(failed_switches)),
            }

        reasons.discard(reason)
        self.vip_takeover_reasons = reasons
        self.vip_takeover_active = bool(reasons)

        return {
            "success": True,
            "status": "deactivated" if not reasons else "takeover_still_required",
            "active_reasons": sorted(reasons),
        }

    def block_device(self, mac, ip=None, request_id=None, reason=None, attack_flow=None):
        """Block a MAC and activate VIP takeover only after h38 is confirmed."""
        mac = self.normalize_device_mac(mac)

        location = self.host_location.get(mac)
        if location is not None:
            port_entry = self.vlan_port_map.get(
                (int(location[0]), int(location[1])), {}
            )
            if port_entry.get("role") == "gateway":
                return {
                    "success": False,
                    "status": "gateway-owned",
                    "action": "BLOCK_DEVICE",
                    "mac": mac,
                    "ip": ip,
                    "request_id": request_id,
                    "message": "A gateway-owned MAC is not a host endpoint",
                }

        block_macs = [mac]
        target_ip = str(ip).strip() if ip is not None else ""

        # Shadow verdicts may be retried while the model is still polling.
        # Reinstalling the same MAC drop and isolating the same path on every
        # retry creates duplicate topology events and Ryu churn.  A device
        # that is already enforced is therefore idempotent until UNBLOCK.
        existing = self.blocked_devices.get(mac)
        if (isinstance(existing, dict)
                and existing.get("enforcement_status") == "executed"):
            return {
                "success": True,
                "status": "already_blocked",
                "action": "BLOCK_DEVICE",
                "mac": mac,
                "ip": ip,
                "switches": list(existing.get("confirmed_switches", [])),
                "security_link_failure": existing.get(
                    "security_link_failure"),
                "request_id": request_id,
                "idempotent": True,
            }

        record = {
            "mac": mac,
            "macs": list(block_macs),
            "ip": ip,
            "attack_flow": attack_flow,
            "request_id": request_id,
            "reason": reason,
            "blocked_at": time.time(),
            "enforcement_status": "pending",
            "confirmed_switches": [],
        }
        self.blocked_devices[mac] = record

        datapaths = sorted(
            self.datapaths.values(), key=lambda item: int(item.id)
        )

        if not datapaths:
            record["enforcement_status"] = "no_switches"
            return {
                "success": False,
                "status": "no_switches",
                "mac": mac,
                "ip": ip,
                "message": "Block is recorded; no switch is connected",
            }

        failed = []
        confirmed = []

        for datapath in datapaths:
            try:
                for block_mac in block_macs:
                    if target_ip == "10.10.20.100":
                        parser = datapath.ofproto_parser
                        ofproto = datapath.ofproto
                        flow_mod = parser.OFPFlowMod(
                            datapath=datapath,
                            table_id=0,
                            priority=DEVICE_BLOCK_PRIORITY,
                            match=parser.OFPMatch(eth_src=block_mac),
                            instructions=[
                                parser.OFPInstructionActions(
                                    ofproto.OFPIT_APPLY_ACTIONS, []
                                )
                            ],
                        )
                        result = self._send_security_flow_batch(
                            datapath, [flow_mod]
                        )
                        if not result.get("success"):
                            raise RuntimeError(
                                "MAC block not confirmed: %s" %
                                result.get("status")
                            )
                    else:
                        parser = datapath.ofproto_parser
                        ofproto = datapath.ofproto
                        flow_mod = parser.OFPFlowMod(
                            datapath=datapath,
                            table_id=0,
                            priority=DEVICE_BLOCK_PRIORITY,
                            match=parser.OFPMatch(eth_src=block_mac),
                            instructions=[
                                parser.OFPInstructionActions(
                                    ofproto.OFPIT_APPLY_ACTIONS, []
                                )
                            ],
                        )
                        result = self._send_security_flow_batch(
                            datapath, [flow_mod]
                        )
                        if not result.get("success"):
                            raise RuntimeError(
                                "MAC block not confirmed: %s" %
                                result.get("status")
                            )

                confirmed.append(int(datapath.id))

            except Exception:
                failed.append(int(datapath.id))
                self.logger.exception(
                    "Failed to install device block on s%d for %s",
                    datapath.id, mac
                )

        if target_ip == "10.10.20.100":
            expected = set(range(1, EXPECTED_SWITCHES + 1))
            missing = expected - set(confirmed)
            failed.extend(missing)

        failed = sorted(set(failed))
        confirmed = sorted(set(confirmed))

        record["confirmed_switches"] = confirmed
        record["enforcement_status"] = (
            "executed" if not failed else "partial_failure"
        )

        vip_result = None
        if target_ip == "10.10.20.100" and not failed:
            vip_result = self.activate_vip_takeover()
            record["vip_takeover_status"] = vip_result.get("status")

            if not vip_result.get("success"):
                self.logger.error(
                    "h38 is blocked but VIP takeover did not activate: %s",
                    vip_result
                )
                return {
                    "success": False,
                    "status": "partial_failure",
                    "action": "BLOCK_DEVICE",
                    "mac": mac,
                    "ip": ip,
                    "switches": confirmed,
                    "failed_switches": [],
                    "vip_takeover": vip_result,
                    "request_id": request_id,
                }

        success = not failed

        security_routes = None
        security_link_failure = None
        if success:
            # Every confirmed BLOCK fails the active physical path, regardless
            # of endpoint role (IoT, backend, DNS, or the load balancer). Port
            # status/topology events trigger ResilienceEngine rerouting; do not
            # add a parallel logical quarantine to the shared graph here.
            security_link_failure = self._fail_device_flow_links(mac, record)
            security_routes = {
                "success": security_link_failure.get("success", False),
                "rerouted": 0,
                "failed": 0,
                "status": (
                    "awaiting_physical_topology_event"
                    if security_link_failure.get("isolated_links")
                    else security_link_failure.get("status")
                ),
            }
            if not security_routes.get("success", False):
                self.logger.error(
                    "BLOCK_DEVICE %s enforced, but physical link failure "
                    "was incomplete: %s", mac, security_routes
                )

        self.logger.warning(
            "BLOCK_DEVICE %s ip=%s switches=%s failed=%s request_id=%s reason=%s",
            mac, ip, confirmed, failed, request_id, reason
        )

        route_failure = bool(
            security_routes and not security_routes.get("success", False)
        )
        link_failure = bool(
            security_link_failure and
            not security_link_failure.get("success", False)
        )
        return {
            "success": success and not route_failure and not link_failure,
            "status": "partial_failure" if success and (
                route_failure or link_failure
            ) else ("executed" if success else "partial_failure"),
            "action": "BLOCK_DEVICE",
            "mac": mac,
            "ip": ip,
            "switches": confirmed,
            "failed_switches": failed,
            "vip_takeover": vip_result,
            "security_routes": security_routes,
            "security_link_failure": security_link_failure,
            "request_id": request_id,
        }

    def unblock_device(self, mac, ip=None, request_id=None, reason=None):
        """Remove Security MAC rules and restore the normal h38 frontend."""
        mac = self.normalize_device_mac(mac)
        record = self.blocked_devices.get(mac)

        if mac not in self.blocked_devices:
            return {
                "success": False,
                "status": "not_blocked",
                "action": "UNBLOCK_DEVICE",
                "mac": mac,
                "ip": ip,
                "request_id": request_id,
            }

        target_ip = str(ip or (record or {}).get("ip") or "")
        block_macs = (record or {}).get("macs", [mac])

        if not isinstance(block_macs, (list, tuple, set)):
            block_macs = [mac]

        block_macs = [
            self.normalize_device_mac(value) for value in block_macs
        ]

        # h38 requires confirmed removal on every expected switch.
        # Ordinary endpoint unblock behavior remains unchanged.
        if target_ip == "10.10.20.100":
            if not block_macs:
                block_macs = [mac]

            expected_switches = set(
                range(1, int(EXPECTED_SWITCHES) + 1)
            )

            connected = {
                int(datapath.id): datapath
                for datapath in self.datapaths.values()
                if int(datapath.id) in expected_switches
            }

            missing_switches = sorted(
                expected_switches - set(connected)
            )

            if missing_switches:
                return {
                    "success": False,
                    "status": "switches_unavailable",
                    "action": "UNBLOCK_DEVICE",
                    "mac": mac,
                    "ip": target_ip,
                    "required_switches": sorted(expected_switches),
                    "connected_switches": sorted(connected),
                    "failed_switches": missing_switches,
                    "request_id": request_id,
                }

            # Remove VIP steering while h38 remains MAC-blocked.
            vip_result = self.deactivate_vip_takeover()

            if not vip_result.get("success"):
                return {
                    "success": False,
                    "status": "partial_failure",
                    "action": "UNBLOCK_DEVICE",
                    "mac": mac,
                    "ip": target_ip,
                    "vip_takeover": vip_result,
                    "request_id": request_id,
                }

            # Delete the h38 MAC drop and wait for a BarrierReply
            # from every expected switch.
            delete_failed = []

            for switch_id in sorted(expected_switches):
                datapath = connected[switch_id]
                parser = datapath.ofproto_parser
                ofproto = datapath.ofproto

                messages = [
                    parser.OFPFlowMod(
                        datapath=datapath,
                        command=ofproto.OFPFC_DELETE_STRICT,
                        table_id=0,
                        priority=DEVICE_BLOCK_PRIORITY,
                        out_port=ofproto.OFPP_ANY,
                        out_group=ofproto.OFPG_ANY,
                        match=parser.OFPMatch(eth_src=block_mac),
                    )
                    for block_mac in block_macs
                ]

                result = self._send_security_flow_batch(
                    datapath, messages
                )

                if not result.get("success"):
                    delete_failed.append(switch_id)
                    self.logger.error(
                        "h38 MAC unblock not confirmed on s%d: %s",
                        switch_id,
                        result,
                    )

            if delete_failed:
                # A delete may have succeeded on some switches.
                # Reinstall the MAC drop everywhere and confirm it.
                restored_switches = []
                restore_failed = []

                for switch_id in sorted(expected_switches):
                    datapath = connected[switch_id]
                    parser = datapath.ofproto_parser
                    ofproto = datapath.ofproto

                    restore_messages = [
                        parser.OFPFlowMod(
                            datapath=datapath,
                            command=ofproto.OFPFC_ADD,
                            table_id=0,
                            priority=DEVICE_BLOCK_PRIORITY,
                            match=parser.OFPMatch(eth_src=block_mac),
                            instructions=[
                                parser.OFPInstructionActions(
                                    ofproto.OFPIT_APPLY_ACTIONS, []
                                )
                            ],
                        )
                        for block_mac in block_macs
                    ]

                    result = self._send_security_flow_batch(
                        datapath, restore_messages
                    )

                    if result.get("success"):
                        restored_switches.append(switch_id)
                    else:
                        restore_failed.append(switch_id)
                        self.logger.error(
                            "h38 MAC block restoration not confirmed "
                            "on s%d: %s",
                            switch_id,
                            result,
                        )

                block_record = self.blocked_devices.get(mac)

                if isinstance(block_record, dict):
                    block_record["confirmed_switches"] = sorted(
                        restored_switches
                    )
                    block_record["enforcement_status"] = (
                        "executed"
                        if not restore_failed
                        else "partial_failure"
                    )

                vip_restore = None

                # Restore VIP dispatch only after all six MAC drops
                # have been confirmed again.
                if not restore_failed:
                    vip_restore = self.activate_vip_takeover()

                if restore_failed:
                    status = "unblock_failed_rollback_incomplete"
                elif vip_restore and vip_restore.get("success"):
                    status = "unblock_failed_block_restored"
                else:
                    status = "unblock_failed_vip_restore_failed"

                return {
                    "success": False,
                    "status": status,
                    "action": "UNBLOCK_DEVICE",
                    "mac": mac,
                    "ip": target_ip,
                    "delete_failed_switches": sorted(delete_failed),
                    "restored_switches": sorted(restored_switches),
                    "restore_failed_switches": sorted(restore_failed),
                    "vip_takeover": vip_restore,
                    "request_id": request_id,
                }

            # All six switches confirmed removal.
            self.blocked_devices.pop(mac, None)
            route_restore = self._restore_device_flow_links(mac, record or {})
            route_restore_success = bool(
                isinstance(route_restore, dict)
                and route_restore.get("success", False)
            )

            self.logger.info(
                "UNBLOCK_DEVICE h38 %s ip=%s confirmed_switches=%s "
                "request_id=%s reason=%s",
                mac,
                target_ip,
                sorted(expected_switches),
                request_id,
                reason,
            )

            return {
                "success": route_restore_success,
                "status": (
                    "executed" if route_restore_success else "partial_failure"
                ),
                "action": "UNBLOCK_DEVICE",
                "mac": mac,
                "ip": target_ip,
                "switches": sorted(expected_switches),
                "security_routes": route_restore,
                "request_id": request_id,
            }

        # Ordinary endpoints use confirmed OpenFlow delete/rollback batches.
        datapaths = list(self.datapaths.values())
        delete_failed = []
        for datapath in datapaths:
            parser = datapath.ofproto_parser
            ofproto = datapath.ofproto
            messages = [
                parser.OFPFlowMod(
                    datapath=datapath,
                    command=ofproto.OFPFC_DELETE_STRICT,
                    table_id=0,
                    priority=DEVICE_BLOCK_PRIORITY,
                    out_port=ofproto.OFPP_ANY,
                    out_group=ofproto.OFPG_ANY,
                    match=parser.OFPMatch(eth_src=block_mac),
                )
                for block_mac in block_macs
            ]
            result = self._send_security_flow_batch(datapath, messages)
            if not result.get("success"):
                delete_failed.append(int(datapath.id))

        if delete_failed:
            restore_failed = []
            for datapath in datapaths:
                parser = datapath.ofproto_parser
                ofproto = datapath.ofproto
                messages = [
                    parser.OFPFlowMod(
                        datapath=datapath,
                        table_id=0,
                        priority=DEVICE_BLOCK_PRIORITY,
                        match=parser.OFPMatch(eth_src=block_mac),
                        instructions=[
                            parser.OFPInstructionActions(
                                ofproto.OFPIT_APPLY_ACTIONS, []
                            )
                        ],
                    )
                    for block_mac in block_macs
                ]
                result = self._send_security_flow_batch(datapath, messages)
                if not result.get("success"):
                    restore_failed.append(int(datapath.id))
            return {
                "success": False,
                "status": (
                    "unblock_failed_block_restored" if not restore_failed
                    else "unblock_failed_rollback_incomplete"
                ),
                "action": "UNBLOCK_DEVICE",
                "mac": mac,
                "ip": ip,
                "delete_failed_switches": sorted(delete_failed),
                "restore_failed_switches": sorted(restore_failed),
                "request_id": request_id,
            }

        # Physical links intentionally remain down after UNBLOCK_DEVICE.
        # Restore them only through the local manual restore request file.
        security_link_restore = {
            "success": True,
            "restored": [],
            "failed": [],
            "status": "manual_restore_required",
        }
        self.blocked_devices.pop(mac, None)
        route_restore = self._restore_device_flow_links(mac, record or {})

        route_restore_success = bool(route_restore.get("success", False))
        route_restore_success = route_restore_success and security_link_restore["success"]

        self.logger.info(
            "UNBLOCK_DEVICE %s ip=%s request_id=%s reason=%s",
            mac, ip, request_id, reason
        )

        return {
            "success": route_restore_success,
            "status": "executed" if route_restore_success else "partial_failure",
            "action": "UNBLOCK_DEVICE",
            "mac": mac,
            "ip": ip,
            "switches": [dp.id for dp in datapaths],
            "security_routes": route_restore,
            "security_link_restore": security_link_restore,
            "request_id": request_id,
        }

    def _vip_flow_output_actions(
        self, datapath, in_port, out_port,
        ingress_vlan, egress_vlan=None
    ):
        """Build VLAN-aware output actions, including VLAN translation."""
        dpid = int(datapath.id)
        in_port = int(in_port)
        out_port = int(out_port)
        ingress_vlan = int(ingress_vlan)
        egress_vlan = int(
            ingress_vlan if egress_vlan is None else egress_vlan
        )

        ingress = self.vlan_port_map.get((dpid, in_port))
        egress = self.vlan_port_map.get((dpid, out_port))

        if not ingress or not egress:
            return None

        if not self._port_allows_vlan(dpid, in_port, ingress_vlan):
            return None

        if not self._port_allows_vlan(dpid, out_port, egress_vlan):
            return None

        parser = datapath.ofproto_parser
        actions = []

        if egress.get("kind") == "trunk":
            if ingress.get("kind") == "access":
                actions.extend([
                    parser.OFPActionPushVlan(0x8100),
                    parser.OFPActionSetField(
                        vlan_vid=OFPVID_PRESENT | egress_vlan
                    ),
                ])
            elif ingress.get("kind") == "trunk":
                if ingress_vlan != egress_vlan:
                    actions.append(
                        parser.OFPActionSetField(
                            vlan_vid=OFPVID_PRESENT | egress_vlan
                        )
                    )
            else:
                return None

        elif egress.get("kind") == "access":
            if ingress.get("kind") == "trunk":
                actions.append(parser.OFPActionPopVlan())
            elif ingress.get("kind") == "access":
                if ingress_vlan != egress_vlan:
                    return None
            else:
                return None
        else:
            return None

        actions.append(parser.OFPActionOutput(out_port))
        return actions


    def block_load_balancer(self, ip=None, mac=None, request_id=None, reason=None):
        """Apply a whole-host h38 block and activate confirmed VIP takeover."""
        ip = ip or host_ip(LOAD_BALANCER.get("host", "h38"))
        mac = mac or self.ip_to_mac.get(ip)
        if not mac:
            return {"success": False, "status": "unavailable",
                    "target_type": "load_balancer",
                    "message": "load-balancer MAC is not learned"}
        mac = self.normalize_device_mac(mac)
        result = self.block_device(
            mac=mac, ip=ip, request_id=request_id, reason=reason)
        if result.get("success"):
            self.blocked_endpoints["load_balancer"] = {
                "ip": ip, "mac": mac, "macs": [mac], "mac_only": True,
            }
        result.update({
            "target_type": "load_balancer",
            "emergency_failover": bool(
                (result.get("vip_takeover") or {}).get("success")),
        })
        return result

    def unblock_load_balancer(self, request_id=None, reason=None):
        """Remove h38's MAC block only after confirmed VIP restoration."""
        record = self.blocked_endpoints.get("load_balancer") or {}
        ip = record.get("ip") or host_ip(LOAD_BALANCER.get("host", "h38"))
        mac = record.get("mac") or self.ip_to_mac.get(ip)
        if not mac:
            return {"success": False, "status": "unavailable",
                    "target_type": "load_balancer",
                    "message": "load-balancer MAC is not learned"}
        result = self.unblock_device(
            mac=mac, ip=ip, request_id=request_id, reason=reason)
        if result.get("success"):
            self.blocked_endpoints.pop("load_balancer", None)
        result["target_type"] = "load_balancer"
        return result

    def classify_security_target(self, ip=None, mac=None):
        """Classify the protected LB endpoint separately from ordinary hosts."""
        target_ip = host_ip(LOAD_BALANCER.get("host", "h38"))
        if str(ip or "").strip() == str(target_ip):
            return {"target_type": "load_balancer", "ip": target_ip,
                    "mac": mac or self.ip_to_mac.get(target_ip), "service": None}
        return {"target_type": "device", "ip": ip, "mac": mac, "service": None}

    def print_topology_summary(self):

        self.logger.info("========== TOPOLOGY SUMMARY ==========")
        self.logger.info("Switches: %s", sorted(self.graph.nodes()))
        self.logger.info("Physical links: %s", sorted(self.edges))
        self.logger.info("Isolated links: %s", sorted(self.isolated_links))
        self.logger.info("Hosts: %s", self.host_location)
        self.logger.info("Ready: %s", self.topology_ready)
        self.logger.info("Signature: %s", self.topology_signature)
        self.logger.info("Changes: %d", self.topology_change_count)
        self.logger.info("CLFF usable: %s", self._clff_usable())
        self.logger.info("=======================================")

	
