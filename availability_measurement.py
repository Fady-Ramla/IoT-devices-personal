"""Logging-only whole-system availability measurement for security actions."""
from __future__ import annotations

import time
from datetime import datetime, timezone


class WholeSystemAvailability:
    """Build a bounded availability snapshot from existing runtime providers."""

    def __init__(self, logger, expected_switches=6, expected_links=12,
                 expected_hosts=38, telemetry_window_seconds=60):
        self.logger = logger
        self.expected_switches = max(1, int(expected_switches))
        self.expected_links = max(1, int(expected_links))
        self.expected_hosts = max(1, int(expected_hosts))
        self.telemetry_window_seconds = max(1, int(telemetry_window_seconds))

    @staticmethod
    def _call(obj, names, default=None):
        for name in names:
            fn = getattr(obj, name, None) if obj is not None else None
            if callable(fn):
                try:
                    return fn()
                except Exception:
                    return default
        return default

    @staticmethod
    def _recent(value, window_seconds):
        if value is None:
            return False
        try:
            text = str(value).strip()
            try:
                timestamp = float(text)
            except ValueError:
                timestamp = datetime.fromisoformat(
                    text.replace("Z", "+00:00")
                ).timestamp()
            return 0 <= time.time() - timestamp <= window_seconds
        except (TypeError, ValueError, OverflowError, OSError):
            return False

    def measure(self, monitor, topology=None, telemetry_store=None,
                phase="snapshot", block_target=None):
        """Return and log a bounded snapshot; never raises to the caller."""
        topology = topology or self._call(
            monitor, ["_get_topology_monitor"])
        status = self._call(topology, ["get_topology_status"], {}) or {}
        switches = self._call(monitor, ["get_switches"], []) or []
        links = self._call(topology, ["get_links"], []) or []
        # Some runtime adapters expose counts through topology status while
        # their list endpoints are not ready yet.  Do not report a false 0%
        # component during that short Ryu startup window.
        switch_count = len(switches) or int(status.get("switch_count", 0) or 0)
        link_count = len(links) or int(status.get("link_count", 0) or 0)
        hosts = self._call(topology, ["get_host_status", "get_hosts"], {}) or {}

        if isinstance(hosts, dict):
            host_count = sum(
                1 for value in hosts.values()
                if not isinstance(value, dict)
                or value.get("status", "online") not in {"down", "offline"}
            )
        elif isinstance(hosts, list):
            host_count = len(hosts)
        else:
            host_count = 0

        blocked = getattr(topology, "blocked_devices", {}) or {}
        blocked_count = len(blocked) if isinstance(blocked, dict) else 0
        active_hosts = max(0, self.expected_hosts - blocked_count)
        discovered_hosts = min(host_count, active_hosts) if host_count else active_hosts

        lb_stats = self._call(monitor, ["_aggregate_load_balancer_stats"], {}) or {}
        services = lb_stats.get("services", {}) if isinstance(lb_stats, dict) else {}
        service_values = []
        for name in ("dns", "http_api", "https", "ssh"):
            service = services.get(name, {}) if isinstance(services, dict) else {}
            service_values.append(
                1.0 if service.get("status") in {"running", "ready"}
                and not service.get("active_failures") else 0.0
            )

        iot_online = 0
        iot_total = 0
        if telemetry_store is not None:
            try:
                devices = telemetry_store.devices()
            except Exception:
                devices = []
            iot_total = len(devices)
            iot_online = sum(
                1 for device in devices
                if isinstance(device, dict)
                and self._recent(device.get("last_seen"), self.telemetry_window_seconds)
            )

        components = {
            "control_plane": 1.0 if status.get("topology_ready", True) else 0.0,
            "switches": min(switch_count, self.expected_switches) / self.expected_switches,
            "links": min(link_count, self.expected_links) / self.expected_links,
            "hosts": discovered_hosts / self.expected_hosts,
            "services": sum(service_values) / len(service_values),
        }
        # Telemetry is an optional observability provider, not a data-plane
        # dependency.  Excluding it when the provider has no devices prevents
        # an unavailable collector from making a healthy network look like
        # 75% available.  Once devices are registered, their freshness still
        # contributes to the score normally.
        if iot_total:
            components["iot_telemetry"] = iot_online / iot_total
        score = round(100.0 * sum(components.values()) / len(components), 2)
        snapshot = {
            "phase": phase,
            "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "target": block_target or {},
            "availability_percent": score,
            "components": {name: round(value * 100.0, 2)
                           for name, value in components.items()},
            "counts": {
                "switches": switch_count,
                "links": link_count,
                "hosts_active": active_hosts,
                "hosts_seen": host_count,
                "iot_online": iot_online,
                "iot_total": iot_total,
                "blocked_devices": blocked_count,
            },
        }
        self.logger.info("WHOLE_SYSTEM_AVAILABILITY %s", snapshot)
        return snapshot

    def measure_block_impact(self, monitor, topology, telemetry_store,
                             block_target, enforce):
        """Measure before and after enforcement, logging impact only."""
        before = self.measure(
            monitor, topology, telemetry_store,
            phase="before_block", block_target=block_target,
        )
        result = enforce()
        after = self.measure(
            monitor, topology, telemetry_store,
            phase="after_block", block_target=block_target,
        )
        delta = round(
            after["availability_percent"] - before["availability_percent"], 2
        )
        self.logger.info(
            "WHOLE_SYSTEM_AVAILABILITY_IMPACT request_id=%s status=%s "
            "before=%.2f after=%.2f delta=%+.2f",
            block_target.get("request_id"), result.get("status"),
            before["availability_percent"], after["availability_percent"], delta,
        )
        return result
