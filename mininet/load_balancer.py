#!/usr/bin/env python3
"""Small TCP load balancer with live counters."""
import argparse
import json
import os
import select
import socket
import tempfile
import threading
import time

DEFAULT_STATS = "/var/tmp/secureiot-lb-stats.json"
DEFAULT_SSH = "10.10.20.4:22,10.10.20.20:22"
DEFAULT_DNS = "10.10.30.2:53,10.10.30.17:53"
DNS_HEALTH_QUERY = (
    b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    b"\x07example\x03com\x00\x00\x01\x00\x01"
)


def dns_bind_address(cli_address=None):
    if cli_address:
        return cli_address
    return os.getenv("LB_DNS_BIND_ADDRESS", "10.10.20.100")


class Pool:
    """Small compatibility pool used by the DNS forwarding tests."""
    def __init__(self, backends):
        self.backends = tuple(backends)
        self.healthy = set()

    def candidates(self):
        return [backend for backend in self.backends if backend in self.healthy]

    def mark_failed(self, backend):
        self.healthy.discard(backend)


class DNSPool(Pool):
    pass


def forward_dns(query, client_address, client_socket, pool, timeout=1.0):
    """Forward a DNS query and fail over when a response has a wrong ID."""
    if not isinstance(query, bytes) or len(query) < 12:
        return False
    for backend in pool.candidates():
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as upstream:
                upstream.settimeout(timeout)
                upstream.sendto(query, backend)
                response, _ = upstream.recvfrom(65535)
            if (len(response) < 12 or response[:2] != query[:2]
                    or not (response[2] & 0x80)):
                pool.mark_failed(backend)
                continue
            client_socket.sendto(response, client_address)
            return True
        except OSError:
            pool.mark_failed(backend)
    return False

class TcpLoadBalancer:
    def __init__(self, listen_host, listen_port, backends, health_timeout=1.0,
                 strategy="round-robin", idle_timeout=30.0,
                 health_interval=2.0):
        self.listen_host = listen_host
        self.listen_port = int(listen_port)
        self.backends = list(backends)
        self.health_timeout = float(health_timeout)
        self.health_interval = max(0.1, float(health_interval))
        if strategy not in ("round-robin", "primary-backup"):
            raise ValueError("strategy must be round-robin or primary-backup")
        self.strategy = strategy
        self.idle_timeout = float(idle_timeout)
        self.stats_file = os.environ.get("SECUREIOT_LB_STATS_FILE", DEFAULT_STATS)
        self.lock = threading.Lock()
        self._heartbeat_stop = threading.Event()
        self.next_backend = 0
        self.stats = {
            "requests_total": 0, "requests_active": 0,
            "bytes_in": 0, "bytes_out": 0,
            "backend_failovers": 0,
            "failure_events_total": 0,
            "recovery_events": 0,
            "active_failures": 0,
            "failed_backends": [],
            "healthy_backends": [],
            "health_checks_performed": False,
            "last_health_check": None,
            "last_request_at": None,
            "last_backend": None,
            "strategy": self.strategy,
            "idle_timeout": self.idle_timeout,
            "backend_requests": {
                f"{host}:{port}": 0 for host, port in self.backends
            },
            "listen_host": self.listen_host,
            "listen_port": self.listen_port,
            "backends": [f"{h}:{p}" for h, p in self.backends],
            "updated_at": time.time(),
        }
        self._health_snapshot = None
        self.write_stats()

    def write_stats(self):
        directory = os.path.dirname(self.stats_file) or "."
        os.makedirs(directory, exist_ok=True)
        with self.lock:
            now = time.time()
            self.stats["heartbeat_at"] = now
            data = dict(self.stats)
            data["backends"] = list(self.stats["backends"])
            data["updated_at"] = now
        fd, tmp = tempfile.mkstemp(prefix=".lb-stats.", suffix=".tmp", dir=directory)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(data, f, separators=(",", ":"))
                f.write("\n")
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.stats_file)
            # The stats contain counters and health state, not credentials.
            # Mininet may launch the LB as root while the dashboard is run by
            # the normal user, so keep the atomically replaced file readable.
            os.chmod(self.stats_file, 0o644)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    def update(self, **delta):
        with self.lock:
            for key, value in delta.items():
                self.stats[key] += value
        self.write_stats()

    def record_backend(self, backend):
        """Record the backend selected for one accepted client connection."""
        backend_id = f"{backend[0]}:{backend[1]}"
        with self.lock:
            self.stats["last_backend"] = backend_id
            self.stats["backend_requests"].setdefault(backend_id, 0)
            self.stats["backend_requests"][backend_id] += 1
        self.write_stats()

    def healthy(self, backend):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(self.health_timeout)
        try:
            sock.connect(backend)
            return True
        except OSError:
            return False
        finally:
            sock.close()

    def record_health_state(self, healthy):
        """Record backend transitions separately from per-request failovers."""
        healthy_ids = {f"{host}:{port}" for host, port in healthy}
        all_ids = {f"{host}:{port}" for host, port in self.backends}
        with self.lock:
            previous = self._health_snapshot
            if previous is None:
                # A backend already down when this LB session starts is still
                # an observed failure and must be visible in the dashboard.
                self.stats["failure_events_total"] += len(all_ids - healthy_ids)
            else:
                self.stats["failure_events_total"] += len(previous - healthy_ids)
                self.stats["recovery_events"] += len(healthy_ids - previous)
            self._health_snapshot = set(healthy_ids)
            failed = sorted(all_ids - healthy_ids)
            self.stats["active_failures"] = len(failed)
            self.stats["failed_backends"] = failed
        self.write_stats()

    def refresh_health_state(self):
        """Probe every backend and publish current health, including recoveries."""
        healthy = [backend for backend in self.backends if self.healthy(backend)]
        self.record_health_state(healthy)
        with self.lock:
            self.stats["healthy_backends"] = [
                f"{host}:{port}" for host, port in healthy
            ]
            self.stats["health_checks_performed"] = True
            self.stats["last_health_check"] = time.time()
        self.write_stats()
        return healthy

    def _health_monitor_loop(self):
        while not self._heartbeat_stop.wait(self.health_interval):
            try:
                healthy = self.refresh_health_state()
                failed = [backend for backend in self.backends if backend not in healthy]
                print(
                    "LB_HEALTH_CHECK listen_port=%s healthy=%s failed=%s" % (
                        self.listen_port,
                        ",".join(f"{host}:{port}" for host, port in healthy) or "none",
                        ",".join(f"{host}:{port}" for host, port in failed) or "none",
                    ),
                    flush=True,
                )
            except Exception as exc:
                print(f"LB_HEALTH_CHECK_ERROR listen_port={self.listen_port} error={exc}",
                      flush=True)

    def choose_backend(self):
        with self.lock:
            if not self.backends:
                return None, False
            primary = self.backends[0]
            if self.strategy == "primary-backup":
                ordered = list(self.backends)
            else:
                ordered = self.backends[self.next_backend:] + self.backends[:self.next_backend]
                self.next_backend = (self.next_backend + 1) % len(self.backends)
        healthy_set = set(self.refresh_health_state())
        failed = [backend for backend in self.backends if backend not in healthy_set]
        print(
            "LB_REQUEST_HEALTH_CHECK listen_port=%s healthy=%s failed=%s" % (
                self.listen_port,
                ",".join(f"{host}:{port}" for host, port in healthy_set) or "none",
                ",".join(f"{host}:{port}" for host, port in failed) or "none",
            ),
            flush=True,
        )
        healthy = [backend for backend in ordered if backend in healthy_set]
        for backend in ordered:
            if backend in healthy:
                if self.strategy == "primary-backup":
                    return backend, backend != primary
                return backend, bool(primary not in healthy and backend != primary)
        return None, False

    def relay(self, client, upstream):
        sockets = [client, upstream]
        try:
            while sockets:
                timeout = self.idle_timeout if self.idle_timeout > 0 else None
                readable, _, exceptional = select.select(sockets, [], sockets, timeout)
                if exceptional or not readable:
                    return
                for source in readable:
                    data = source.recv(65536)
                    if not data:
                        return
                    destination = upstream if source is client else client
                    destination.sendall(data)
                    self.update(**({"bytes_in": len(data)} if source is client
                                    else {"bytes_out": len(data)}))
        except OSError:
            return
        finally:
            for sock in (client, upstream):
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                sock.close()

    def handle(self, client, address):
        self.update(requests_total=1, requests_active=1)
        with self.lock:
            self.stats["last_request_at"] = time.time()
        self.write_stats()
        backend, is_failover = self.choose_backend()
        if backend is None:
            client.close()
            self.update(requests_active=-1)
            print(f"NO_HEALTHY_BACKEND client={address}", flush=True)
            return
        try:
            upstream = socket.create_connection(backend, timeout=self.health_timeout)
        except OSError:
            upstream = None
            if self.strategy == "primary-backup":
                for candidate in self.backends:
                    if candidate == backend or not self.healthy(candidate):
                        continue
                    try:
                        upstream = socket.create_connection(
                            candidate, timeout=self.health_timeout)
                    except OSError:
                        continue
                    backend = candidate
                    is_failover = backend != self.backends[0]
                    break
            if upstream is None:
                client.close()
                self.update(requests_active=-1)
                print(f"BACKEND_CONNECT_FAILED backend={backend}", flush=True)
                return
        if is_failover:
            # Count failover only after a standby has accepted this client;
            # a health-based selection that cannot connect is not served.
            self.update(backend_failovers=1)
        self.record_backend(backend)
        print(f"FORWARD listen={self.listen_port} backend={backend} client={address}", flush=True)
        try:
            self.relay(client, upstream)
        finally:
            self.update(requests_active=-1)

    def serve_forever(self):
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        # Probe all backends before opening the frontend to clients.
        healthy = self.refresh_health_state()
        failed = [backend for backend in self.backends if backend not in healthy]
        print(
            "LB_STARTUP_HEALTH_CHECK listen_port=%s healthy=%s failed=%s" % (
                self.listen_port,
                ",".join(f"{host}:{port}" for host, port in healthy) or "none",
                ",".join(f"{host}:{port}" for host, port in failed) or "none",
            ),
            flush=True,
        )
        server.bind((self.listen_host, self.listen_port))
        server.listen(128)
        threading.Thread(target=self._heartbeat_loop, daemon=True).start()
        print(f"LOAD_BALANCER_READY listen={self.listen_host}:{self.listen_port} stats_file={self.stats_file}", flush=True)
        try:
            while True:
                client, address = server.accept()
                threading.Thread(target=self.handle, args=(client, address), daemon=True).start()
        finally:
            self._heartbeat_stop.set()
            server.close()

    def _heartbeat_loop(self):
        while not self._heartbeat_stop.wait(1.0):
            try:
                self.write_stats()
            except OSError:
                pass


def parse_backends(value):
    return [(host, int(port)) for host, port in (item.rsplit(":", 1) for item in value.split(","))]

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--listen-host", default="0.0.0.0")
    parser.add_argument("--listen-port", type=int, required=True)
    parser.add_argument("--backends", required=True)
    parser.add_argument("--strategy", choices=("round-robin", "primary-backup"),
                        default="round-robin")
    parser.add_argument("--idle-timeout", type=float, default=30.0,
                        help="seconds without traffic before closing a relay; 0 disables")
    parser.add_argument("--health-interval", type=float, default=32.0,
                        help="deprecated compatibility option; checks run at startup and per request")
    args = parser.parse_args()
    TcpLoadBalancer(
        args.listen_host, args.listen_port, parse_backends(args.backends),
        strategy=args.strategy, idle_timeout=args.idle_timeout,
        health_interval=args.health_interval,
    ).serve_forever()

if __name__ == "__main__":
    main()
