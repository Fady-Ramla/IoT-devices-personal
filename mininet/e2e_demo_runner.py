#!/usr/bin/env python3
"""Bounded SecureIoT end-to-end demo, invoked after Mininet services are ready.

Only the dedicated lab Mininet instance is modified. Device blocks and link
isolation are always undone in finally blocks; no dataset-collector APIs are used.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

API = os.environ.get("SECUREIOT_E2E_API_BASE", "http://127.0.0.1:8080").rstrip("/")
API_TOKEN = os.environ.get("SECUREIOT_API_TOKEN", "")
CONTROL_TOKEN = os.environ.get("SECUREIOT_CONTROL_TOKEN", "")
REPORT_PATH = Path(os.environ.get("SECUREIOT_E2E_REPORT", "/tmp/secureiot-e2e-report.json"))
TIMEOUT = 8

GET_PATHS = [
    "/health", "/runtime/health", "/controller/state", "/runtime/controller",
    "/runtime/topology", "/topology/switches", "/topology/links", "/topology/hosts",
    "/stats/desc/1", "/stats/flow/1", "/stats/port/1",
    "/stats/desc/2", "/stats/flow/2", "/stats/port/2",
    "/stats/desc/3", "/stats/flow/3", "/stats/port/3",
    "/stats/desc/4", "/stats/flow/4", "/stats/port/4",
    "/stats/desc/5", "/stats/flow/5", "/stats/port/5",
    "/stats/desc/6", "/stats/flow/6", "/stats/port/6",
    "/network/vlans", "/network/vlan-ports",
    "/network/load-balancer", "/network/load-balancer/status",
    "/network/load-balancer/backends", "/network/load-balancer/stats",
    "/api/iot/devices", "/api/iot/sensors",
    "/api/iot/telemetry?device_id=h16&limit=5",
    "/firewall/status", "/firewall/rules", "/firewall/events?limit=100",
    "/topology/paths?source=h27&destination=h28",
    "/topology/hosts/h28/path?source=h27", "/network/events?limit=100",
    "/controller/clff", "/runtime/clff", "/controller/resilience", "/runtime/resilience",
]


def request_json(method, path, payload=None, token=API_TOKEN):
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    body = None
    if payload is not None:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if method == "POST" and token == CONTROL_TOKEN:
        headers["X-SecureIoT-Token"] = token
        headers.pop("Authorization", None)
    request = urllib.request.Request(API + path, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
            status, raw = response.status, response.read()
    except urllib.error.HTTPError as exc:
        status, raw = exc.code, exc.read()
    except Exception as exc:
        return 0, None, str(exc)
    try:
        data = json.loads(raw.decode("utf-8")) if raw else {}
    except (UnicodeError, json.JSONDecodeError):
        data = {"raw": raw.decode("utf-8", "replace")}
    return status, data, None


def emit(report, name, method, path, status, data, error=None, allowed=(200, 202)):
    passed = status in allowed and error is None
    row = {"name": name, "method": method, "path": path, "http_status": status,
           "passed": passed, "response": data, "error": error}
    report["checks"].append(row)
    print("\n[%s] %s %s -> HTTP %s" % ("PASS" if passed else "FAIL", method, path, status or "000"), flush=True)
    if error:
        print("ERROR: " + error, flush=True)
    if data is not None:
        print(json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True), flush=True)
    return passed


def api_get(report, path, name=None, allowed=(200, 202)):
    status, data, error = request_json("GET", path)
    emit(report, name or "GET " + path, "GET", path, status, data, error=error, allowed=allowed)
    return status, data


def run_host_command(net, report, source_host, name, command, expected=True):
    host = net.get(source_host)
    output = host.cmd(command).strip()
    if "ping " in command:
        ok = ("0% packet loss" in output or " 0% packet loss" in output) if expected else "100% packet loss" in output
    elif "rc=" in command:
        try:
            rc = int(output.rsplit("rc=", 1)[1].split()[0])
        except (ValueError, IndexError):
            rc = 255
        ok = (rc == 0) if expected else (rc not in (0, 127))
    elif "curl " in command:
        match = re.search(r"HTTP\s+(\d{3})", output)
        code = int(match.group(1)) if match else 0
        ok = (200 <= code < 300) if expected else not (200 <= code < 300)
    else:
        ok = bool(output) and not any(marker in output.lower() for marker in ("curl:", "connection refused", "timed out"))
    item = {"name": name + " command", "source_host": source_host,
            "command": command, "passed": ok, "output": output}
    report["checks"].append(item)
    print("\n[%s] %s: %s\n%s" % ("PASS" if ok else "FAIL", name, command, output), flush=True)
    return ok, output


def run_demo(net):
    if len(API_TOKEN) < 32 or len(CONTROL_TOKEN) < 32:
        raise RuntimeError("Runtime API/control tokens missing; refusing control-plane tests")
    report = {"schema": "secureiot-e2e-v1", "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
              "base_url": API, "checks": [], "cleanup": [], "notes": [
                  "Tests run only against the local demo Mininet topology.",
                  "GET endpoints are recorded with their actual JSON responses.",
                  "Link/device mutations are restored in finally blocks."]}
    print("\n========== SecureIoT E2E demo ==========" , flush=True)
    # Issue real HTTP GETs for a transparent, JSON-rich endpoint sweep; response
    # parsing stays here so each record and HTTP status is included in the report.
    for path in GET_PATHS:
        api_get(report, path)

    def host_command(source_host, name, command, expected=True):
        return run_host_command(net, report, source_host, name, command, expected)

    # IoT pair and employee pair. Each produces bounded traffic, then sample the
    # corresponding hosts/flows/path while recent activity is still visible.
    h5, h16 = net.get("h5"), net.get("h16")
    host_command("h5", "h5 -> h16", "ping -n -c 3 -W 2 %s" % h16.IP())
    api_get(report, "/topology/hosts")
    api_get(report, "/stats/flow/4")
    api_get(report, "/topology/paths?source=h5&destination=h16")
    api_get(report, "/topology/hosts/h16/path?source=h5")
    host_command("h27", "h27 -> h28", "ping -n -c 3 -W 2 %s" % net.get("h28").IP())
    api_get(report, "/topology/hosts")
    api_get(report, "/stats/flow/5")
    api_get(report, "/stats/flow/6")
    api_get(report, "/topology/paths?source=h27&destination=h28")

    # Run the actual AI mock contract locally; this is a real JSON POST, isolated
    # from any external production inference URL. The mock binds to loopback.
    features = {
        "src_port": 51514, "dst_port": 5000, "protocol": "tcp", "priority": 100,
        "packet_count": 3, "byte_count": 180, "packet_rate": 1.0, "byte_rate": 60.0,
        "duration_sec": 3.0, "avg_packet_size": 60.0, "syn_count": 1, "ack_count": 2,
        "rst_count": 0, "fin_count": 0, "syn_ack_ratio": 0.0, "rst_ratio": 0.0,
        "unique_dst_ports": 1, "failed_connection_count": 0, "tcp_fraction": 1.0,
        "udp_fraction": 0.0, "icmp_fraction": 0.0, "source": "e2e_demo",
    }
    context = {"run_id": "e2e-" + str(uuid.uuid4()), "observation_id": "e2e-ai-1",
               "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
               "switch_dpid": 4, "src_ip": h5.IP(), "dst_ip": h16.IP(),
               "src_mac": h5.MAC(), "dst_mac": h16.MAC(),
               "src_endpoint_mac": h5.MAC(), "dst_endpoint_mac": h16.MAC(),
               "mac_observations": [{"switch_dpid": 4, "src_mac": h5.MAC(), "dst_mac": h16.MAC()}],
               "mac_observations_truncated": False}
    ai_payload = {"features": features, "context": context}
    try:
        req = urllib.request.Request("http://127.0.0.1:5001/predict",
             data=json.dumps(ai_payload, separators=(",", ":")).encode(),
             headers={"Content-Type": "application/json", "Accept": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=5) as response:
            ai_status, ai_body = response.status, json.loads(response.read().decode())
        emit(report, "AI JSON mock", "POST", "http://127.0.0.1:5001/predict", ai_status,
             {"request_json": ai_payload, "response_json": ai_body}, allowed=(202,))
    except Exception as exc:
        emit(report, "AI JSON mock", "POST", "http://127.0.0.1:5001/predict", 0, None, str(exc), allowed=(202,))

    # Exercise HTTP VIP normally, block only the lab primary backend, verify the
    # VIP still answers via backup, then always unblock the backend.
    lb_backends_seen = []
    for index in range(1, 5):
        ok, text = host_command("h5", "LB round-robin request %d" % index,
            "curl --noproxy '*' -sS --connect-timeout 2 --max-time 5 -w '\nHTTP %{http_code}\n' http://10.10.20.100:5000/health")
        report["checks"][-1]["output"] = text
        response_body = text.rsplit("\nHTTP ", 1)[0]
        try:
            service_json = json.loads(response_body)
            lb_backends_seen.append(service_json.get("service") or service_json.get("host"))
        except (TypeError, json.JSONDecodeError):
            pass
    distributed = {"primary-web-api", "backup-web-api"}.issubset(set(lb_backends_seen))
    distribution_check = {"name": "HTTP LB round-robin reaches both backends",
                          "passed": distributed, "backends_seen": lb_backends_seen,
                          "required": ["primary-web-api", "backup-web-api"]}
    report["checks"].append(distribution_check)
    print("\n[%s] HTTP LB backends\n%s" %
          ("PASS" if distributed else "FAIL", json.dumps(distribution_check, indent=2)), flush=True)
    primary = net.get("h2")
    block_body = {"action": "BLOCK_DEVICE", "mac": primary.MAC(), "ip": primary.IP(),
                  "request_id": "e2e-block-" + uuid.uuid4().hex, "reason": "bounded E2E backend failover"}
    blocked = False
    block_attempted = False
    try:
        block_attempted = True
        status, data, error = request_json("POST", "/network/action", block_body, CONTROL_TOKEN)
        blocked = status == 200 and isinstance(data, dict) and data.get("success") is True
        emit(report, "Block primary web backend", "POST", "/network/action", status, data, error)
        if blocked:
            time.sleep(2)
            _, failover_text = host_command(
                "h5",
                "LB primary blocked; backup should answer",
                "curl --noproxy '*' -sS --connect-timeout 3 --max-time 6 -w '\nHTTP %{http_code}\n' http://10.10.20.100:5000/health")
            failover_body = failover_text.rsplit("\nHTTP ", 1)[0]
            try:
                failover_json = json.loads(failover_body)
                failover_service = failover_json.get("service")
            except (TypeError, json.JSONDecodeError):
                failover_service = None
            report["checks"][-1]["backend_service"] = failover_service
            report["checks"][-1]["passed"] = failover_service == "backup-web-api"
            if failover_service != "backup-web-api":
                print("[FAIL] Expected backup-web-api during primary block; got %r" % failover_service, flush=True)
            api_get(report, "/network/load-balancer/status")
            api_get(report, "/network/load-balancer/backends")
    finally:
        if block_attempted:
            unblock_body = dict(block_body, action="UNBLOCK_DEVICE", request_id="e2e-unblock-" + uuid.uuid4().hex,
                                reason="E2E cleanup: restore primary backend")
            status, data, error = request_json("POST", "/network/action", unblock_body, CONTROL_TOKEN)
            report["cleanup"].append({"action": "UNBLOCK primary backend", "http_status": status,
                                      "response": data, "error": error})
            emit(report, "Cleanup primary backend", "POST", "/network/action", status, data, error)

    # Block the lab LB host itself. TopologyMonitor should steer VIP traffic
    # onto the backup path; the same MAC is unblocked even if the probe fails.
    lb_host = net.get("h38")
    lb_block_body = {"action": "BLOCK_DEVICE", "mac": lb_host.MAC(), "ip": lb_host.IP(),
                     "request_id": "e2e-lb-block-" + uuid.uuid4().hex,
                     "reason": "bounded E2E Ryu VIP takeover"}
    lb_blocked = False
    lb_block_attempted = False
    try:
        lb_block_attempted = True
        status, data, error = request_json("POST", "/network/action", lb_block_body, CONTROL_TOKEN)
        lb_blocked = status == 200 and isinstance(data, dict) and data.get("success") is True
        emit(report, "Block lab load balancer host", "POST", "/network/action", status, data, error)
        if lb_blocked:
            time.sleep(2)
            api_get(report, "/runtime/topology")
            api_get(report, "/network/events?limit=100")
            host_command("h5", "VIP after h38 block (Ryu takeover)",
                "curl --noproxy '*' -sS --connect-timeout 3 --max-time 6 -w '\nHTTP %{http_code}\n' http://10.10.20.100:5000/health")
            api_get(report, "/network/load-balancer/status")
    finally:
        if lb_block_attempted:
            restore_lb = dict(lb_block_body, action="UNBLOCK_DEVICE",
                              request_id="e2e-lb-unblock-" + uuid.uuid4().hex,
                              reason="E2E cleanup: restore load balancer host")
            status, data, error = request_json("POST", "/network/action", restore_lb, CONTROL_TOKEN)
            report["cleanup"].append({"action": "UNBLOCK lab load balancer", "http_status": status,
                                      "response": data, "error": error})
            emit(report, "Cleanup load balancer host", "POST", "/network/action", status, data, error)

    # SSH firewall policy: h21 must not reach VIP:2222; h36 and h37 must reach
    # the TCP listener. This is a network ACL check, not a password-auth claim.
    host_command("h21", "h21 SSH VIP must be denied", "nc -z -w 2 10.10.20.100 2222 >/dev/null 2>&1; echo rc=$?", expected=False)
    for host_id in ("h36", "h37"):
        ok, out = host_command(host_id, host_id + " SSH VIP TCP access", "nc -z -w 3 10.10.20.100 2222 >/dev/null 2>&1; echo rc=$?")
        report["checks"][-1]["expected_tcp_open"] = "rc=0" in out
        report["checks"][-1]["passed"] = "rc=0" in out
    # The management VLAN may reach the SSH VIP over TCP, but ICMP to that
    # service endpoint is intentionally not allowed by the lab policy.
    for host_id in ("h36", "h37"):
        host_command(host_id, host_id + " ping to SSH VIP must be denied",
                     "ping -n -c 2 -W 1 10.10.20.100", expected=False)
    # Complete an actual SSH login when the local sshpass utility is installed.
    # The password is passed only in the child environment, never in argv/output.
    ssh_password = os.environ.get("SECUREIOT_E2E_SSH_PASSWORD", "")
    sshpass = net.get("h36").cmd("command -v sshpass 2>/dev/null").strip()
    if ssh_password and sshpass:
        for host_id in ("h36", "h37"):
            host = net.get(host_id)
            known_hosts = "/tmp/secureiot-e2e-known_hosts_" + host_id
            args = [sshpass, "-e", "ssh", "-T", "-p", "2222",
                    "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=" + known_hosts,
                    "-o", "ConnectTimeout=5", "-o", "NumberOfPasswordPrompts=1",
                    "secureiot@10.10.20.100", "hostname"]
            child_env = os.environ.copy()
            child_env["SSHPASS"] = ssh_password
            try:
                process = host.popen(args, env=child_env, stdout=subprocess.PIPE,
                                     stderr=subprocess.STDOUT, text=True)
                output, _ = process.communicate(timeout=10)
                ok = process.returncode == 0
            except Exception as exc:
                output, ok = str(exc), False
            row = {"name": host_id + " authenticated SSH", "passed": ok,
                   "output": output.strip(), "credential_in_argv": False}
            report["checks"].append(row)
            print("\n[%s] %s authenticated SSH -> VIP:2222\n%s" %
                  ("PASS" if ok else "FAIL", host_id, output.strip()), flush=True)
    else:
        row = {"name": "authenticated SSH h36/h37", "status": "skipped",
               "passed": None, "reason": "sshpass utility or lab SSH password is unavailable"}
        report["checks"].append(row)
        print("\n[SKIP] authenticated SSH login: sshpass or lab password unavailable; TCP ACL probes above still ran.", flush=True)

    api_get(report, "/firewall/events?limit=100")
    api_get(report, "/firewall/rules")

    # Rerouting / CLFF / resilience: isolate one inter-switch edge for at most
    # 10 seconds and restore it even if another step errors.
    link_body = {"src_dpid": 2, "dst_dpid": 3, "reason": "bounded E2E reroute test", "recovery_after": 10}
    isolated = False
    try:
        status, data, error = request_json("POST", "/network/link/isolate", link_body, CONTROL_TOKEN)
        isolated = status == 200 and isinstance(data, dict) and data.get("success") is True
        emit(report, "Isolate lab link s2-s3", "POST", "/network/link/isolate", status, data, error)
        if isolated:
            time.sleep(2)
            host_command("h27", "employee ping during reroute", "ping -n -c 3 -W 2 %s" % net.get("h28").IP())
            api_get(report, "/topology/links")
            api_get(report, "/controller/clff")
            api_get(report, "/controller/resilience")
            api_get(report, "/network/events?limit=100")
            restore_body = {"src_dpid": 2, "dst_dpid": 3, "reason": "E2E immediate restore"}
            status, data, error = request_json("POST", "/network/link/restore", restore_body, CONTROL_TOKEN)
            isolated = not (status == 200 and isinstance(data, dict) and data.get("success") is True)
            emit(report, "Restore lab link s2-s3", "POST", "/network/link/restore", status, data, error)
    finally:
        if isolated:
            restore_body = {"src_dpid": 2, "dst_dpid": 3, "reason": "E2E finally cleanup"}
            status, data, error = request_json("POST", "/network/link/restore", restore_body, CONTROL_TOKEN)
            report["cleanup"].append({"action": "RESTORE link s2-s3", "http_status": status,
                                      "response": data, "error": error})
            emit(report, "Cleanup link s2-s3", "POST", "/network/link/restore", status, data, error)

    # Optional public GET-only contract test. This never sends public writes or
    # forwards a private API/control token.
    ngrok = os.environ.get("SECUREIOT_NGROK_GET_URL", "").strip().rstrip("/")
    if ngrok:
        for path in ("/runtime/health", "/topology/hosts", "/network/load-balancer/status",
                     "/firewall/events?limit=100", "/controller/clff", "/controller/resilience"):
            full = ngrok + path
            try:
                with urllib.request.urlopen(full, timeout=12) as response:
                    status, raw = response.status, response.read()
                data = json.loads(raw.decode("utf-8")) if raw else {}
                emit(report, "ngrok GET", "GET", full, status, data)
            except Exception as exc:
                emit(report, "ngrok GET", "GET", full, 0, None, str(exc))
    else:
        report["notes"].append("ngrok skipped: set SECUREIOT_NGROK_GET_URL to a read-only gateway URL")
        print("\n[SKIP] ngrok GET; set SECUREIOT_NGROK_GET_URL to test the public read-only gateway.", flush=True)

    report["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    report["passed"] = sum(1 for row in report["checks"] if row.get("passed") is True)
    report["failed"] = sum(1 for row in report["checks"] if row.get("passed") is False)
    report["skipped"] = sum(1 for row in report["checks"] if row.get("status") == "skipped")
    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    REPORT_PATH.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("\n========== E2E SUMMARY ==========" , flush=True)
    print(json.dumps({"passed": report["passed"], "failed": report["failed"],
                      "skipped": report["skipped"], "report": str(REPORT_PATH),
                      "cleanup": report["cleanup"]}, ensure_ascii=False, indent=2), flush=True)
    if report["failed"]:
        raise RuntimeError("E2E demo completed with %d failed checks; see %s" % (report["failed"], REPORT_PATH))
