#!/usr/bin/env python3
"""One-command launcher for the isolated SecureIoT Mininet E2E demo."""
from __future__ import annotations

import os
import shlex
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[1]


def read_kv_file(path):
    values = {}
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except OSError:
        return values
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].lstrip()
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key, value = key.strip(), value.strip()
        if not key or not key.replace("_", "").isalnum() or not key[0].isalpha():
            continue
        try:
            parts = shlex.split(value, posix=True)
            value = parts[0] if len(parts) == 1 else value
        except ValueError:
            continue
        values[key] = value
    return values


def port_open(port):
    with socket.socket() as sock:
        sock.settimeout(0.25)
        return sock.connect_ex(("127.0.0.1", port)) == 0


def known_ai_mock_running():
    proc_root = Path("/proc")
    try:
        entries = list(proc_root.iterdir())
    except OSError:
        return False
    for entry in entries:
        if not entry.name.isdigit():
            continue
        try:
            cmdline = (entry / "cmdline").read_bytes().replace(b"\0", b" ").decode("utf-8", "replace")
        except OSError:
            continue
        if "mock_ai_receiver.py" not in cmdline:
            continue
        if "--port 5001" in cmdline or "--port=5001" in cmdline:
            return True
    return False


def terminate(proc, label):
    if not proc or proc.poll() is not None:
        return
    proc.send_signal(signal.SIGTERM)
    try:
        proc.wait(timeout=8)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=3)
    print("Stopped demo-started %s" % label, flush=True)


def main():
    os.chdir(ROOT)
    if not (ROOT / ".env").is_file():
        raise SystemExit("ERROR: .env is missing at the project root; create/configure it for run_ryu.sh first.")
    dotenv = read_kv_file(ROOT / ".env")
    token_file = read_kv_file(Path.home() / ".secureiot_api_token")
    env = os.environ.copy()
    env.update(dotenv)
    env.update(token_file)
    env.update(os.environ)  # explicit command-line environment overrides project defaults
    api_token = os.environ.get("SECUREIOT_API_TOKEN") or token_file.get("SECUREIOT_API_TOKEN") or dotenv.get("SECUREIOT_API_TOKEN", "")
    control_token = os.environ.get("SECUREIOT_CONTROL_TOKEN") or dotenv.get("SECUREIOT_CONTROL_TOKEN", "")
    tokenless = (os.environ.get("SECUREIOT_DISABLE_CONTROL_AUTH", dotenv.get("SECUREIOT_DISABLE_CONTROL_AUTH", "0"))
                 .strip().lower() in {"1", "true", "yes"})
    if not tokenless:
        if len(api_token) < 32:
            raise SystemExit("ERROR: SECUREIOT_API_TOKEN missing; configure ~/.secureiot_api_token or .env.")
        if len(control_token) < 32 or control_token.startswith("CHANGE_ME"):
            raise SystemExit("ERROR: valid SECUREIOT_CONTROL_TOKEN required in .env.")
    for port in (6633, 8080):
        if port_open(port):
            raise SystemExit("ERROR: localhost port %d is already in use. This launcher will not stop or reuse an existing controller." % port)
    reuse_mock = port_open(5001) and known_ai_mock_running()
    if port_open(5001) and not reuse_mock:
        raise SystemExit("ERROR: localhost port 5001 is in use by an unknown process; refusing to reuse or stop it.")

    env.update({"SECUREIOT_API_TOKEN": api_token,
                "SECUREIOT_CONTROL_TOKEN": control_token,
                "SECUREIOT_ENABLE_RUNTIME_API": "1",
                "SECUREIOT_DISABLE_API_AUTH": "1" if tokenless else "0",
                "SECUREIOT_DISABLE_CONTROL_AUTH": "1" if tokenless else "0",
                "SECUREIOT_E2E_DEMO": "1",
                "START_DEMO_SERVICES": "1",
                "START_IOT_SIMULATORS": "1",
                "IOT_POLLING_ENABLED": "0",
                "SECUREIOT_IOT_DB": env.get("SECUREIOT_IOT_DB", "/var/lib/secureiot/iot-telemetry.sqlite3")})
    env.pop("IOT_TELEMETRY_GET_URL", None)
    env.pop("IOT_TELEMETRY_POST_URL", None)
    env.pop("SECUREIOT_BATCH_PLAN", None)
    env.setdefault("SECUREIOT_E2E_REPORT", "/tmp/secureiot-e2e-report.json")
    ryu_bin = ROOT / "ryu_env" / "bin"
    if (ryu_bin / "ryu-manager").is_file():
        env["PATH"] = str(ryu_bin) + os.pathsep + env.get("PATH", "")
    if not (ROOT / "run_ryu.sh").is_file():
        raise SystemExit("ERROR: run_ryu.sh not found at repository root")

    ryu_log = open("/tmp/secureiot-e2e-ryu.log", "a", encoding="utf-8")
    mock_log = open("/tmp/secureiot-e2e-ai-mock.log", "a", encoding="utf-8")
    ryu = mock = None
    try:
        if reuse_mock:
            print("Reusing the already-running project AI mock on 127.0.0.1:5001 (it will not be stopped by this run).", flush=True)
        else:
            print("Starting loopback-only AI JSON mock on 127.0.0.1:5001", flush=True)
            mock = subprocess.Popen([sys.executable, "-u", "mininet/mock_ai_receiver.py", "--host", "127.0.0.1", "--port", "5001"],
                                    cwd=ROOT, env=env, stdout=mock_log, stderr=subprocess.STDOUT)
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline and not port_open(5001):
                if mock.poll() is not None:
                    raise SystemExit("ERROR: AI mock exited; inspect /tmp/secureiot-e2e-ai-mock.log")
                time.sleep(0.15)
            if not port_open(5001):
                raise SystemExit("ERROR: AI mock did not become ready")

        print("Starting Ryu; logs: /tmp/secureiot-e2e-ryu.log", flush=True)
        ryu = subprocess.Popen(["bash", "./run_ryu.sh"], cwd=ROOT, env=env,
                              stdout=ryu_log, stderr=subprocess.STDOUT)
        deadline = time.monotonic() + 90
        ready = False
        while time.monotonic() < deadline:
            if ryu.poll() is not None:
                raise SystemExit("ERROR: Ryu exited during startup; inspect /tmp/secureiot-e2e-ryu.log")
            try:
                with urlopen("http://127.0.0.1:8080/health", timeout=2) as response:
                    ready = response.status == 200
            except Exception:
                pass
            if ready:
                break
            time.sleep(0.5)
        if not ready:
            raise SystemExit("ERROR: Ryu API did not become ready within 90 seconds")
        print("Ryu API ready. Starting the 38-host Mininet demo (sudo may ask once).", flush=True)

        if os.geteuid() != 0:
            subprocess.run(["sudo", "-v"], check=True)
            preserve = ("SECUREIOT_API_TOKEN,SECUREIOT_CONTROL_TOKEN,SECUREIOT_E2E_DEMO,"
                        "SECUREIOT_E2E_REPORT,SECUREIOT_NGROK_GET_URL,SECUREIOT_IOT_DB,"
                        "START_DEMO_SERVICES,START_IOT_SIMULATORS,IOT_POLLING_ENABLED,"
                        "SECUREIOT_SSH_USERNAME,SECUREIOT_SSH_PASSWORD")
            cmd = ["sudo", "--preserve-env=" + preserve, "python3", "mininet/Real_network_topology.py"]
        else:
            cmd = [sys.executable, "mininet/Real_network_topology.py"]
        mn_env = env.copy()
        result = subprocess.run(cmd, cwd=ROOT, env=mn_env)
        return result.returncode
    finally:
        terminate(ryu, "Ryu")
        terminate(mock, "AI mock")
        ryu_log.close()
        mock_log.close()


if __name__ == "__main__":
    sys.exit(main())
