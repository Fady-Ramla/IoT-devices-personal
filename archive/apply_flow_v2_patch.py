#!/usr/bin/env python3
"""Safely add run-scoped Flow v2 CSV collection to traffic_monitor_merged.py.

Run from the repository root. The script creates a backup and refuses to patch
if expected source anchors are missing or already modified.
"""
import csv
import json
import shutil
import sys
from pathlib import Path

TARGET = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("traffic_monitor_merged.py")
BACKUP = TARGET.with_name(TARGET.name + ".before_flow_v2_patch")

if not TARGET.is_file():
    raise SystemExit("ERROR: run from repo root or pass the path to traffic_monitor_merged.py")
if BACKUP.exists():
    raise SystemExit("ERROR: backup already exists: {}. Keep it; rename/remove it manually before retrying.".format(BACKUP))

text = TARGET.read_text(encoding="utf-8")
original = text


def replace_once(old, new, description):
    global text
    count = text.count(old)
    if count != 1:
        raise SystemExit("ERROR: expected one occurrence of {}; found {}. No source file changed.".format(description, count))
    text = text.replace(old, new, 1)


replace_once(
    'PACKET_CSV = "packet_features.csv"\nFLOW_CSV = "traffic_features.csv"\n',
    '''PACKET_CSV = "packet_features.csv"\n# Flow v2 is deliberately separate; the legacy traffic_features.csv is untouched.\nFLOW_CSV = "flow_features_v2.csv"\nRUN_METADATA_JSONL = "flow_run_metadata.jsonl"\nFLOW_V2_COLUMNS = [\n    "timestamp", "run_id", "label", "flow_id", "switch_dpid",\n    "src_ip", "dst_ip", "src_port", "dst_port", "protocol",\n    "priority", "sample_duration_sec", "packet_delta", "byte_delta",\n    "packet_rate", "byte_rate", "avg_packet_size", "duration_sec",\n]\nRUN_LABELS = {"normal", "malicious_post", "port_scan", "syn_flood"}\n''',
    "Flow CSV constants",
)

replace_once(
    '        self.control_token = os.environ.get("SECUREIOT_CONTROL_TOKEN", "")\n',
    '''        self.control_token = os.environ.get("SECUREIOT_CONTROL_TOKEN", "")\n\n        # Run-scoped dataset collection state.\n        self.dataset_run_lock = threading.Lock()\n        self.active_dataset_run = None\n        self.seen_dataset_run_ids = self._load_seen_dataset_run_ids()\n''',
    "controller token initialization",
)

replace_once(
    '    # CSV INITIALIZATION\n    # =========================================================\n\n    def _initialize_csv_files(self):\n',
    '''    # DATASET RUN CONTROL\n    # =========================================================\n\n    def _load_seen_dataset_run_ids(self):\n        seen = set()\n        if not os.path.exists(RUN_METADATA_JSONL):\n            return seen\n        with open(RUN_METADATA_JSONL, "r", encoding="utf-8") as handle:\n            for line in handle:\n                try:\n                    event = json.loads(line)\n                except ValueError:\n                    continue\n                if event.get("event") == "start" and event.get("run_id"):\n                    seen.add(str(event["run_id"]))\n        return seen\n\n    def _append_dataset_metadata_event(self, event):\n        with open(RUN_METADATA_JSONL, "a", encoding="utf-8") as handle:\n            handle.write(json.dumps(event, sort_keys=True) + "\\n")\n            handle.flush()\n\n    def start_dataset_run(self, payload):\n        if not isinstance(payload, dict):\n            return {"success": False, "message": "JSON object required"}\n        run_id = str(payload.get("run_id", "")).strip()\n        label = str(payload.get("label", "")).strip().lower()\n        metadata = payload.get("metadata", {})\n        if not run_id or len(run_id) > 120:\n            return {"success": False, "message": "run_id is required (max 120 characters)"}\n        if label not in RUN_LABELS:\n            return {"success": False, "message": "label must be one of: " + ", ".join(sorted(RUN_LABELS))}\n        if not isinstance(metadata, dict):\n            return {"success": False, "message": "metadata must be a JSON object"}\n\n        with self.dataset_run_lock:\n            if self.active_dataset_run is not None:\n                return {"success": False, "message": "another dataset run is already active", "active_run_id": self.active_dataset_run["run_id"]}\n            if run_id in self.seen_dataset_run_ids:\n                return {"success": False, "message": "run_id has already been used", "run_id": run_id}\n            started_at = time.time()\n            active = {"run_id": run_id, "label": label, "started_at": started_at}\n            event = {\n                "event": "start", "run_id": run_id, "label": label,\n                "started_at": started_at, "started_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(started_at)),\n                "status": "running", "metadata": metadata,\n            }\n            self._append_dataset_metadata_event(event)\n            self.active_dataset_run = active\n            self.seen_dataset_run_ids.add(run_id)\n        self.logger.info("Dataset run STARTED: %s label=%s", run_id, label)\n        return {"success": True, "status": "started", "run_id": run_id, "label": label}\n\n    def stop_dataset_run(self, payload):\n        if not isinstance(payload, dict):\n            return {"success": False, "message": "JSON object required"}\n        run_id = str(payload.get("run_id", "")).strip()\n        status = str(payload.get("status", "completed")).strip().lower()\n        if status not in ("completed", "failed", "aborted"):\n            return {"success": False, "message": "status must be completed, failed, or aborted"}\n        with self.dataset_run_lock:\n            active = self.active_dataset_run\n            if active is None:\n                return {"success": False, "message": "no dataset run is active"}\n            if run_id != active["run_id"]:\n                return {"success": False, "message": "run_id does not match active run", "active_run_id": active["run_id"]}\n            stopped_at = time.time()\n            self._append_dataset_metadata_event({\n                "event": "stop", "run_id": run_id, "label": active["label"],\n                "started_at": active["started_at"], "stopped_at": stopped_at,\n                "stopped_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(stopped_at)),\n                "status": status, "metadata": payload.get("metadata", {}),\n            })\n            self.active_dataset_run = None\n        self.logger.info("Dataset run STOPPED: %s status=%s", run_id, status)\n        return {"success": True, "status": "stopped", "run_id": run_id, "run_status": status}\n\n    # =========================================================\n    # CSV INITIALIZATION\n    # =========================================================\n\n    def _initialize_csv_files(self):\n''',
    "CSV initialization anchor and run control methods",
)

# Add authenticated start/stop routes immediately before existing link-action helper.
route_anchor = '    def _link_action(self, req, action):\n'
route_insert = '''    def _dataset_run_authorization_error(self, req):\n        expected = self.monitor.control_token\n        supplied = req.headers.get("X-SecureIoT-Token", "")\n        if not expected:\n            return Response(status=503, content_type="application/json", charset="utf-8",\n                            body=json.dumps({"success": False, "status": "unavailable",\n                                             "message": "Zero Trust control token is not configured"}).encode("utf-8"))\n        if not supplied or not hmac.compare_digest(supplied, expected):\n            return Response(status=401, content_type="application/json", charset="utf-8",\n                            body=json.dumps({"success": False, "status": "unauthorized",\n                                             "message": "Valid Zero Trust control token required"}).encode("utf-8"))\n        return None\n\n    @route("dataset_run_start", "/dataset/run/start", methods=["POST"])\n    def dataset_run_start(self, req, **kwargs):\n        auth_error = self._dataset_run_authorization_error(req)\n        if auth_error is not None:\n            return auth_error\n        try:\n            payload = json.loads(req.body.decode("utf-8"))\n        except (TypeError, ValueError, json.JSONDecodeError) as exc:\n            return Response(status=400, content_type="application/json", charset="utf-8",\n                            body=json.dumps({"success": False, "message": "Invalid JSON", "details": str(exc)}).encode("utf-8"))\n        result = self.monitor.start_dataset_run(payload)\n        return Response(status=200 if result.get("success") else 400, content_type="application/json", charset="utf-8",\n                        body=json.dumps(result).encode("utf-8"))\n\n    @route("dataset_run_stop", "/dataset/run/stop", methods=["POST"])\n    def dataset_run_stop(self, req, **kwargs):\n        auth_error = self._dataset_run_authorization_error(req)\n        if auth_error is not None:\n            return auth_error\n        try:\n            payload = json.loads(req.body.decode("utf-8"))\n        except (TypeError, ValueError, json.JSONDecodeError) as exc:\n            return Response(status=400, content_type="application/json", charset="utf-8",\n                            body=json.dumps({"success": False, "message": "Invalid JSON", "details": str(exc)}).encode("utf-8"))\n        result = self.monitor.stop_dataset_run(payload)\n        return Response(status=200 if result.get("success") else 400, content_type="application/json", charset="utf-8",\n                        body=json.dumps(result).encode("utf-8"))\n\n'''
replace_once(route_anchor, route_insert + route_anchor, "REST link-action insertion anchor")

# Validate existing v2 header before opening it in append mode.
replace_once(
    '''        flow_exists = os.path.exists(\n            FLOW_CSV\n        )\n\n        self.packet_file = open(\n''',
    '''        flow_exists = os.path.exists(\n            FLOW_CSV\n        )\n\n        if flow_exists and os.path.getsize(FLOW_CSV) > 0:\n            with open(FLOW_CSV, "r", newline="", encoding="utf-8") as existing_flow:\n                existing_header = next(csv.reader(existing_flow), [])\n            if existing_header != FLOW_V2_COLUMNS:\n                raise RuntimeError(\n                    "Existing flow_features_v2.csv has an unexpected header; "\n                    "refusing to append mixed schemas."\n                )\n\n        self.packet_file = open(\n''',
    "Flow CSV header validation insertion",
)

replace_once(
    '''            self.flow_writer.writerow([\n                "timestamp",\n                "switch_dpid",\n                "src_ip",\n                "dst_ip",\n                "src_port",\n                "dst_port",\n                "protocol",\n                "priority",\n                "packet_count",\n                "byte_count",\n                "packet_rate",\n                "byte_rate",\n                "duration_sec"\n            ])\n''',
    '''            self.flow_writer.writerow(FLOW_V2_COLUMNS)\n''',
    "Flow CSV header row",
)

replace_once(
    '''            self._write_flow_feature([\n                now,\n                dpid,\n                src_ip,\n                dst_ip,\n                src_port,\n                dst_port,\n                protocol,\n                stat.priority,\n                packet_count,\n                byte_count,\n                packet_rate,\n                byte_rate,\n                duration_sec\n            ])\n''',
    '''            with self.dataset_run_lock:\n                active_run = (\n                    dict(self.active_dataset_run)\n                    if self.active_dataset_run is not None\n                    else None\n                )\n\n            # A sample row represents only new traffic since the prior poll.\n            # Skip idle observations to avoid repetitive zero-traffic rows.\n            if (active_run is not None and previous_time >= active_run["started_at"]
                    and (packet_delta > 0 or byte_delta > 0)):\n                flow_id = json.dumps(\n                    [dpid, stat.priority, src_ip, dst_ip, protocol, src_port, dst_port],\n                    separators=(",", ":"),\n                )\n                avg_packet_size = (\n                    byte_delta / float(packet_delta)\n                    if packet_delta > 0\n                    else 0.0\n                )\n                self._write_flow_feature([\n                    now,\n                    active_run["run_id"],\n                    active_run["label"],\n                    flow_id,\n                    dpid,\n                    src_ip,\n                    dst_ip,\n                    src_port,\n                    dst_port,\n                    protocol,\n                    stat.priority,\n                    time_delta,\n                    packet_delta,\n                    byte_delta,\n                    packet_rate,\n                    byte_rate,\n                    avg_packet_size,\n                    duration_sec\n                ])\n''',
    "Flow feature writer row",
)

if text == original:
    raise SystemExit("ERROR: no changes were generated")

shutil.copy2(TARGET, BACKUP)
TARGET.write_text(text, encoding="utf-8")
print("Patched: {}".format(TARGET))
print("Backup:  {}".format(BACKUP))
print("New flow file: flow_features_v2.csv")
print("Run metadata log: flow_run_metadata.jsonl")
print("New REST endpoints: POST /dataset/run/start and POST /dataset/run/stop")
