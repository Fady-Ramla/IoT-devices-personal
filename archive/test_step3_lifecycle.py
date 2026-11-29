#!/usr/bin/env python3
"""Offline lifecycle smoke test for Step 3; uses only a temporary manifest/files."""
import csv
import json
import tempfile
from pathlib import Path

import attack_manager as am

RUN_ID = "123e4567-e89b-12d3-a456-426614174000"


class Host:
    name = "h5"

    @staticmethod
    def IP():
        return "10.10.10.5"


class Controller:
    def __init__(self, active_path):
        self.active_path = active_path
        self.calls = []

    @staticmethod
    def ack(run_id, generation, state):
        return {"success": True, "run_id": run_id,
                "generation": generation, "state": state}

    def start(self, run_id, generation):
        self.calls.append("start")
        data = json.loads(self.active_path.read_text(encoding="utf-8"))
        assert data["run_id"] == run_id
        assert data["generation"] == generation
        assert data["status"] == "active"
        return self.ack(run_id, generation, "active")

    def stop(self, run_id, generation):
        self.calls.append("stop")
        return self.ack(run_id, generation, "draining")

    def wait_drained(self, run_id, generation):
        self.calls.append("drained")
        return self.ack(run_id, generation, "drained")


def main():
    with tempfile.TemporaryDirectory(prefix="step3_lifecycle_") as temp:
        root = Path(temp)
        active_path = root / "active_run.json"
        manifest_path = root / "run_manifest.csv"
        controller = Controller(active_path)
        old_run_id = am.get_run_id
        old_active = am.ACTIVE_RUN_FILE
        am.get_run_id = lambda: RUN_ID
        am.ACTIVE_RUN_FILE = active_path
        try:
            result = am.run_experiment(
                Host(), "true", run_type="normal", target_host="h11",
                target_ip="10.10.20.100", service_name="load_balancer",
                protocol="TCP", dst_port="5000", rate_value=1,
                duration_sec=5, experiment_category="normal_baseline",
                accepted_returncodes=(0,), controller=controller,
                manifest_path=manifest_path,
                executor=lambda host, command, run_id, generation, duration: (0, "ok"),
            )
        finally:
            am.get_run_id = old_run_id
            am.ACTIVE_RUN_FILE = old_active

        active = json.loads(active_path.read_text(encoding="utf-8"))
        assert active["run_id"] == RUN_ID
        assert active["generation"] == 1
        assert active["status"] == "inactive"
        assert controller.calls == ["start", "stop", "drained"]
        with manifest_path.open(newline="", encoding="utf-8") as handle:
            rows = list(csv.DictReader(handle))
        assert len(rows) == 1
        assert rows[0]["run_id"] == RUN_ID
        assert rows[0]["generation"] == "1"
        assert rows[0]["status"] == "completed"
        assert result["run_id"] == RUN_ID
        print("PASS: same UUID/generation in manifest and active_run.json")
        print("PASS: active_run is active before Ryu start and inactive after drain")
        print("PASS: manifest lifecycle completed using a temporary directory only")


if __name__ == "__main__":
    main()
