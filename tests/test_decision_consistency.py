import ast
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / "runtime_network_api.py"
SHADOW = ROOT / "shadow_api_client.py"


class DecisionConsistencyContractTests(unittest.TestCase):
    """Ensure one Shadow decision stays visible across API consumers."""

    @classmethod
    def setUpClass(cls):
        cls.runtime_text = RUNTIME.read_text(encoding="utf-8")
        cls.runtime_tree = ast.parse(cls.runtime_text)
        cls.shadow_text = SHADOW.read_text(encoding="utf-8")

    @classmethod
    def method_source(cls, name):
        for node in ast.walk(cls.runtime_tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
                return ast.get_source_segment(cls.runtime_text, node)
        raise AssertionError(f"missing method {name}")

    def test_shadow_enforcement_preserves_request_identity(self):
        self.assertIn('"request_id": metadata.get("observation_id")', self.shadow_text)
        self.assertIn('"decision": result.get("decision")', self.shadow_text)

    def test_dashboard_uses_action_history_identity(self):
        source = self.method_source("_firewall_action_events")
        self.assertIn("action_history", source)
        self.assertIn('event.setdefault("request_id", request_id)', source)
        self.assertIn('event["blocked"] = action in', source)

    def test_dashboard_endpoints_share_firewall_event_builder(self):
        self.assertIn("_firewall_events", self.method_source("firewall_events"))
        self.assertIn("_firewall_events", self.method_source("firewall_status"))

    def test_web_track_consumes_the_same_security_action_stream(self):
        source = self.method_source("network_events")
        self.assertIn(
            "_firewall_action_events",
            source,
            "Web Track /network/events must include Shadow action_history events",
        )


if __name__ == "__main__":
    unittest.main()
