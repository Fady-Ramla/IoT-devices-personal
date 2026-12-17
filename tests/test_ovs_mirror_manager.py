"""Mock-only tests for OVS mirror management; never invokes a live OVS database."""
import importlib.util
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "manage_ovs_mirrors.py"
SPEC = importlib.util.spec_from_file_location("manage_ovs_mirrors", SCRIPT)
manager = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = manager
SPEC.loader.exec_module(manager)


def fake_runner(*, occupied_port=None, occupied_bridge=None, recorded=None):
    def run(args, **_kwargs):
        command = args[1:]
        if recorded is not None:
            recorded.append(command)
        if command[:1] == ["port-to-br"] and occupied_port == command[1]:
            return SimpleNamespace(returncode=0, stdout=occupied_bridge + "\n", stderr="")
        if command[:1] == ["port-to-br"]:
            return SimpleNamespace(returncode=1, stdout="", stderr="no such port")
        if command[:1] == ["get"] and occupied_port == command[2]:
            return SimpleNamespace(returncode=0, stdout='"true"\n', stderr="")
        return SimpleNamespace(returncode=0, stdout="", stderr="")
    return run


class OvsMirrorManagerTests(unittest.TestCase):
    def test_default_run_is_dry_and_plans_exactly_six_switches(self):
        runner = Mock()
        lines = []
        manager.apply_mirrors(runner=runner, output=lines.append)
        runner.assert_not_called()
        plan = "\n".join(lines)
        for switch in manager.SWITCHES:
            self.assertIn(f"{switch}: mirror ALL", plan)
            self.assertIn(f"sec-mir-{switch}-ovs", plan)

    @patch.object(manager.shutil, "which", return_value="/usr/bin/ovs-vsctl")
    def test_apply_preflights_all_six_and_creates_select_all_mirrors(self, _which):
        recorded = []
        runner = fake_runner(recorded=recorded)
        lines = []
        manager.apply_mirrors(apply=True, runner=runner, output=lines.append)
        # Six bridge checks, six absence checks, then six port+mirror transactions.
        self.assertEqual(len(lines), 6)
        self.assertTrue(all(line.startswith("Configured ") for line in lines))
        transactions = [command for command in recorded if "create" in command and "Mirror" in command]
        link_up = [command for command in recorded if command[:3] == ["link", "set", "dev"]]
        self.assertEqual(len(link_up), 6)
        self.assertEqual(len(transactions), 6)
        self.assertTrue(all("select_all=true" in command for command in transactions))
        self.assertTrue(all(any(name in command for name in manager.SWITCHES) for command in transactions))
        self.assertEqual(len(manager.mirrors()), 6)
        self.assertEqual([m.bridge for m in manager.mirrors()], list(manager.SWITCHES))

    @patch.object(manager.shutil, "which", return_value="/usr/bin/ovs-vsctl")
    def test_refuses_to_move_existing_interface_from_another_bridge(self, _which):
        runner = fake_runner(occupied_port="sec-mir-s1-ovs", occupied_bridge="other-br")
        with self.assertRaisesRegex(RuntimeError, "refusing to move"):
            manager.apply_mirrors(apply=True, runner=runner, output=lambda _: None)

    @patch.object(manager.shutil, "which", return_value="/usr/bin/ovs-vsctl")
    def test_refuses_to_reuse_unowned_existing_interface(self, _which):
        def runner(args, **_kwargs):
            command = args[1:]
            if command[:1] == ["port-to-br"] and command[1] == "sec-mir-s1-ovs":
                return SimpleNamespace(returncode=0, stdout="s1\n", stderr="")
            if command[:1] == ["get"] and command[1:3] == ["Port", "sec-mir-s1-ovs"]:
                return SimpleNamespace(returncode=0, stdout='"other"\n', stderr="")
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        with self.assertRaisesRegex(RuntimeError, "not marked as SecureIoT-managed"):
            manager.apply_mirrors(apply=True, runner=runner, output=lambda _: None)

    @patch.object(manager.shutil, "which", return_value="/usr/bin/ovs-vsctl")
    def test_refuses_to_replace_unowned_mirror_row(self, _which):
        def runner(args, **_kwargs):
            command = args[1:]
            if command[:1] == ["get"] and command[1:3] == ["Mirror", "name=secureiot-mirror-s1"]:
                return SimpleNamespace(returncode=0, stdout='"other"\n', stderr="")
            if command[:1] == ["port-to-br"]:
                return SimpleNamespace(returncode=1, stdout="", stderr="no such port")
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        with self.assertRaisesRegex(RuntimeError, "Mirror row .* refusing to replace"):
            manager.apply_mirrors(apply=True, runner=runner, output=lambda _: None)

    def test_remove_without_apply_is_dry_run(self):
        runner = Mock()
        lines = []
        manager.remove_mirrors(runner=runner, output=lines.append)
        runner.assert_not_called()
        self.assertEqual(sum("secureiot-mirror-s" in line for line in lines), 6)


if __name__ == "__main__":
    unittest.main()
