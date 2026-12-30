import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from security_guardian import cli, persist, privilege
from security_guardian.alerts import Desktop
from security_guardian.engine import Report
from security_guardian.model import Finding
from security_guardian.triage import prioritize

ROW = Finding("integrity.changed", "Integrity", "high", "Drift", "/private/file", "Check files")
GAP = Finding("integrity.missing", "Integrity", "unknown", "No reference", "Missing", "Review")


def sample(*rows):
    return Report("2026-01-01T12:00:00+00:00", 20, "user", list(rows))


class WorkflowTests(unittest.TestCase):
    def call(self, *args):
        with redirect_stdout(io.StringIO()) as stdout, redirect_stderr(io.StringIO()):
            code = cli.main([*args, "--json"])
        return code, json.loads(stdout.getvalue())["findings"]

    def test_high_priority_prevents_prompt_to_accept_a_baseline(self):
        result = prioritize([replace(ROW, code="host.uid0"), GAP])
        self.assertEqual(result[0].code, "plan.urgent")
        self.assertNotIn("plan.reference", [f.code for f in result])
        self.assertEqual(prioritize([GAP])[0].code, "plan.reference")

    def test_case_specific_plan_and_offline_maintenance(self):
        with patch.object(cli.Monitor, "collect", return_value=sample(
                replace(ROW, code="net.binds", level="review"), GAP)):
            code, rows = self.call("plan")
        self.assertEqual(code, 0)
        self.assertEqual([r["code"] for r in rows], ["plan.exposure", "plan.reference"])
        self.assertEqual(prioritize([replace(ROW, level="ok")])[0].code, "plan.maintenance")

    def test_explicit_deep_check_is_not_part_of_scan(self):
        with patch("security_guardian.packages.verify", return_value=[GAP]) as verify:
            self.call("scan")
            verify.assert_not_called()
            self.assertEqual(self.call("verify", "--strict")[0], 1)
            verify.assert_called_once_with()

    def test_inventory_commands_are_isolated(self):
        with patch.object(cli, "state_path", return_value=Path("/state")), \
                patch.object(privilege, "create", return_value=[]) as create, \
                patch.object(privilege, "check", return_value=[GAP]) as check:
            self.assertEqual(self.call("privilege", "check", "--strict")[0], 1)
            check.assert_called_once_with(Path("/state"))
            create.assert_not_called()
            self.call("privilege", "init")
            create.assert_called_once_with(Path("/state"), replace=False)
            self.call("privilege", "init", "--replace")
            create.assert_called_with(Path("/state"), replace=True)

    def test_persistence_has_distinct_mutually_exclusive_controls(self):
        with patch.object(persist, "preview", return_value=[]) as preview, \
                patch.object(persist, "install", return_value=[]) as install, \
                patch.object(persist, "remove", return_value=[]) as remove:
            self.call("persist")
            preview.assert_called_once_with()
            install.assert_not_called()
            remove.assert_not_called()
            self.call("persist", "--apply")
            self.call("persist", "--remove")
            with self.assertRaises(SystemExit):
                self.call("persist", "--apply", "--remove")
            install.assert_called_once_with()
            remove.assert_called_once_with()


class NotificationTests(unittest.TestCase):
    @patch("os.geteuid", return_value=0)
    def test_no_root_session(self, uid):
        with self.assertRaises(ValueError):
            Desktop()

    @patch("os.geteuid", return_value=1000)
    @patch("security_guardian.alerts.subprocess.run")
    @patch("security_guardian.alerts.time.monotonic")
    def test_local_fixed_message_and_rate_limit(self, clock, run, uid):
        clock.side_effect = [0, 1, 2, 3, 305, 700]
        app = Desktop()
        initial = sample(ROW)
        changed = sample(replace(ROW, evidence="another secret"))
        app.update(None, sample(GAP))
        run.assert_not_called()
        app.update(None, initial)
        app.update(initial, initial)
        app.update(initial, changed)
        self.assertEqual(run.call_count, 1)
        app.update(changed, changed)
        app.update(changed, sample(GAP))
        self.assertEqual(run.call_count, 2)
        self.assertNotIn(ROW.evidence, str(run.call_args_list))
        self.assertNotIn("another secret", str(run.call_args_list))
        env = run.call_args.kwargs["env"]
        self.assertEqual(env["DBUS_SESSION_BUS_ADDRESS"], "unix:path=/run/user/1000/bus")

    @patch("os.geteuid", return_value=1000)
    @patch("security_guardian.alerts.subprocess.run", side_effect=FileNotFoundError)
    def test_missing_notifier_does_not_stop_monitoring(self, run, uid):
        with redirect_stderr(io.StringIO()) as errors:
            app = Desktop()
            app.update(None, sample(ROW))
        self.assertIn("Monitoring continues", errors.getvalue())
