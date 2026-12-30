"""Test the installer and recurring, read-only inventories with fixture state."""
import io
import json
import os
import tempfile
import unittest
from contextlib import ExitStack, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from security_guardian import activity, boot, cli, deploy, privilege
from security_guardian.model import Finding


def finding(code, level):
    return Finding(code, "Integrity", level, "local summary", "private evidence", "private advice")


class EnrollmentTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.work = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.state = self.work / "state"
        self.state.mkdir(mode=0o700)
        stack.enter_context(patch.object(deploy, "prepare_extra", return_value=[]))
        self.empty = stack.enter_context(patch.object(deploy, "prepare_reference", return_value=[]))
        for module in (cli, deploy):
            stack.enter_context(patch.object(module, "state_path", return_value=self.state))
        self.privilege = stack.enter_context(patch.object(privilege, "check", return_value=[]))
        self.startup = stack.enter_context(patch.object(boot, "check", return_value=[]))
        self.create = stack.enter_context(patch.object(boot, "create", return_value=[]))
        self.run = stack.enter_context(patch.object(deploy, "run", return_value=""))

    def invoke(self, *args):
        out = io.StringIO()
        with redirect_stdout(out):
            rc = cli.main(args)
        return rc, out.getvalue()

    def test_boot_json_and_replace_require_explicit_commands(self):
        self.startup.return_value = [finding("boot.changed", "high")]
        status, report = self.invoke("boot", "check", "--strict", "--json")
        self.assertEqual(status, 1)
        self.assertEqual(json.loads(report)["findings"][0]["code"], "boot.changed")
        self.startup.assert_called_once_with(self.state)
        self.create.assert_not_called()
        self.invoke("boot", "init")
        self.create.assert_called_once_with(self.state, replace=False)
        self.invoke("boot", "init", "--replace")
        self.create.assert_called_with(self.state, replace=True)

    def test_only_explicit_setup_creates_a_missing_boot_reference(self):
        self.startup.return_value = [finding("boot.missing", "unknown")]
        self.assertEqual(self.invoke("maintenance", "privilege")[0], 3)
        self.create.assert_not_called()
        deploy._bootstrap(None)
        self.create.assert_called_once_with(self.state)
        self.startup.return_value = [finding("boot.changed", "high")]
        self.assertEqual(deploy._bootstrap(None)[0].level, "high")
        self.startup.return_value = [finding("boot.invalid", "unknown")]
        with self.assertRaisesRegex(ValueError, "boot reference"):
            deploy._bootstrap(None)
        self.create.assert_called_once_with(self.state)

    def test_home_reference_failure_explains_recovery(self):
        self.run.side_effect = OSError("setpriv failed")
        with self.assertRaisesRegex(OSError, "Desktop enrollment failed"):
            deploy._bootstrap(os.geteuid() or 1)

    def test_daily_checks_keep_severity_and_protect_private_data(self):
        for level, code in (("high", 1), ("review", 3), ("unknown", 3), ("ok", 0)):
            self.startup.return_value = [finding("boot.test", level)]
            status, out = self.invoke("maintenance", "privilege")
            self.assertEqual(status, code)
            self.assertNotIn("private", out)
        self.privilege.return_value = [finding("privilege.test", "high")]
        self.startup.return_value = [finding("boot.test", "unknown")]
        self.assertEqual(self.invoke("maintenance", "privilege")[0], 1)
        self.create.assert_not_called()

    def test_crashes_cannot_be_mistaken_for_noncritical_reviews(self):
        name = "security-guardian-privilege.service"
        info = dict(ActiveState="failed", Result="exit-code", ExecMainCode="1", ExecMainStatus="3")
        self.assertEqual(deploy._maintenance_result(name, info)[0].level, "review")
        for change in (dict(Result="signal", ExecMainCode="2"),
                       dict(Result="timeout"), dict(ExecMainStatus="1"),
                       dict(ExecMainStatus="2"), dict(ExecMainStatus="")):
            self.assertEqual(deploy._maintenance_result(name, {**info, **change})[0].level, "high")
        self.assertEqual(deploy._maintenance_result(name, dict(ActiveState="inactive")), [])

    def test_boot_directory_event_requests_review_without_hashing_files(self):
        (self.work / "etc").mkdir()
        folder = self.work / "boot/grub"
        folder.mkdir(parents=True)
        with patch.object(activity.os, "geteuid", return_value=0), activity.Activity(self.work) as events:
            if events._fd < 0:
                self.skipTest("inotify unavailable")
            (folder / "grub.cfg").write_text("private boot settings")
            self.assertTrue(events.ready(0.1))
            rows = events.drain()
            self.assertIn("activity.boot", [r.code for r in rows])
            self.assertNotIn("private boot settings", str(rows))
        self.startup.assert_not_called()
        self.create.assert_not_called()
