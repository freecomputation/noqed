"""Cross-check desktop indicators and privacy, using only synthetic processes and events."""
import io
import json
import os
import socket
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

from security_guardian import activity, apps, cli, confine, deploy, peripherals, persistence
from security_guardian.model import Finding


class DesktopTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.proc = self.root / "proc"
        self.proc.mkdir()
        (self.root / "etc").mkdir()

    def task(self, pid, name, label, seccomp="2"):
        path = self.proc / str(pid)
        (path / "attr/apparmor").mkdir(parents=True)
        (path / "comm").write_text(name + "\n")
        (path / "status").write_text(f"NoNewPrivs:\t1\nSeccomp:\t{seccomp}\n")
        (path / "cmdline").write_text("private-url")
        if label is not None:
            (path / "attr/apparmor/current").write_text(label)

    def test_name_hints_and_summary_only(self):
        self.task(12, "abrowser", "sensitive-label (enforce)")
        self.task(13, "firefox", "unconfined", "0")
        self.task(14, "thunderbird", "sensitive-label (complain)")
        self.task(15, "atril", None)
        self.task(16, "unknown", "unconfined", "0")
        rows = {r.code: r for r in apps.scan(self.root)}
        self.assertEqual(set(rows), {"apps.browsers", "apps.mail", "apps.documents"})
        self.assertEqual(rows["apps.browsers"].level, "review")
        self.assertIn("enforcing 1", rows["apps.browsers"].evidence)
        self.assertIn("Seccomp filters 1", rows["apps.browsers"].evidence)
        self.assertEqual(rows["apps.mail"].level, "review")
        self.assertIn("unconfirmed 1", rows["apps.documents"].evidence)
        for value in ("abrowser", "sensitive-label", "private-url"):
            self.assertNotIn(value, str(rows))

    def test_process_limits_and_empty_reports(self):
        self.assertEqual(apps.scan(self.root)[0].level, "info")
        self.task(1, "firefox", "unconfined")
        with patch.object(apps, "_MAX_MATCHES", 0):
            self.assertEqual(apps.scan(self.root)[0].level, "unknown")

    def test_invalid_event_sources_and_other_buses_are_ignored(self):
        valid = b"add@/devices/private\0ACTION=add\0SUBSYSTEM=usb\0DEVTYPE=usb_device\0"
        self.assertTrue(activity._usb_event(valid, (0, 1)))
        self.assertFalse(activity._usb_event(valid, (3, 1)))
        self.assertFalse(activity._usb_event(valid.replace(b"usb_device", b"disk"), (0, 1)))
        self.assertFalse(activity._usb_event(valid.replace(b"=usb\0", b"=usb2\0"), (0, 1)))
        self.assertFalse(activity._usb_event(valid.replace(b"ACTION=add", b"ACTION=other"), (0, 1)))

    def test_event_capture_is_bounded_and_contains_no_names(self):
        packet = b"SUBSYSTEM=usb\0ACTION=bind\0DEVTYPE=usb_interface\0SERIAL=private\0"
        with activity.Activity(self.root) as monitor:
            if monitor._fd < 0:
                self.skipTest("inotify unavailable")
            monitor._usb = Mock()
            event = (packet, [], 0, (0, 1))
            monitor._usb.recvmsg.side_effect = [event, (packet, [], 0, (3, 1)), BlockingIOError()]
            rows = {r.code: r for r in monitor.drain()}
            self.assertIn("1 device", rows["activity.usb"].evidence)
            self.assertNotIn("private", str(rows))
            monitor._usb.recvmsg.side_effect = [(packet, [], socket.MSG_TRUNC, (0, 1)), BlockingIOError()]
            self.assertEqual(monitor.drain()[0].level, "unknown")
            monitor._usb = Mock()
            monitor._usb.recvmsg.return_value = event
            self.assertEqual(monitor.drain()[0].level, "unknown")

    def test_separate_enrollment_never_replaces_references(self):
        def missing(code):
            return Finding(code, "Integrity", "unknown", "missing", "fixture", "review")
        with patch.object(deploy, "state_path", return_value=self.root), \
                patch.object(peripherals, "check", return_value=[]), \
                patch.object(peripherals, "create") as usb_create, \
                patch.object(persistence, "check", return_value=[missing("persistence.missing")]) as check, \
                patch.object(persistence, "create", return_value=[]) as save:
            deploy.prepare_extra()
            save.assert_called_once_with(self.root)
            check.return_value = []
            deploy.prepare_extra()
            check.return_value = [missing("persistence.invalid")]
            with self.assertRaises(ValueError):
                deploy.prepare_extra()
            save.assert_called_once()
            usb_create.assert_not_called()

    def test_preview_never_enrolls_or_launches(self):
        with patch.object(deploy, "enroll") as enroll, patch.object(confine, "launch") as launch, \
                redirect_stdout(io.StringIO()) as result:
            self.assertEqual(cli.main(["enroll", "--json"]), 0)
            self.assertEqual(json.loads(result.getvalue())["findings"][0]["code"], "service.preview")
            self.assertEqual(cli.main(["confine", "--", "/usr/bin/id", "--apply"]), 0)
            self.assertEqual(cli.main(["usb-guard"]), 0)
            enroll.assert_not_called()
            launch.assert_not_called()
            launch.return_value = 9
            self.assertEqual(cli.main(["confine", "--apply", "--input", "report", "--",
                                      "/usr/bin/wc", "-c", "/input"]), 9)
            launch.assert_called_once_with(["/usr/bin/wc", "-c", "/input"],
                                           network=False, input_file="report")
