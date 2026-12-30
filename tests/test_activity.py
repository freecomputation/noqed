import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from security_guardian import activity


class TestActivity(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.etc = self.root / "etc"
        self.etc.mkdir()
        self.home = self.root / "home/operator"
        self.home.mkdir(parents=True)
        user = patch.object(activity.pwd, "getpwuid",
                            return_value=SimpleNamespace(pw_dir="/home/operator"))
        user.start()
        self.addCleanup(user.stop)

    def monitor(self):
        watch = activity.Activity(self.root)
        watch.__enter__()
        self.addCleanup(watch.__exit__, None, None, None)
        if watch._fd < 0 or ("/etc", activity._ETC) not in watch._watches.values():
            self.skipTest("No inotify support for this test filesystem")
        return watch

    def test_disabled_falls_back_to_scheduled_scans(self):
        for failure in (ImportError(), OSError(), AttributeError()):
            with self.subTest(failure=failure), patch.object(activity, "_inotify", side_effect=failure):
                with activity.Activity(self.root) as watch:
                    with patch.object(activity.time, "sleep") as sleep:
                        self.assertFalse(watch.ready(0))
                        self.assertFalse(watch.ready(12.5))
                        sleep.assert_called_once_with(12.5)
                    self.assertEqual("unknown", watch.drain()[0].level)

    def test_nonblocking_cloexec_and_release(self):
        with activity.Activity(self.root) as watch:
            fd = watch._fd
            if fd < 0:
                self.skipTest("No inotify support")
            self.assertFalse(os.get_blocking(fd))
            self.assertFalse(os.get_inheritable(fd))
            self.assertFalse(watch.ready(0))
            self.assertEqual("info", watch.drain()[0].level)
        self.assertEqual(-1, watch._fd)
        with self.assertRaises(OSError):
            os.fstat(fd)

    def test_transient_change_survives_repeated_polls(self):
        watch = self.monitor()
        path = self.etc / "sudoers"
        path.write_text("never-copy-contents")
        path.unlink()
        self.assertTrue(watch.ready(0.1))
        self.assertTrue(watch.ready(0))
        summary, event = watch.drain()
        self.assertEqual("info", summary.level)
        self.assertEqual("review", event.level)
        self.assertIn("/etc/sudoers", event.evidence)
        self.assertIn("removed", event.evidence)
        self.assertNotIn("never-copy", str(event))
        self.assertFalse(watch.ready(0))
        self.assertEqual(1, len(watch.drain()))

    def test_repeated_same_path_changes_have_distinct_batches(self):
        watch = self.monitor()
        path = self.etc / "passwd"
        batches = []
        for _ in range(2):
            path.write_text("test")
            path.unlink()
            batches.append(watch.drain()[1])
        self.assertEqual(batches[0].evidence, batches[1].evidence)
        self.assertNotEqual(batches[0], batches[1])

    def test_noise_and_reads_do_not_wake_or_disclose_paths(self):
        (self.home / ".ssh").mkdir()
        (self.etc / "group").write_text("data")
        watch = self.monitor()
        (self.etc / "unrelated").touch()
        (self.home / "doc").touch()
        (self.home / ".ssh/private-key").touch()
        (self.etc / "group").read_text()
        self.assertFalse(watch.ready(0.01))
        self.assertEqual(1, len(watch.drain()))
        (self.home / ".ssh/authorized_keys").touch()
        self.assertTrue(watch.ready(0.1))
        event = watch.drain()[1]
        self.assertIn("~/.ssh/authorized_keys", event.evidence)
        self.assertNotIn("private-key", event.evidence)

    def test_new_and_recreated_directories_rejoin(self):
        watch = self.monitor()
        directory = self.etc / "sudoers.d"
        directory.mkdir()
        self.assertTrue(watch.ready(0.1))
        watch.drain()
        directory.rmdir()
        directory.mkdir()
        self.assertTrue(watch.ready(0.1))
        self.assertEqual("unknown", watch.drain()[0].level)
        (directory / "access").touch()
        self.assertTrue(watch.ready(0.1))
        summary, event = watch.drain()
        self.assertEqual("info", summary.level)
        self.assertIn("sudoers.d/access", event.evidence)

    def test_autostart_and_atomic_rename(self):
        startup = self.home / ".config/autostart"
        startup.mkdir(parents=True)
        watch = self.monitor()
        transient = self.root / "temp"
        transient.write_text("payload")
        transient.rename(startup / "entry.desktop")
        self.assertTrue(watch.ready(0.1))
        self.assertIn("~/.config/autostart/entry.desktop", watch.drain()[1].evidence)

    def test_symlinked_ancestors_are_never_followed(self):
        elsewhere = self.root / "other"
        (elsewhere / "autostart").mkdir(parents=True)
        (self.home / ".config").symlink_to(elsewhere)
        watch = self.monitor()
        (elsewhere / "autostart/hidden.desktop").touch()
        self.assertFalse(watch.ready(0))
        self.assertEqual("unknown", watch.drain()[0].level)

    def test_queue_overflow_or_invalid_buffers_trigger_recovery(self):
        watch = self.monitor()
        for data in (activity._HEADER.pack(-1, activity._OVERFLOW, 0, 0),
                     b"short", activity._HEADER.pack(0, activity._ATTRIB, 0, 64), b""):
            with self.subTest(payload=data), patch.object(
                    activity.os, "read", side_effect=[data, BlockingIOError()]):
                self.assertEqual("unknown", watch.drain()[0].level)
            (self.etc / "passwd").write_text("sample")
            self.assertTrue(watch.ready(0.1))
            self.assertEqual("info", watch.drain()[0].level)

    def test_read_budget_and_evidence_limits(self):
        watch = self.monitor()
        wd = next(iter(watch._watches))
        record = activity._HEADER.pack(wd, activity._ATTRIB, 0, 0)
        with patch.object(activity.os, "read", return_value=record) as read:
            summary, event = watch.drain()
            self.assertEqual(4, read.call_count)
            self.assertEqual("unknown", summary.level)
            self.assertEqual("review", event.level)
        folder = self.etc / "cron.d"
        folder.mkdir()
        watch.drain()
        for i in range(50):
            (folder / ("\x1b[2J\n" + "x" * 40 + str(i))).touch()
        change = watch.drain()[1]
        self.assertNotIn("\x1b", change.evidence)
        self.assertNotIn("\n", change.evidence)
        self.assertLessEqual(len(change.evidence), 1024)
        self.assertIn("sample", change.title)
