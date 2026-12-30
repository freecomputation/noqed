import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from security_guardian import activity, integrity, persistence


class PersistenceTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.state = self.root / "state"
        self.reference = self.state / "persistence/baseline.json"
        self.home = self.root / "home/operator"
        self.home.mkdir(parents=True)
        lookup = patch.object(persistence.pwd, "getpwuid",
                              return_value=SimpleNamespace(pw_dir="/home/operator"))
        self.user = lookup.start()
        self.addCleanup(lookup.stop)

    def write(self, relative, data="fixture-private"):
        base = self.home if relative.startswith("~/") else self.root
        path = base / (relative[2:] if relative.startswith("~/") else relative)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(data)
        path.chmod(0o644)
        return path

    def create(self, replace=False):
        return {f.code: f for f in persistence.create(self.state, root=self.root, replace=replace)}

    def check(self):
        return {f.code: f for f in persistence.check(self.state, root=self.root)}

    def test_prior_references_remain_independent(self):
        self.write("etc/passwd")
        integrity.create(self.state, root=self.root)
        old = self.state / "baseline.json"
        saved = old.read_bytes()
        self.assertEqual({"persistence.missing"}, set(self.check()))
        self.assertFalse(self.reference.parent.exists())
        self.assertIn("persistence.saved", self.create())
        self.assertEqual(0o700, stat.S_IMODE(self.reference.parent.stat().st_mode))
        self.assertEqual(0o600, stat.S_IMODE(self.reference.stat().st_mode))
        self.assertIn("persistence.match", self.check())
        self.write("~/.xsession")
        with self.assertRaises(ValueError):
            self.create()
        self.assertIn("persistence.added", self.check())
        self.create(replace=True)
        self.assertEqual(saved, old.read_bytes())
        self.assertIn("persistence.match", self.check())

    def test_system_launch_paths_added_changed_and_removed(self):
        x11 = self.write("etc/X11/Xsession")
        sudo = self.write("etc/sudo.conf")
        cron = self.write("etc/cron.allow")
        self.create()
        x11.write_text("modified")
        sudo.chmod(0o600)
        cron.unlink()
        for path in ("etc/X11/Xsession.d/95fixture", "etc/dpkg/dpkg.cfg.d/80fixture",
                     "etc/kernel/postinst.d/test", "etc/grub.d/90fixture",
                     "etc/lightdm/lightdm.conf.d/launch.conf",
                     "usr/share/dbus-1/system-services/local.service"):
            self.write(path)
        results = self.check()
        self.assertEqual("high", results["persistence.changed"].level)
        self.assertIn("mode 0644 -> 0600", results["persistence.changed"].evidence)
        self.assertIn("Xsession (content)", results["persistence.changed"].evidence)
        self.assertEqual("review", results["persistence.removed"].level)
        self.assertIn("/etc/cron.allow", results["persistence.removed"].evidence)
        evidence = results["persistence.added"].evidence
        for text in ("95fixture", "80fixture", "postinst.d/test", "grub.d/90fixture",
                     "launch.conf", "local.service"):
            self.assertIn(text, evidence)

    def test_user_shell_activation_and_unit_dropins(self):
        with patch.dict(os.environ, {"HOME": "/home/other"}):
            self.create()
            for relative in (".xsessionrc", ".zshenv", ".config/fish/conf.d/login.fish",
                             ".config/openbox/autostart", ".config/xfce4/xinitrc",
                             "GNUstep/Library/WindowMaker/autostart",
                             ".config/systemd/user.control/guest.service.d/override.conf",
                             ".local/share/dbus-1/services/session.service"):
                self.write("~/" + relative)
            self.write("home/other/.xsessionrc")
            result = self.check()["persistence.added"]
        self.assertEqual("high", result.level)
        for text in ("~/.xsessionrc", "~/.zshenv", "login.fish", "openbox/autostart",
                     "xfce4/xinitrc", "WindowMaker/autostart", "guest.service.d/override.conf",
                     "services/session.service"):
            self.assertIn(text, result.evidence)
        self.assertNotIn("/home", result.evidence)
        self.assertNotIn("fixture-private", result.evidence)
        self.create(replace=True)
        self.assertNotIn(b"fixture-private", self.reference.read_bytes())
        self.assertIn("persistence.match", self.check())

    def test_sessions_and_desktop_state_are_excluded(self):
        for relative in ("~/.xsession-errors", "~/.bash_history", "~/.config/fish/fish_variables",
                         "~/.local/share/applications/personal.desktop", "~/Desktop/report.pdf",
                         "~/.local/share/dbus-1/services/memo.txt", "~/.config/fish/conf.d/memo.txt",
                         "~/.config/xfce4/xfconf/desktop.xml", "usr/share/xsessions/icon.png",
                         "etc/X11/Xsession.d/temporary~", "etc/grub.d/.tmp",
                         "~/.profile", "~/.config/autostart/already-covered.desktop"):
            self.write(relative)
        with patch.object(integrity, "_digest", side_effect=AssertionError("unexpected file read")):
            self.create()
            self.assertIn("persistence.match", self.check())

    def test_permission_checks_run_without_a_reference(self):
        self.write("etc/cron.d/task").chmod(0o666)
        self.write("etc/sudoers.d/local").chmod(0o664)
        self.write("~/.config/autostart/personal.desktop").chmod(0o666)
        self.write("~/.zshenv").chmod(0o666)
        self.write("etc/apt/apt.conf.d/99task").chmod(0o666)
        rows = self.check()
        self.assertEqual("high", rows["persistence.permissions"].level)
        for text in ("cron.d/task", "sudoers.d/local", "personal.desktop", "~/.zshenv", "99task"):
            self.assertIn(text, rows["persistence.permissions"].evidence)
        self.assertIn("persistence.missing", rows)
        self.assertFalse(self.state.exists())

    def test_directory_write_access_is_flagged_independently(self):
        file = self.write("etc/X11/Xsession.d/test")
        self.create()
        file.parent.chmod(0o777)
        rows = self.check()
        self.assertIn("Xsession.d", rows["persistence.permissions"].evidence)
        self.assertIn("persistence.coverage", rows)
        self.assertNotIn("persistence.removed", rows)

    def test_symlinks_fifos_and_unavailable_paths(self):
        outside = self.write("outside/session.service")
        (self.home / ".local").symlink_to(self.root / "outside")
        (self.home / ".xsession").symlink_to(outside)
        os.mkfifo(self.home / ".zlogin")
        with patch.object(integrity, "_digest", side_effect=AssertionError("unexpected file read")):
            self.create()
            self.assertIn("persistence.coverage", self.check())
            self.assertNotIn(b"outside/session.service", self.reference.read_bytes())
            (self.home / ".xsession").unlink()
            (self.home / ".xsession").symlink_to(self.root / "elsewhere")
            self.assertIn("link target", self.check()["persistence.changed"].evidence)

    def test_cached_coverage_and_unreadable_reference_are_distinct(self):
        self.write("~/.xsession")
        self.write("etc/sudo.conf")
        self.create()
        with patch.object(integrity, "_digest", side_effect=PermissionError("denied")):
            self.assertEqual({"persistence.coverage"}, set(self.check()))
            self.create(replace=True)
        self.assertEqual({"persistence.coverage"}, set(self.check()))
        self.reference.chmod(0o644)
        self.assertEqual({"persistence.invalid"}, set(self.check()))

    def test_corrupt_reference_and_symlink_never_accepted(self):
        self.create()
        data = json.loads(self.reference.read_text())["snapshot"]
        data["entries"]["/unexpected"] = data["entries"]["/"]
        for bad in (b"{}", integrity._encode(data)):
            self.reference.write_bytes(bad)
            self.assertEqual({"persistence.invalid"}, set(self.check()))
        self.reference.unlink()
        target = self.write("outside")
        self.reference.symlink_to(target)
        with self.assertRaises(ValueError):
            self.create(replace=True)
        self.assertEqual("fixture-private", target.read_text())

    def test_limits_do_not_destroy_prior_reference(self):
        self.write("etc/X11/Xsession.d/task")
        self.create()
        saved = self.reference.read_bytes()
        for key in ("_MAX_NAMES", "_MAX_TOTAL", "_MAX_RECORDS"):
            with self.subTest(limit=key), patch.object(persistence, key, 0):
                with self.assertRaises(ValueError):
                    self.create(replace=True)
                self.assertIn("persistence.coverage", self.check())
                self.assertEqual(saved, self.reference.read_bytes())
        with patch.object(persistence, "_MAX_FILE", 1):
            self.assertEqual({"persistence.coverage"}, set(self.check()))

    def test_no_broad_or_duplicate_event_targets(self):
        paths = [(str(p), label, allowed) for p, label, allowed in persistence.watch_targets()]
        by_path = {p: allowed for p, _, allowed in paths}
        self.assertEqual(len(paths), len(by_path))
        for path in ("etc", "home/operator", "home/operator/.config", "home/operator/.local/share",
                     "home/operator/.config/autostart", "etc/systemd/system", "etc/sudoers.d"):
            self.assertNotIn(path, by_path)
        self.assertIn("Xsession", by_path["etc/X11"])
        self.assertIn("home/operator/.local/share/dbus-1/services", by_path)
        self.assertIn("sudo.conf", persistence.ETC_NAMES)
        self.assertIn("cron.allow", persistence.ETC_NAMES)
        overall = [str(path) for path, _, _ in activity._targets()]
        self.assertEqual(len(overall), len(set(overall)))

    def test_launch_events_wake_monitor_without_watching_entire_home(self):
        path = self.write("~/.local/share/dbus-1/services/example.service")
        self.write("etc/X11/Xsession")
        with activity.Activity(self.root) as source:
            if source._fd < 0 or not source._watches:
                self.skipTest("No inotify support on this test filesystem")
            self.write("~/unrelated")
            self.assertFalse(source.ready(0))
            path.unlink()
            self.write("etc/cron.allow")
            self.assertTrue(source.ready(0.1))
            event = source.drain()[1]
            self.assertIn("~/.local/share/dbus-1/services/example.service", event.evidence)
            self.assertIn("/etc/cron.allow", event.evidence)

    def test_invalid_user_home_and_escaped_names(self):
        self.create()
        self.write("etc/X11/Xsession.d/01bad\x1b[2J\n")
        self.user.return_value = SimpleNamespace(pw_dir="/home/../bad")
        rows = self.check()
        text = rows["persistence.added"].evidence
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\n", text)
        self.assertIn("persistence.coverage", rows)
