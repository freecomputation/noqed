import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from security_guardian import integrity


class BaselineTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.state = self.root / "private" / "security-guardian"
        self.file = self.state / "baseline.json"
        self.passwd = self.write("etc/passwd", "never-display-this")
        user = patch.object(integrity.pwd, "getpwuid",
                            return_value=SimpleNamespace(pw_dir="/home/operator"))
        user.start()
        self.addCleanup(user.stop)

    def write(self, path, content="data"):
        file = self.root / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(content)
        return file

    def create(self, replace=False):
        return integrity.create(self.state, root=self.root, replace=replace)

    def results(self):
        return {f.code: f for f in integrity.check(self.state, root=self.root)}

    def test_first_run_and_matching_reference(self):
        self.assertEqual("unknown", self.results()["integrity.missing"].level)
        self.assertFalse(self.state.exists())
        init = self.create()
        self.assertEqual(0o700, stat.S_IMODE(self.state.stat().st_mode))
        self.assertEqual(0o600, stat.S_IMODE(self.file.stat().st_mode))
        self.assertNotIn("never-display-this", self.file.read_text() + str(init))
        self.assertEqual("ok", self.results()["integrity.match"].level)

    def test_same_length_modification_cannot_be_silently_accepted(self):
        self.create()
        saved = self.file.read_bytes()
        self.passwd.write_text("never-display-that")
        with self.assertRaises(ValueError):
            self.create()
        result = self.results()["integrity.changed"]
        self.assertEqual("high", result.level)
        self.assertIn("/etc/passwd", result.evidence)
        self.assertIn("content", result.evidence)
        self.assertNotIn("never-display", str(result))
        self.assertEqual(saved, self.file.read_bytes())
        self.create(replace=True)
        self.assertIn("integrity.match", self.results())
        self.assertEqual([self.file], list(self.state.iterdir()))

    def test_atomic_failure_keeps_old_reference_and_cleans_temp(self):
        self.create()
        saved = self.file.read_bytes()
        self.passwd.write_text("new")
        with patch.object(integrity.os, "replace", side_effect=OSError("disk failure")):
            with self.assertRaises(OSError):
                self.create(replace=True)
        self.assertEqual(saved, self.file.read_bytes())
        self.assertEqual([self.file], list(self.state.iterdir()))

    def test_metadata_additions_and_removals(self):
        drop = self.write("etc/systemd/system/service.d/override.conf")
        self.passwd.chmod(0o644)
        self.create()
        drop.unlink()
        self.passwd.chmod(0o666)
        self.write("etc/cron.d/new")
        results = self.results()
        self.assertIn("/etc/passwd", results["integrity.changed"].evidence)
        self.assertIn("mode 0644 -> 0666", results["integrity.changed"].evidence)
        self.assertIn("override.conf", results["integrity.removed"].evidence)
        self.assertIn("cron.d/new", results["integrity.added"].evidence)

    def test_user_scope_is_the_local_account_without_home_override(self):
        key = self.write("home/operator/.ssh/authorized_keys")
        other = self.write("home/other/.ssh/authorized_keys")
        with patch.dict(os.environ, {"HOME": "/home/other"}):
            self.create()
            key.write_text("different")
            other.write_text("different")
            self.write("home/operator/.config/autostart/entry.desktop")
            self.write("home/operator/.config/systemd/user/sample.service")
            results = self.results()
        self.assertEqual("high", results["integrity.changed"].level)
        self.assertIn("operator/.ssh/authorized_keys", results["integrity.changed"].evidence)
        self.assertNotIn("other/", str(results))
        self.assertIn("entry.desktop", results["integrity.added"].evidence)
        self.assertIn("sample.service", results["integrity.added"].evidence)

    def test_link_target_is_fingerprinted_without_traversal(self):
        target = self.write("elsewhere/secret")
        link = self.write("etc/systemd/system/unit")
        link.unlink()
        link.symlink_to(target)
        self.create()
        target.write_text("changed")
        self.assertIn("integrity.match", self.results())
        self.assertNotIn("elsewhere", self.file.read_text())
        link.unlink()
        link.symlink_to(self.root / "something-else")
        self.assertIn("link target", self.results()["integrity.changed"].evidence)

    def test_symlinked_intermediate_directory_and_fifo_are_gaps(self):
        outside = self.write("outside/authorized_keys")
        home = self.root / "home" / "operator"
        home.mkdir(parents=True)
        (home / ".ssh").symlink_to(outside.parent)
        os.mkfifo(self.root / "etc" / "group")
        self.assertIn("integrity.coverage", {r.code for r in self.create()})
        results = self.results()
        self.assertEqual({"integrity.coverage"}, set(results))
        self.assertIn("special file", str(results))
        self.assertIn("authorized_keys", str(results))
        entries = json.loads(self.file.read_text())["snapshot"]["entries"]
        self.assertNotIn("/home/operator/.ssh/authorized_keys", entries)

    def test_permission_gaps_are_never_reported_as_removed(self):
        self.create()
        with patch.object(integrity, "_digest", side_effect=PermissionError("denied")):
            self.assertEqual({"integrity.coverage"}, set(self.results()))

    def test_read_race_is_unknown_not_removed(self):
        self.create()
        with patch.object(integrity, "_digest", side_effect=FileNotFoundError()):
            self.assertEqual({"integrity.coverage"}, set(self.results()))

    def test_large_or_deep_directory_is_a_coverage_gap(self):
        self.write("etc/cron.d/" + "a/" * 10 + "deep")
        self.create()
        self.assertEqual({"integrity.coverage"}, set(self.results()))
        self.assertIn("path limit", self.results()["integrity.coverage"].evidence)

    def test_unknown_user_is_a_gap(self):
        with patch.object(integrity.pwd, "getpwuid", side_effect=KeyError):
            self.create()
            self.assertIn("home directory", self.results()["integrity.coverage"].evidence)

    def test_incomplete_baseline_cannot_later_claim_clean(self):
        self.write("etc/shadow", "long" * 32)
        with patch.object(integrity, "_MAX_FILE", 64):
            self.create()
        self.assertEqual({"integrity.coverage"}, set(self.results()))

    def test_limits_prevent_saving_truncated_snapshot(self):
        self.create()
        saved = self.file.read_bytes()
        for cap in ("_MAX_TOTAL", "_MAX_ENTRIES", "_MAX_STATE"):
            with self.subTest(cap=cap), patch.object(integrity, cap, 1):
                with self.assertRaises(ValueError):
                    self.create(replace=True)
        self.assertEqual(saved, self.file.read_bytes())

    def test_empty_snapshot_refused(self):
        self.passwd.unlink()
        with self.assertRaises(ValueError):
            self.create()
        self.assertFalse(self.state.exists())

    def test_private_file_and_directory_required(self):
        self.create()
        self.file.chmod(0o644)
        self.assertIn("integrity.invalid", self.results())
        self.file.chmod(0o600)
        self.state.chmod(0o755)
        self.assertIn("integrity.invalid", self.results())
        self.state.chmod(0o700)
        os.link(self.file, self.root / "other")
        self.assertIn("integrity.invalid", self.results())
        with self.assertRaises(ValueError):
            self.create(replace=True)

    def test_unsafe_parent_and_symlinked_parent_refused(self):
        self.state.parent.mkdir(mode=0o700)
        self.state.parent.chmod(0o777)
        with self.assertRaises(ValueError):
            self.create()
        self.state.parent.rmdir()
        self.state.parent.symlink_to(self.root / "etc")
        with self.assertRaises(OSError):
            self.create()
        self.assertIn("integrity.invalid", self.results())
        self.assertFalse((self.root / "etc" / "security-guardian").exists())

    def test_reference_symlink_never_read_or_replaced(self):
        self.create()
        self.file.unlink()
        self.file.symlink_to(self.passwd)
        self.assertIn("integrity.invalid", self.results())
        with self.assertRaises(ValueError):
            self.create(replace=True)
        self.assertTrue(self.file.is_symlink())
        self.assertEqual("never-display-this", self.passwd.read_text())

    def test_corrupt_malformed_and_foreign_reference_rejected(self):
        self.create()
        raw = self.file.read_bytes()
        data = json.loads(raw)["snapshot"]
        changed = {**data, "entries": {"/etc/passwd": [0]}}
        foreign = {**data, "uid": os.geteuid() + 1}
        for bad in (b"{", b"[]", b"\xff", raw[:-8], raw.replace(b"passwd", b"passwd2"),
                    integrity._encode(changed), integrity._encode(foreign)):
            self.file.write_bytes(bad)
            self.assertEqual({"integrity.invalid"}, set(self.results()))

    def test_terminal_control_characters_are_escaped_and_lists_are_bounded(self):
        self.create()
        self.write("etc/cron.d/\x1b[2J\nmalicious")
        for i in range(30):
            self.write("etc/cron.d/" + str(i) + "x" * 90)
        evidence = self.results()["integrity.added"].evidence
        self.assertNotIn("\x1b", evidence)
        self.assertNotIn("\n", evidence)
        self.assertIn("shortened", evidence)
        self.assertLessEqual(len(evidence), 1024)
