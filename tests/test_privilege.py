import errno
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from security_guardian import integrity, privilege


class TestPrivilege(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.bin = self.root / "usr/bin"
        self.bin.mkdir(parents=True)
        self.state = self.root / "state"
        self.reference = self.state / "privilege/baseline.json"

    def write(self, name="tool", mode=0o4755):
        path = self.bin / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"fixture-contents")
        path.chmod(mode)
        return path

    def create(self, replace=False):
        return privilege.create(self.state, root=self.root, replace=replace)

    def check(self):
        return {r.code: r for r in privilege.check(self.state, root=self.root)}

    def test_empty_privilege_set_is_valid_and_separate(self):
        self.assertIn("privilege.missing", self.check())
        self.assertFalse(self.state.exists())
        (self.root / "etc").mkdir()
        (self.root / "etc/passwd").write_text("data")
        integrity.create(self.state, root=self.root)
        normal = self.state / "baseline.json"
        saved = normal.read_bytes()
        self.create()
        self.assertIn("privilege.match", self.check())
        self.assertEqual(0o600, stat.S_IMODE(self.reference.stat().st_mode))
        self.assertEqual(0o700, stat.S_IMODE(self.reference.parent.stat().st_mode))
        self.assertEqual(saved, normal.read_bytes())

    def test_added_setid_and_lost_markings(self):
        tool = self.write(mode=0o755)
        self.create()
        tool.chmod(0o4755)
        self.write("group-tool", 0o2755)
        finding = self.check()["privilege.added"]
        self.assertEqual("high", finding.level)
        self.assertIn("setuid", finding.evidence)
        self.assertIn("setgid", finding.evidence)
        self.create(replace=True)
        tool.chmod(0o755)
        (self.bin / "group-tool").unlink()
        finding = self.check()["privilege.removed"]
        self.assertEqual("review", finding.level)
        self.assertIn("/usr/bin/tool", finding.evidence)
        self.assertIn("group-tool", finding.evidence)

    def test_changed_mode_and_same_size_replacement(self):
        tool = self.write()
        self.create()
        saved = self.reference.read_bytes()
        new = self.write("replacement", 0o2755)
        new.write_bytes(b"fixture-contents"[::-1])
        new.chmod(0o2755)
        new.replace(tool)
        finding = self.check()["privilege.changed"]
        self.assertEqual("high", finding.level)
        self.assertIn("content", finding.evidence)
        self.assertIn("4755 -> 2755", finding.evidence)
        with self.assertRaises(ValueError):
            self.create()
        self.assertEqual(saved, self.reference.read_bytes())

    def test_attribute_only_addition_change_removal_and_privacy(self):
        self.write(mode=0o755)
        self.create()
        with patch.object(os, "getxattr", return_value=b"opaque-one") as lookup:
            self.assertIn("file capabilities", self.check()["privilege.added"].evidence)
            self.assertIsInstance(lookup.call_args.args[0], int)
            self.assertEqual("security.capability", lookup.call_args.args[1])
            self.create(replace=True)
        self.assertNotIn(b"opaque-one", self.reference.read_bytes())
        self.assertNotIn(b"fixture-contents", self.reference.read_bytes())
        with patch.object(os, "getxattr", return_value=b"opaque-two"):
            finding = self.check()["privilege.changed"]
            self.assertIn("file capabilities", finding.evidence)
            self.assertNotIn("content", finding.evidence)
        self.assertIn("privilege.removed", self.check())

    def test_unavailable_attributes_retain_setid_checks(self):
        tool = self.write()
        with patch.object(os, "getxattr", side_effect=OSError(errno.ENOTSUP, "unsupported")):
            self.create()
            self.assertEqual({"privilege.coverage"}, set(self.check()))
            tool.chmod(0o2755)
            self.write("added")
            self.assertEqual({"privilege.added", "privilege.changed", "privilege.coverage"},
                             set(self.check()))

    def test_access_failure_does_not_imply_removal(self):
        self.write(mode=0o755)
        with patch.object(os, "getxattr", return_value=b"capability"):
            self.create()
        with patch.object(os, "getxattr", side_effect=PermissionError("denied")):
            self.assertEqual({"privilege.coverage"}, set(self.check()))

    def test_only_direct_regular_executables_and_no_symlink_traversal(self):
        self.write("nested/private")
        self.write("inert", 0o4600)
        self.write("ordinary", 0o755)
        os.mkfifo(self.bin / "fifo")
        (self.bin / "link").symlink_to(self.bin / "nested/private")
        (self.root / "bin").symlink_to("usr/bin")
        with patch.object(integrity, "_digest", side_effect=AssertionError("unexpected read")):
            self.create()
            self.assertIn("privilege.match", self.check())
        self.assertEqual({}, json.loads(self.reference.read_text())["snapshot"]["entries"])

    def test_untrusted_parent_and_redirected_directory(self):
        self.create()
        elsewhere = self.root / "user"
        elsewhere.mkdir()
        (self.root / "sbin").symlink_to(elsewhere)
        self.assertIn("privilege.coverage", self.check())
        (self.root / "usr").chmod(0o777)
        self.assertEqual({"privilege.coverage"}, set(self.check()))
        with self.assertRaises(ValueError):
            self.create(replace=True)

    def test_file_race_yields_unknown(self):
        self.write()
        self.create()
        with patch.object(integrity, "_digest", side_effect=ValueError("changed during read")):
            self.assertEqual({"privilege.coverage"}, set(self.check()))

    def test_limits_and_no_implicit_replacement(self):
        self.write()
        self.create()
        saved = self.reference.read_bytes()
        for limit in ("_MAX_FILE", "_MAX_TOTAL"):
            with self.subTest(limit=limit), patch.object(privilege, limit, 1):
                self.assertEqual({"privilege.coverage"}, set(self.check()))
        with patch.object(privilege, "_MAX_NAMES", 0):
            self.assertEqual({"privilege.coverage"}, set(self.check()))
            with self.assertRaises(ValueError):
                self.create(replace=True)
        self.assertEqual(saved, self.reference.read_bytes())

    def test_damaged_or_substituted_baselines_never_match(self):
        self.write()
        self.create()
        data = json.loads(self.reference.read_text())["snapshot"]
        malformed = {**data, "entries": {"/usr/bin/tool": [0]}}
        for body in (b"{}", b"[]", integrity._encode(malformed),
                     integrity._encode({**data, "uid": os.geteuid() + 1})):
            self.reference.write_bytes(body)
            self.assertEqual({"privilege.invalid"}, set(self.check()))
        self.reference.unlink()
        self.reference.symlink_to(self.bin / "tool")
        self.assertEqual({"privilege.invalid"}, set(self.check()))
        with self.assertRaises(ValueError):
            self.create(replace=True)

    def test_hostile_pathnames_are_escaped(self):
        self.create()
        self.write("title\x1b[2J\n")
        finding = self.check()["privilege.added"]
        self.assertNotIn("\x1b", finding.evidence)
        self.assertNotIn("\n", finding.evidence)
