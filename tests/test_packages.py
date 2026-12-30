"""Exercise synthetic dpkg output only. Never inspect the machine's packages."""
import stat
import unittest
from contextlib import ExitStack
from types import SimpleNamespace
from unittest.mock import call, patch

from security_guardian import packages


class PackageTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.status = stack.enter_context(patch.object(packages, "_STATUS"))
        self.status.lstat.return_value = SimpleNamespace(st_mode=stat.S_IFREG, st_size=1)
        self.run = stack.enter_context(patch.object(packages, "run", autospec=True))

    def check(self, audit="", records=""):
        self.run.side_effect = [audit, records]
        rows = packages.verify()
        self.assertTrue(all(row.group == "Updates" for row in rows))
        self.assertEqual(len(rows), len({row.code for row in rows}))
        self.assertNotIn("secret-fixture", str(rows))
        return {row.code: row for row in rows}

    def test_absent_or_empty_database_never_implies_success(self):
        self.status.lstat.side_effect = [PermissionError(), FileNotFoundError(),
                                         SimpleNamespace(st_mode=stat.S_IFREG, st_size=0),
                                         SimpleNamespace(st_mode=stat.S_IFIFO, st_size=10)]
        for _ in range(4):
            self.assertEqual(self.check()["dpkg.database"].level, "unknown")
        self.run.assert_not_called()

    def test_two_fixed_bounded_queries_and_limited_claims(self):
        rows = self.check()
        self.assertEqual(self.run.call_args_list, [
            call(["/usr/bin/dpkg", "--audit"], timeout=30, limit=524288),
            call(["/usr/bin/dpkg", "--verify-format=rpm", "--verify"],
                 timeout=900, limit=524288)])
        self.assertEqual(set(rows), {"dpkg.audit", "dpkg.verify", "dpkg.scope"})
        self.assertTrue(all(r.level == "info" for r in rows.values()))
        self.assertIn("Authenticity", rows["dpkg.scope"].evidence)

    def test_differences_despite_successful_commands(self):
        rows = self.check("Packages missing metadata\n secret-fixture-name\n", (
            "??5??????   /usr/bin/secret-fixture-one\n"
            "?M???????   /usr/lib/secret-fixture-two\n"
            "missing     /boot/secret-fixture-three\n"
            "??5?????? c /etc/secret-fixture four.conf\n"
            "missing   c /etc/secret-fixture-five\n"
            "??5??????   /usr/share/secret-fixture-six\n"
            "????????? c /etc/secret-fixture-seven\n"))
        self.assertEqual(rows["dpkg.audit"].level, "review")
        self.assertEqual(rows["dpkg.code"].level, "high")
        self.assertIn("2 content", rows["dpkg.code"].evidence)
        self.assertIn("1 reported missing", rows["dpkg.code"].evidence)
        self.assertEqual(rows["dpkg.config"].level, "review")
        self.assertIn("1 reported missing", rows["dpkg.config"].evidence)
        self.assertEqual(rows["dpkg.other"].level, "review")
        self.assertEqual(rows["dpkg.unverified"].level, "unknown")

    def test_file_categories_are_path_boundaries_and_conffile_markers(self):
        rows = self.check(records="??5??????   /usr/binary/secret-fixture\n??5?????? c /usr/bin/secret-fixture\n")
        self.assertNotIn("dpkg.code", rows)
        self.assertIn("dpkg.other", rows)
        self.assertIn("dpkg.config", rows)

    def test_unreadable_malformed_or_ambiguous_records(self):
        for line in ("?????????   /usr/bin/secret-fixture", "missing     /bin/secret-fixture (Permission denied)",
                     "??5??????   /bin/../secret-fixture", "??5??????   /bin/\x1b[2Jsecret-fixture",
                     "??5??????   relative/secret-fixture", "??5?????? d /bin/secret-fixture", "secret-fixture"):
            with self.subTest(line=line):
                rows = self.check(records=line + "\n")
                self.assertEqual(rows["dpkg.unverified"].level, "unknown")
                self.assertNotIn("dpkg.code", rows)

    def test_independent_failures_do_not_erase_findings(self):
        rows = self.check(TimeoutError(), "??5??????   /sbin/secret-fixture\n")
        self.assertEqual(rows["dpkg.audit"].level, "unknown")
        self.assertIn("time limit", rows["dpkg.audit"].evidence)
        self.assertEqual(rows["dpkg.code"].level, "high")
        for error in (FileNotFoundError(), OSError("secret-fixture"), ValueError("secret-fixture"),
                      TimeoutError(), OSError("exited with status 2")):
            rows = self.check("secret-fixture", error)
            self.assertEqual(rows["dpkg.audit"].level, "review")
            self.assertEqual(rows["dpkg.verify"].level, "unknown")
