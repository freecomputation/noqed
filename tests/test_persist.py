"""No live sysctl or configuration directories are accessed by these tests."""
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from security_guardian import guard, persist


class PersistTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        admin = patch.object(guard, "_ADMIN", os.geteuid())
        admin.start()
        self.addCleanup(admin.stop)
        self.directory = self.root / "etc/sysctl.d"
        self.directory.mkdir(parents=True)
        self.profile = self.directory / "90-security-guardian.conf"
        self.knobs = {}
        for key, rule in guard._RULES.items():
            path = self.root / "proc/sys" / key.replace(".", "/")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(f"{rule.minimum}\n")
            self.knobs[key] = path
        for path in self.root.rglob("*"):
            path.chmod(0o700 if path.is_dir() else 0o600)

    def test_read_only_preview_and_optional_status(self):
        with patch.object(guard.os, "geteuid", return_value=guard._ADMIN + 1):
            self.assertEqual(persist.status(self.root), [])
            plan = persist.preview(self.root)[0]
            self.assertIn("fs.protected_regular = 2", plan.evidence)
            self.assertIn("fs.protected_fifos = 2", plan.evidence)
            self.assertIn("group-writable sticky", plan.advice)
            for change in (persist.install, persist.remove):
                with self.assertRaises(PermissionError):
                    change(self.root)
        self.assertEqual(list(self.directory.iterdir()), [])

    def test_full_strength_policy_does_not_modify_runtime_or_other_configs(self):
        other = self.directory / "50-admin.conf"
        other.write_text("fs.protected_regular = 2\nfs.protected_fifos = 2\n")
        legacy = self.root / "etc/sysctl.conf"
        legacy.write_text("kernel.randomize_va_space = 2\n")
        (self.root / "usr/lib").mkdir(parents=True)
        (self.root / "lib").symlink_to("usr/lib", target_is_directory=True)
        observed = {p: p.read_bytes() for p in [other, legacy, *self.knobs.values()]}
        persist.install(self.root)
        original = self.profile.stat()
        self.assertEqual(stat.S_IMODE(original.st_mode), 0o444)
        self.assertEqual(original.st_uid, guard._ADMIN)
        self.assertEqual(original.st_nlink, 1)
        lines = [s for s in self.profile.read_text().splitlines() if not s.startswith("#")]
        self.assertCountEqual(lines, [
            "kernel.randomize_va_space = 2", "fs.protected_hardlinks = 1",
            "fs.protected_symlinks = 1", "fs.protected_regular = 2", "fs.protected_fifos = 2",
        ])
        self.assertEqual(persist.status(self.root)[0].level, "review")
        self.assertIn("fs.protected_regular", persist.status(self.root)[0].evidence)
        persist.install(self.root)
        self.assertEqual(self.profile.stat().st_ctime_ns, original.st_ctime_ns)
        self.assertEqual(observed, {p: p.read_bytes() for p in observed})
        persist.remove(self.root)
        persist.remove(self.root)
        self.assertEqual(list(self.directory.iterdir()), [other])
        self.assertEqual(observed, {p: p.read_bytes() for p in observed})
        self.assertEqual(persist.status(self.root), [])

    def test_reject_missing_or_unknown_kernel_settings(self):
        knob = self.knobs["fs.protected_regular"]
        knob.write_text("3\n")
        with self.assertRaises(ValueError):
            persist.install(self.root)
        knob.unlink()
        with self.assertRaises(FileNotFoundError):
            persist.install(self.root)
        self.assertEqual(list(self.directory.iterdir()), [])

    def test_changed_content_or_mode_refused_without_repair(self):
        persist.install(self.root)
        self.profile.chmod(0o600)
        with self.assertRaises(ValueError):
            persist.remove(self.root)
        edited = self.profile.read_bytes().replace(b"regular = 2", b"regular = 1")
        self.profile.write_bytes(edited)
        self.profile.chmod(0o444)
        self.assertEqual(persist.status(self.root)[0].level, "review")
        for change in (persist.install, persist.remove):
            with self.assertRaises(ValueError):
                change(self.root)
        self.assertEqual(self.profile.read_bytes(), edited)

    def test_never_follow_links_or_open_special_file(self):
        self.profile.symlink_to(self.knobs["fs.protected_regular"])
        with self.assertRaises(ValueError):
            persist.install(self.root)
        self.profile.unlink()
        os.mkfifo(self.profile)
        with self.assertRaises(ValueError):
            persist.remove(self.root)
        self.profile.unlink()
        persist.install(self.root)
        os.link(self.profile, self.root / "other")
        with self.assertRaises(ValueError):
            persist.remove(self.root)
        self.assertTrue(self.profile.exists())

    def test_unsafe_missing_or_symlinked_directories(self):
        self.directory.chmod(0o777)
        with self.assertRaises(ValueError):
            persist.install(self.root)
        self.directory.rmdir()
        self.assertEqual(persist.status(self.root), [])
        self.assertEqual(persist.preview(self.root)[-1].level, "unknown")
        with self.assertRaises(FileNotFoundError):
            persist.install(self.root)
        (self.root / "elsewhere").mkdir()
        self.directory.symlink_to(self.root / "elsewhere", target_is_directory=True)
        with self.assertRaises(OSError):
            persist.install(self.root)
        self.assertEqual(list((self.root / "elsewhere").iterdir()), [])

    def test_do_not_hide_a_lower_priority_file_of_the_same_name(self):
        for location in ("run", "usr/local/lib", "usr/lib", "lib"):
            with self.subTest(location=location):
                file = self.root / location / "sysctl.d" / self.profile.name
                file.parent.mkdir(parents=True)
                file.write_text("unrelated local policy\n")
                self.assertEqual(persist.preview(self.root)[-1].level, "review")
                with self.assertRaisesRegex(ValueError, "competing"):
                    persist.install(self.root)
                self.assertFalse(self.profile.exists())
                self.assertEqual(file.read_text(), "unrelated local policy\n")
                file.unlink()

    def test_failed_or_concurrent_publisher_does_not_overwrite(self):
        with patch.object(persist.os, "write", return_value=1):
            with self.assertRaises(OSError):
                persist.install(self.root)
        self.assertEqual(list(self.directory.iterdir()), [])
        link = os.link

        def publish(*args, **kwargs):
            self.profile.write_text("Other admin\n")
            link(*args, **kwargs)

        with patch.object(persist.os, "link", side_effect=publish):
            with self.assertRaises(FileExistsError):
                persist.install(self.root)
        self.assertEqual(self.profile.read_text(), "Other admin\n")
        self.assertEqual(list(self.directory.iterdir()), [self.profile])

    def test_busy_directory_and_replaced_file_are_left_alone(self):
        with persist._locked(self.root):
            with self.assertRaises(BlockingIOError):
                persist.install(self.root)
        persist.install(self.root)
        check = persist._check

        def replace_after_check(parent):
            identity = check(parent)
            self.profile.unlink()
            self.profile.write_text("Replacement\n")
            return identity

        with patch.object(persist, "_check", side_effect=replace_after_check):
            with self.assertRaisesRegex(ValueError, "changed"):
                persist.remove(self.root)
        self.assertEqual(self.profile.read_text(), "Replacement\n")

    def test_installed_policy_requires_matching_runtime_for_positive_status(self):
        persist.install(self.root)
        for key, rule in guard._RULES.items():
            self.knobs[key].write_text(f"{rule.maximum}\n")
        self.assertEqual(persist.status(self.root)[0].level, "info")
        self.knobs["fs.protected_regular"].unlink()
        self.assertEqual(persist.status(self.root)[0].level, "unknown")
