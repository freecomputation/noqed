"""Kernel changes are exercised only on ordinary files in a private fixture."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from security_guardian import guard


class GuardTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        admin = patch.object(guard, "_ADMIN", os.geteuid())
        admin.start()
        self.addCleanup(admin.stop)
        self.sys = self.root / "proc/sys"
        self.boot = self.sys / "kernel/random/boot_id"
        self.boot.parent.mkdir(parents=True)
        self.boot.write_text("82603f23-a840-475f-8f64-c3f063b52985\n")
        (self.root / "run").mkdir()
        self.store = self.root / "run/security-guardian-kernel"
        self.record = self.store / "undo.json"
        self.aslr = self.sys / "kernel/randomize_va_space"
        self.pipes = self.sys / "fs/protected_fifos"
        self.links = self.sys / "fs/protected_symlinks"
        (self.sys / "fs").mkdir()
        self.aslr.write_text("0\n")
        self.pipes.write_text("0\n")
        self.links.write_text("1\n")
        (self.sys / "fs/protected_hardlinks").write_text("0\n")
        (self.sys / "fs/protected_regular").write_text("2\n")
        for path in self.root.rglob("*"):
            path.chmod(0o700 if path.is_dir() else 0o644)
        self.initial = self.values()

    def values(self):
        return {file.name: file.read_text() for file in self.sys.glob("*/*") if file.is_file()}

    def test_scan_is_read_only_and_reports_unsafe_and_unknown(self):
        self.pipes.unlink()
        findings = guard.scan(self.root)
        self.assertCountEqual([item.level for item in findings],
                              ["high", "ok", "ok", "review", "unknown"])
        self.assertFalse(self.store.exists())
        with self.assertRaises(FileNotFoundError):
            guard.apply(self.root)
        self.assertEqual(self.aslr.read_text(), "0\n")
        self.assertFalse(self.record.exists())

    def test_apply_undo_are_idempotent_and_preserve_stricter_settings(self):
        self.assertEqual(len(guard.apply(self.root)), 3)
        self.assertEqual(self.aslr.read_text(), "2\n")
        self.assertEqual((self.sys / "fs/protected_regular").read_text(), "2\n")
        self.assertEqual(self.pipes.read_text(), "1\n")
        self.assertTrue(all(item.level == "ok" for item in guard.scan(self.root)))
        self.assertEqual(self.store.stat().st_mode & 0o777, 0o700)
        self.assertEqual(self.record.stat().st_mode & 0o777, 0o600)
        before = self.record.read_bytes()
        guard.apply(self.root)
        self.assertEqual(self.record.read_bytes(), before)
        self.assertEqual(len(guard.undo(self.root)), 3)
        self.assertEqual(self.values(), self.initial)
        self.assertFalse(self.record.exists())
        guard.undo(self.root)
        self.assertEqual(self.values(), self.initial)

    def test_nonroot_cannot_write(self):
        with patch.object(guard.os, "geteuid", return_value=guard._ADMIN + 1):
            for command in (guard.apply, guard.undo, guard.preview_undo):
                with self.assertRaises(PermissionError):
                    command(self.root)
        self.assertFalse(self.store.exists())

    def test_preview_never_writes_or_creates_state(self):
        self.assertIn("No recorded", guard.preview_undo(self.root)[0].evidence)
        self.assertFalse(self.store.exists())
        guard.apply(self.root)
        before = self.values(), self.record.read_bytes()
        with patch.object(guard, "_save", side_effect=AssertionError("unexpected write")):
            findings = guard.preview_undo(self.root)
            self.assertEqual(len(findings), 3)
            self.assertIn("kernel.randomize_va_space = 2 -> 0", [f.evidence for f in findings])
            self.assertTrue(all(f.title.startswith("Would restore") for f in findings))
        self.assertEqual((self.values(), self.record.read_bytes()), before)
        self.pipes.write_text("2\n")
        with self.assertRaisesRegex(ValueError, "independently"):
            guard.preview_undo(self.root)
        self.assertEqual(self.pipes.read_text(), "2\n")

    def test_concurrent_operation_refused(self):
        with guard._locked(self.root):
            with self.assertRaisesRegex(ValueError, "transaction"):
                guard.apply(self.root)
        self.assertEqual(self.values(), self.initial)

    def test_abort_preflight_if_setting_is_unsafe_or_unrecognized(self):
        self.pipes.write_text("99\n")
        with self.assertRaises(ValueError):
            guard.apply(self.root)
        self.assertFalse(self.record.exists())
        self.assertEqual(self.aslr.read_text(), "0\n")
        self.pipes.unlink()
        os.mkfifo(self.pipes)
        with self.assertRaises(ValueError):
            guard.apply(self.root)
        self.pipes.unlink()
        self.pipes.symlink_to(self.aslr)
        with self.assertRaises(OSError):
            guard.apply(self.root)
        self.pipes.unlink()
        os.link(self.aslr, self.pipes)
        with self.assertRaises(ValueError):
            guard.apply(self.root)
        self.assertEqual(self.aslr.read_text(), "0\n")

    def test_unsafe_ancestor_refused(self):
        parent = self.pipes.parent
        dest = parent.rename(self.root / "elsewhere")
        parent.symlink_to(dest, target_is_directory=True)
        with self.assertRaises(OSError):
            guard.apply(self.root)
        self.assertEqual(self.aslr.read_text(), "0\n")
        self.assertFalse(self.record.exists())

    def test_storage_must_be_private_and_regular(self):
        self.store.mkdir(mode=0o700)
        self.store.chmod(0o755)
        with self.assertRaises(ValueError):
            guard.apply(self.root)
        self.store.chmod(0o700)
        self.record.symlink_to(self.aslr)
        with self.assertRaises(OSError):
            guard.apply(self.root)
        self.record.unlink()
        self.record.write_text("{}")
        self.record.chmod(0o644)
        with self.assertRaisesRegex(ValueError, "permissions"):
            guard.apply(self.root)
        self.assertEqual(self.values(), self.initial)

    def test_stale_or_corrupt_record_cannot_change_settings(self):
        guard.apply(self.root)
        current = self.values()
        self.boot.write_text("82603f23-a840-475f-8f64-c3f063b52986\n")
        with self.assertRaisesRegex(ValueError, "boot"):
            guard.undo(self.root)
        boot = self.boot.read_text().strip()
        for bad in ({"../anything": 0}, {"fs.protected_hardlinks": 1},
                    {"kernel.randomize_va_space": True}, [], {}):
            self.record.write_text(json.dumps({"boot": boot, "before": bad}))
            with self.assertRaises(ValueError):
                guard.undo(self.root)
        for bad in ("{", " " * 2049, '{"boot":1,"boot":2}'):
            self.record.write_text(bad)
            with self.assertRaises(ValueError):
                guard.undo(self.root)
        self.assertEqual(self.values(), current)

    def test_no_rollback_over_manual_policy_and_no_overwriting_history(self):
        guard.apply(self.root)
        self.pipes.write_text("2\n")
        current = self.values()
        with self.assertRaisesRegex(ValueError, "independently"):
            guard.undo(self.root)
        self.assertEqual(self.values(), current)
        saved = self.record.read_bytes()
        self.aslr.write_text("1\n")
        with self.assertRaisesRegex(ValueError, "already exists"):
            guard.apply(self.root)
        self.assertEqual(self.record.read_bytes(), saved)
        self.assertEqual(self.aslr.read_text(), "1\n")

    def test_mid_apply_failure_rolls_back_prior_changes(self):
        original = guard._write

        def fail_second(root, key, fd, value):
            if key == "fs.protected_hardlinks":
                raise OSError("read only")
            original(root, key, fd, value)

        with patch.object(guard, "_write", side_effect=fail_second):
            with self.assertRaisesRegex(OSError, "read only"):
                guard.apply(self.root)
        self.assertEqual(self.values(), self.initial)
        self.assertFalse(self.record.exists())

    def test_readback_failure_after_write_rolls_back(self):
        original = guard._value

        def wrong_readback(root, key):
            if key == "kernel.randomize_va_space" and self.aslr.read_text() == "2\n":
                # Simulate a system writer overriding ASLR with an unexpected value.
                self.aslr.write_text("1\n")
            return original(root, key)

        with patch.object(guard, "_value", side_effect=wrong_readback):
            with self.assertRaisesRegex(OSError, "Rollback incomplete"):
                guard.apply(self.root)
        self.assertEqual(self.aslr.read_text(), "1\n")
        self.assertEqual(json.loads(self.record.read_text())["before"],
                         {"kernel.randomize_va_space": 0})
        self.aslr.write_text("0\n")
        guard.undo(self.root)
        self.assertFalse(self.record.exists())

    def test_detect_change_between_planning_and_write(self):
        original = guard._save

        def race(store, boot, before):
            original(store, boot, before)
            if "fs.protected_hardlinks" in before:
                (self.sys / "fs/protected_hardlinks").write_text("1\n")

        with patch.object(guard, "_save", side_effect=race):
            with self.assertRaisesRegex(ValueError, "preflight"):
                guard.apply(self.root)
        self.assertEqual(self.aslr.read_text(), "0\n")
        self.assertEqual((self.sys / "fs/protected_hardlinks").read_text(), "1\n")
        self.assertFalse(self.record.exists())

    def test_resume_after_interrupted_undo(self):
        guard.apply(self.root)
        original = guard._write

        def stop(root, key, fd, value):
            original(root, key, fd, value)
            raise KeyboardInterrupt

        with patch.object(guard, "_write", side_effect=stop):
            with self.assertRaises(KeyboardInterrupt):
                guard.undo(self.root)
        self.assertTrue(self.record.exists())
        guard.undo(self.root)
        self.assertFalse(self.record.exists())
        self.assertEqual(self.values(), self.initial)
