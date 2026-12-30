"""Synthetic root hubs and recovery state. No live devices or system manager."""
import json
import os
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from security_guardian import guard, usb_guard as usb


class HoldTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        stack.enter_context(patch.object(guard, "_ADMIN", os.geteuid()))
        self.run = stack.enter_context(patch.object(usb, "run", return_value=""))
        boot = self.root / "proc/sys/kernel/random/boot_id"
        boot.parent.mkdir(parents=True)
        boot.write_text("74142d29-adee-4616-b294-483df2f7846f\n")
        (self.root / "run").mkdir()
        self.record = self.root / "run/security-guardian-usb/lease.json"
        self.index = self.root / "sys/bus/usb/devices"
        self.index.mkdir(parents=True)
        self.defaults = []
        for i, old in enumerate((1, 2, 0), 1):
            hub = self.root / f"sys/devices/pci0000:00/usb{i}"
            hub.mkdir(parents=True)
            path = hub / "authorized_default"
            path.write_text(f"{old}\n")
            self.defaults.append(path)
            (self.index / hub.name).symlink_to("../../../devices/pci0000:00/" + hub.name)
        self.keyboard = self.defaults[0].parent / "1-1/authorized"
        self.keyboard.parent.mkdir()
        self.keyboard.write_text("1\n")
        for path in self.root.rglob("*"):
            if not path.is_symlink():
                path.chmod(0o700 if path.is_dir() else 0o600)

    def current(self):
        return [int(path.read_text()) for path in self.defaults]

    def test_round_trip_preserves_stronger_settings_and_attached_keyboard(self):
        self.assertFalse(usb.pending(self.root))
        self.assertEqual(usb._activate(self.root)[0].code, "usb.active")
        self.assertEqual(self.current(), [0, 0, 0])
        self.assertEqual(self.keyboard.read_text(), "1\n")
        invocation = self.run.call_args.args[0]
        token = json.loads(self.record.read_text())["token"]
        self.assertIn("--on-active=15min", invocation)
        self.assertEqual(invocation[-3:], [usb.units.APP, "usb-expire", token])
        self.assertTrue(usb.pending(self.root))
        self.assertEqual(usb.release(token, root=self.root)[0].code, "usb.released")
        self.assertEqual(self.current(), [1, 2, 0])
        self.assertFalse(usb.pending(self.root))
        self.assertFalse(self.record.exists())

    def test_agent_flags_lost_timer_or_replaced_policy_without_changing_it(self):
        self.assertEqual(usb.status(self.root), [])
        usb._activate(self.root)
        with patch.object(usb.deploy, "_unit_info") as get:
            get.return_value = {"ActiveState": "inactive"}
            self.assertEqual(usb.status(self.root)[0].level, "high")
            get.return_value = {"ActiveState": "active"}
            self.assertEqual(usb.status(self.root)[0].code, "usb.active")
            self.defaults[0].write_text("2\n")
            self.assertEqual(usb.status(self.root)[0].level, "high")
            self.assertEqual(self.current(), [2, 0, 0])

    def test_old_expiration_cannot_end_a_new_hold(self):
        usb._activate(self.root)
        old = json.loads(self.record.read_text())["token"]
        usb.release(root=self.root)
        usb._activate(self.root)
        self.assertEqual(usb.release(old, root=self.root)[0].code, "usb.idle")
        self.assertEqual(self.current(), [0, 0, 0])
        with self.assertRaises(ValueError):
            usb._activate(self.root)
        usb.release(root=self.root)
        self.assertEqual(self.current(), [1, 2, 0])

    def test_no_change_without_a_release_timer(self):
        self.run.side_effect = OSError("systemd refused")
        with self.assertRaises(OSError):
            usb._activate(self.root)
        self.assertFalse(self.record.exists())
        self.assertEqual(self.current(), [1, 2, 0])

    def test_independent_policy_and_replacement_hub_are_preserved(self):
        usb._activate(self.root)
        self.defaults[0].write_text("2\n")
        original = self.defaults[1].parent
        original.rename(original.with_name("old"))
        original.mkdir(mode=0o700)
        self.defaults[1].write_text("0\n")
        self.defaults[1].chmod(0o600)
        usb.release(root=self.root)
        self.assertEqual(self.current(), [2, 0, 0])

    def test_partial_failure_reverts_verified_hubs(self):
        write = usb._set
        n = 0

        def fail(fd, value):
            nonlocal n
            n += 1
            if n == 2:
                raise OSError("second controller removed")
            write(fd, value)

        with patch.object(usb, "_set", side_effect=fail), self.assertRaises(OSError):
            usb._activate(self.root)
        self.assertEqual(self.current(), [1, 2, 0])
        self.assertFalse(self.record.exists())

    def test_failed_release_keeps_only_unresolved_hubs(self):
        usb._activate(self.root)
        write = usb._set
        def fail(fd, value):
            if value == 2:
                raise OSError("partial")
            write(fd, value)
        with patch.object(usb, "_set", side_effect=fail):
            self.assertEqual(usb.release(root=self.root)[0].level, "high")
        self.assertEqual(set(json.loads(self.record.read_text())["hubs"]), {"usb2"})
        self.defaults[0].write_text("0\n")
        usb.release(root=self.root)
        self.assertEqual(self.current(), [0, 2, 0])

    def test_bad_state_cannot_write_arbitrary_files(self):
        usb._activate(self.root)
        data = json.loads(self.record.read_text())
        data["hubs"]["../usb1"] = data["hubs"].pop("usb1")
        self.record.write_text(json.dumps(data))
        with self.assertRaises(ValueError):
            usb.release(root=self.root)
        self.assertEqual(self.current(), [0, 0, 0])

    def test_invalid_targets_and_symlinks_rejected_before_activation(self):
        for target in ("/tmp/usb2", "../../../devices/../escape/usb2", "../../../devices/pci0000:00/usb1"):
            link = self.index / "usb2"
            link.unlink()
            link.symlink_to(target)
            with self.assertRaises((OSError, ValueError)):
                usb._activate(self.root)
            self.assertEqual(self.current(), [1, 2, 0])
        self.run.assert_not_called()

    def test_policy_already_closed_needs_no_recovery(self):
        for knob in self.defaults:
            knob.write_text("0\n")
        self.assertEqual(usb._activate(self.root)[0].code, "usb.unchanged")
        self.run.assert_not_called()

    def test_reject_remote_and_unconfirmed_requests(self):
        with patch("os.geteuid", return_value=0), patch("os.isatty", return_value=True), \
                patch.dict(os.environ, {"SSH_TTY": "test"}), self.assertRaises(PermissionError):
            usb.apply()
        with patch("os.geteuid", return_value=0), patch("os.isatty", return_value=True), \
                patch.dict(os.environ, {}, clear=True), patch("builtins.input", return_value="no"), \
                patch("sys.stderr"), self.assertRaises(ValueError):
            usb.apply()
        self.run.assert_not_called()
