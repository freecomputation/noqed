"""Kernel enforcement tests use temporary ordinary files exclusively."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from security_guardian import enforce, guard

ASLR = "kernel.randomize_va_space"
LOG = "kernel.dmesg_restrict"
POINTER = "kernel.kptr_restrict"
COOKIES = "net.ipv4.tcp_syncookies"


class EnforcementTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        admin = patch.object(guard, "_ADMIN", os.geteuid())
        admin.start()
        self.addCleanup(admin.stop)
        self.root = Path(tmp.name)
        (self.root / "run").mkdir()
        self.directory = self.root / "run/security-guardian-enforce"
        self.record = self.directory / "undo.json"
        self.boot = self.root / "proc/sys/kernel/random/boot_id"
        self.boot.parent.mkdir(parents=True)
        self.boot.write_text("29090fd4-4f85-4445-8800-6cacc583b120\n")
        self.yama = self.root / "proc/sys/kernel/yama/ptrace_scope"
        self.yama.parent.mkdir()
        self.yama.write_text("1\n")
        self.indices = {}
        index = patch.object(enforce.socket, "if_nametoindex", side_effect=self.indices.__getitem__)
        index.start()
        self.addCleanup(index.stop)
        self.paths = {}
        for key, rule in enforce._RULES.items():
            path = self.root / "proc/sys" / key.replace(".", "/")
            path.parent.mkdir(parents=True, exist_ok=True)
            self.paths[key] = path
            self.set_value(key, rule.minimum)
        for path in self.root.rglob("*"):
            path.chmod(0o700 if path.is_dir() else 0o600)

    def set_value(self, key, value):
        self.paths[key].write_text(f"{value}\n")
        self.paths[key].chmod(0o600)

    def value(self, key):
        return int(self.paths[key].read_text())

    def device(self, name, index):
        self.indices[name] = index
        directory = self.root / "proc/sys/net/ipv4/conf" / name
        directory.mkdir(mode=0o700)
        for setting in ("accept_redirects", "send_redirects", "forwarding", "accept_source_route"):
            path = directory / setting
            path.write_text("1\n")
            path.chmod(0o600)
        return directory

    def reconcile(self):
        findings = enforce.reconcile(self.root)
        self.assertTrue(all(f.group == "Kernel" for f in findings))
        return {f.code: f.level for f in findings}

    def test_release_without_record_is_read_only_and_both_actions_require_root(self):
        self.assertEqual(enforce.release(self.root)[0].level, "info")
        with patch.object(guard.os, "geteuid", return_value=guard._ADMIN + 1):
            for call in (enforce.reconcile, enforce.release):
                with self.assertRaises(PermissionError):
                    call(self.root)
        self.assertFalse(self.directory.exists())

    def test_repair_all_then_repeat_and_release(self):
        initial = {key: int(rule.minimum == 0) for key, rule in enforce._RULES.items()}
        for key, value in initial.items():
            self.set_value(key, value)
        other = self.root / "proc/sys/kernel/unprivileged_bpf_disabled"
        other.write_text("0\n")
        levels = self.reconcile()
        self.assertEqual(levels.pop("enforce.kernel.yama.ptrace_scope"), "ok")
        self.assertEqual(len(levels), 13)
        self.assertEqual(set(levels.values()), {"info"})
        self.assertEqual(self.directory.stat().st_mode & 0o777, 0o700)
        self.assertEqual(self.record.stat().st_mode & 0o777, 0o600)
        original = self.record.stat()
        for key, rule in enforce._RULES.items():
            self.assertEqual(self.value(key), rule.minimum)
        self.assertEqual(set(self.reconcile().values()), {"ok"})
        self.assertEqual(self.record.stat().st_ctime_ns, original.st_ctime_ns)
        self.assertEqual(len(enforce.release(self.root)), 13)
        self.assertEqual({key: self.value(key) for key in self.paths}, initial)
        self.assertEqual(other.read_text(), "0\n")
        self.assertFalse(self.record.exists())

    def test_stronger_values_preserved_without_claiming_them(self):
        for key in (POINTER, COOKIES, "fs.protected_regular", "fs.protected_fifos"):
            self.set_value(key, 2)
        with patch.object(enforce, "_change", side_effect=AssertionError("unnecessary write")):
            self.assertEqual(set(self.reconcile().values()), {"ok"})
            enforce.release(self.root)
        self.assertFalse(self.record.exists())

    def test_redirects_for_physical_vlan_and_new_interfaces(self):
        wlan = self.device("wlan0", 2)
        vlan = self.device("enp0s1.12", 3)
        self.set_value("net.ipv4.conf.all.accept_source_route", 1)
        self.reconcile()
        self.assertEqual(self.value("net.ipv4.conf.all.accept_source_route"), 0)
        tunnel = self.device("tun0", 5)
        self.reconcile()
        for directory in (wlan, vlan, tunnel):
            self.assertEqual((directory / "accept_redirects").read_text(), "0\n")
            self.assertEqual((directory / "send_redirects").read_text(), "0\n")
            self.assertEqual((directory / "forwarding").read_text(), "1\n")
            self.assertEqual((directory / "accept_source_route").read_text(), "1\n")
        self.indices["wlan0"] = 10
        self.assertIn("review", {f.level for f in enforce.release(self.root)})
        self.assertEqual((wlan / "send_redirects").read_text(), "0\n")
        self.assertEqual((vlan / "accept_redirects").read_text(), "1\n")
        self.assertEqual((tunnel / "send_redirects").read_text(), "1\n")
        self.assertEqual(self.value("net.ipv4.conf.all.accept_source_route"), 1)
        self.assertFalse(self.record.exists())

    def test_disappearing_and_replaced_interfaces_do_not_inherit_restore_claims(self):
        device = self.device("vpn", 8)
        self.reconcile()
        self.indices["vpn"] = 12
        self.reconcile()
        self.assertFalse(self.record.exists())
        (device / "accept_redirects").write_text("1\n")
        self.reconcile()
        self.assertTrue(self.record.exists())
        device.rename(self.root / "gone")
        self.reconcile()
        self.assertFalse(self.record.exists())

    def test_unsupported_interface_name_is_reported_and_not_followed(self):
        device = self.device("invalid name", 8)
        normal = self.device("wlan0", 9)
        self.set_value(COOKIES, 0)
        self.assertEqual(self.reconcile()["enforce.interfaces"], "unknown")
        self.assertEqual((device / "accept_redirects").read_text(), "1\n")
        self.assertEqual((normal / "accept_redirects").read_text(), "0\n")
        self.assertEqual(self.value(COOKIES), 1)

    def test_bounded_interface_inventory_and_journal(self):
        for index in range(1, 33):
            self.device(f"vlan.{index}", index)
        levels = self.reconcile()
        self.assertFalse(any("vlan" in code for code in levels))
        self.assertEqual(len(json.loads(self.record.read_text())["before"]), 64)
        self.assertLess(self.record.stat().st_size, 16384)
        self.device("extra", 33)
        self.assertEqual(self.reconcile()["enforce.interfaces"], "unknown")
        self.assertEqual(len(enforce.release(self.root)), 64)
        self.assertFalse(self.record.exists())

    def test_yama_never_breaks_debugger_permissions(self):
        for value in range(4):
            self.yama.write_text(f"{value}\n")
            levels = self.reconcile()
            self.assertEqual(levels["enforce.kernel.yama.ptrace_scope"], "ok" if value else "review")
            self.assertEqual(self.yama.read_text(), f"{value}\n")
        self.yama.unlink()
        self.assertEqual(self.reconcile()["enforce.kernel.yama.ptrace_scope"], "unknown")
        self.assertFalse(self.record.exists())

    def test_last_independent_value_becomes_new_restore_point(self):
        self.set_value(ASLR, 0)
        self.set_value(POINTER, 0)
        self.reconcile()
        self.set_value(ASLR, 1)
        self.set_value(POINTER, 2)
        levels = self.reconcile()
        self.assertEqual(levels["enforce." + ASLR], "info")
        self.assertEqual(levels["enforce." + POINTER], "review")
        self.assertEqual(self.value(ASLR), 2)
        self.assertEqual(self.value(POINTER), 2)
        self.set_value(POINTER, 1)
        enforce.release(self.root)
        self.assertEqual(self.value(ASLR), 1)
        self.assertEqual(self.value(POINTER), 1)

    def test_release_preserves_independent_changes_and_one_shot_journal(self):
        self.set_value(ASLR, 0)
        guard.apply(self.root)
        separate = self.root / "run/security-guardian-kernel/undo.json"
        original = separate.read_bytes()
        self.set_value(POINTER, 0)
        self.reconcile()
        self.set_value(POINTER, 2)
        self.assertEqual(enforce.release(self.root)[0].level, "review")
        self.assertEqual(self.value(POINTER), 2)
        self.assertEqual(separate.read_bytes(), original)
        self.assertEqual(self.value(ASLR), 2)
        guard.undo(self.root)
        self.assertEqual(self.value(ASLR), 0)

    def test_unsupported_and_untrusted_controls_do_not_block_others(self):
        self.paths[LOG].unlink()
        self.set_value(POINTER, 3)
        self.paths["fs.protected_regular"].unlink()
        self.paths["fs.protected_regular"].symlink_to(self.paths[POINTER])
        self.set_value(ASLR, 0)
        levels = self.reconcile()
        self.assertEqual(levels["enforce." + LOG], "unknown")
        self.assertEqual(levels["enforce." + POINTER], "unknown")
        self.assertEqual(levels["enforce.fs.protected_regular"], "unknown")
        self.assertEqual(self.value(POINTER), 3)
        self.assertEqual(self.value(ASLR), 2)
        self.assertEqual(set(json.loads(self.record.read_text())["before"]), {ASLR})

    def test_intervening_stronger_policy_is_never_written_back(self):
        self.set_value(POINTER, 0)
        read = enforce._read

        def substitute(root, key):
            if key == POINTER and self.record.exists():
                self.set_value(POINTER, 2)
            return read(root, key)

        with patch.object(enforce, "_read", side_effect=substitute):
            self.assertEqual(self.reconcile()["enforce." + POINTER], "high")
        enforce.release(self.root)
        self.assertEqual(self.value(POINTER), 2)

    def test_unverified_write_does_not_grant_restoration_authority(self):
        self.set_value(LOG, 0)
        self.set_value(POINTER, 0)
        read = enforce._read

        def fail_after_write(root, key):
            if key == LOG and self.value(LOG) == 1:
                raise OSError("readback unavailable")
            return read(root, key)

        with patch.object(enforce, "_read", side_effect=fail_after_write):
            levels = self.reconcile()
        self.assertEqual(levels["enforce." + LOG], "high")
        self.assertEqual(levels["enforce." + POINTER], "info")
        self.assertIn("review", {f.level for f in enforce.release(self.root)})
        self.assertEqual(self.value(LOG), 1)
        self.assertEqual(self.value(POINTER), 0)

    def test_restart_after_interrupted_verification(self):
        self.set_value(LOG, 0)
        save = guard._save

        def interrupt(store, boot, entries):
            if entries[LOG]["verified"]:
                raise KeyboardInterrupt
            save(store, boot, entries)

        with patch.object(guard, "_save", side_effect=interrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.reconcile()
        self.assertEqual(self.value(LOG), 1)
        self.assertEqual(self.reconcile()["enforce." + LOG], "review")
        self.assertFalse(self.record.exists())
        enforce.release(self.root)
        self.assertEqual(self.value(LOG), 1)

    def test_missing_control_on_release_keeps_only_its_entry_for_retry(self):
        self.set_value(LOG, 0)
        self.set_value(ASLR, 0)
        self.reconcile()
        self.paths[LOG].unlink()
        self.assertIn("high", {f.level for f in enforce.release(self.root)})
        self.assertEqual(self.value(ASLR), 0)
        self.assertEqual(set(json.loads(self.record.read_text())["before"]), {LOG})
        self.set_value(LOG, 1)
        enforce.release(self.root)
        self.assertEqual(self.value(LOG), 0)
        self.assertFalse(self.record.exists())

    def test_unsafe_store_or_conflicting_operation_fails_closed(self):
        self.set_value(LOG, 0)
        with enforce._locked(self.root, True):
            with self.assertRaises(BlockingIOError):
                self.reconcile()
        self.directory.chmod(0o755)
        with self.assertRaises(ValueError):
            self.reconcile()
        self.directory.chmod(0o700)
        self.record.symlink_to(self.paths[LOG])
        with self.assertRaises(OSError):
            self.reconcile()
        self.assertEqual(self.value(LOG), 0)

    def test_stale_or_corrupt_record_blocks_apply_and_release(self):
        self.set_value(LOG, 0)
        self.reconcile()
        self.set_value(POINTER, 0)
        boot = self.boot.read_text().strip()
        entry = {"old": 0, "target": 1, "verified": True}
        for payload in ("[" * 2049, "{", '{"boot":1,"boot":2}',
                        json.dumps({"boot": "wrong", "before": {LOG: entry}}),
                        json.dumps({"boot": boot, "before": {"../path": entry}}),
                        json.dumps({"boot": boot, "before": {LOG: dict(entry, old=False)}}),
                        json.dumps({"boot": boot, "before": {LOG: dict(entry, target=2)}})):
            self.record.write_text(payload)
            for action in (enforce.reconcile, enforce.release):
                with self.assertRaises(ValueError):
                    action(self.root)
        self.assertEqual(self.value(LOG), 1)
        self.assertEqual(self.value(POINTER), 0)
