import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from security_guardian.host import scan


CPU = "sys/devices/system/cpu/vulnerabilities/"
PROFILES = "sys/kernel/security/apparmor/profiles"
MOUNTINFO = "proc/self/mountinfo"
SWAPS = "Filename Type Size Used Priority\n"


class HostTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def write(self, relative, content):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def get(self, key):
        return next(item for item in scan(self.root) if item.code == "host." + key)

    def test_empty_root_never_reads_the_host(self):
        results = scan(self.root)
        self.assertEqual(len(results), 10)
        self.assertEqual({item.level for item in results}, {"unknown"})

    def test_vulnerable_even_with_partial_mitigation(self):
        self.write(CPU + "spectre_v1", "Mitigation: barriers\n")
        self.write(CPU + "l1tf", "Not affected\n")
        self.assertEqual(self.get("cpu").level, "ok")
        self.write(CPU + "mds", "Mitigation: Clear CPU buffers; SMT vulnerable\n")
        result = self.get("cpu")
        self.assertEqual(result.level, "review")
        self.assertIn("mds", result.evidence)
        self.write(CPU + "mds", "Mitigation: Clear CPU buffers; SMT Host state unknown")
        self.assertEqual(self.get("cpu").level, "unknown")

    def test_apparmor_enabled_is_not_equivalent_to_enforcement(self):
        enabled = self.write("sys/module/apparmor/parameters/enabled", "Y\n")
        self.assertEqual(self.get("apparmor").level, "unknown")
        self.write(PROFILES, "/bin/example (complain)\n")
        self.assertEqual(self.get("apparmor").level, "review")
        self.write(PROFILES, "/bin/example (enforce)\n")
        self.assertEqual(self.get("apparmor").level, "ok")
        enabled.write_text("N")
        self.assertEqual(self.get("apparmor").level, "review")

    def test_privileged_identity_names_and_hashes_are_not_reported(self):
        root = "root:x:0:0:root:/root:/bin/sh\n"
        self.write("etc/passwd", root)
        self.assertEqual(self.get("uid0").level, "ok")
        self.write("etc/passwd", root + "private-person:secret:00:1::/:/bin/bash\n")
        result = self.get("uid0")
        self.assertEqual(result.level, "high")
        self.assertNotIn("private-person", str(result))
        self.assertNotIn("secret", str(result))
        self.write("etc/passwd", root + "malformed")
        self.assertEqual(self.get("uid0").level, "unknown")

    def test_no_fifo_symlink_or_unbounded_reads(self):
        path = self.write("etc/passwd", "root:x:0:0:root:/root:/bin/sh\n" + "a" * 262144)
        self.assertEqual(self.get("uid0").level, "unknown")
        path.unlink()
        os.mkfifo(path)
        self.assertEqual(self.get("uid0").level, "unknown")
        path.unlink()
        path.symlink_to("/etc/passwd")
        self.assertEqual(self.get("uid0").level, "unknown")
        path.unlink()
        path.parent.rmdir()
        path.parent.symlink_to("/etc")
        self.assertEqual(self.get("uid0").level, "unknown")

    def test_account_modes(self):
        original = Path.lstat

        def emulate_root(path):
            values = list(original(path))
            values[4] = 0
            values[5] = 42 if path.name.endswith("shadow") else 0
            return os.stat_result(values)

        for name in ("passwd", "group", "shadow", "gshadow", "sudoers"):
            self.write("etc/" + name, "").chmod(0o640)
        groups = self.write("etc/group", "shadow:x:42:\n")
        with patch.object(Path, "lstat", emulate_root):
            self.assertEqual(self.get("file-modes").level, "ok")
            groups.write_text("users:x:42:\n")
            self.assertEqual(self.get("file-modes").level, "high")
            groups.write_text("shadow:x:42:\n")
            (self.root / "etc/shadow").chmod(0o644)
            self.assertEqual(self.get("file-modes").level, "high")
            self.write("proc/self/uid_map", "1000 0 1\n")
            self.assertEqual(self.get("file-modes").level, "high")
            (self.root / "etc/shadow").chmod(0o640)
            self.assertEqual(self.get("file-modes").level, "unknown")

    def test_release_age_is_evidence_only(self):
        release = self.write("var/lib/apt/lists/example_InRelease", "metadata")
        self.assertEqual(self.get("apt").level, "info")
        old = time.time() - 8 * 86400
        os.utime(release, (old, old))
        self.write("var/lib/apt/lists/lock", "newer")
        self.assertEqual(self.get("apt").level, "review")
        future = time.time() + 3600
        os.utime(release, (future, future))
        self.assertEqual(self.get("apt").level, "unknown")
        reboot = self.write("run/reboot-required", "")
        self.assertEqual(self.get("reboot").level, "review")
        reboot.unlink()
        self.assertEqual(self.get("reboot").level, "info")

    def test_lvm_over_dm_crypt_and_mixed_paths(self):
        self.write(MOUNTINFO, "42 1 253:1 / / rw - ext4 /dev/mapper/vg-root rw\n")
        link = self.root / "sys/dev/block/253:1"
        link.parent.mkdir(parents=True)
        link.symlink_to("../../devices/dm-1")
        self.write("sys/devices/dm-1/dm/uuid", "LVM-example")
        self.write("sys/devices/dm-0/dm/uuid", "CRYPT-LUKS2-example")
        slaves = self.root / "sys/devices/dm-1/slaves"
        slaves.mkdir()
        (slaves / "dm-0").symlink_to("../../dm-0")
        self.assertEqual(self.get("root-crypt").level, "ok")
        (slaves / "sda1").mkdir()
        self.assertEqual(self.get("root-crypt").level, "review")
        (slaves / "sda1").rmdir()
        (slaves / "loop").symlink_to("..")
        self.assertEqual(self.get("root-crypt").level, "unknown")

    def test_no_assumptions_about_virtual_mounts(self):
        self.write(MOUNTINFO, "42 1 0:31 / / rw - overlay overlay rw\n")
        self.assertEqual(self.get("root-crypt").level, "unknown")
        self.write(MOUNTINFO, "42 1 8:1 / / rw - ext4 /dev/sda1 rw\n")
        path = self.root / "sys/dev/block/8:1"
        path.parent.mkdir(parents=True)
        path.symlink_to("/tmp")
        self.assertEqual(self.get("root-crypt").level, "unknown")

    def test_swap_layouts(self):
        self.write("proc/swaps", SWAPS)
        self.assertEqual(self.get("swap").level, "ok")
        self.write("proc/swaps", SWAPS + "/swapfile file 100 0 -2\n")
        self.assertEqual(self.get("swap").level, "unknown")
        self.write("proc/swaps", SWAPS + "/dev/dm-0 partition 100 0 -2\n")
        self.write("sys/class/block/dm-0/dm/uuid", "CRYPT-PLAIN-cryptswap")
        self.assertEqual(self.get("swap").level, "ok")
        self.write("proc/swaps", SWAPS + "/dev/sda3 partition 100 0 -2\n")
        (self.root / "sys/class/block/sda3").mkdir()
        self.assertEqual(self.get("swap").level, "review")

    @patch("security_guardian.host.pwd.getpwuid")
    def test_shared_write_access_on_user_startup_files(self, account):
        account.return_value.pw_dir = "/home/local"
        home = self.root / "home/local"
        ssh = home / ".ssh"
        ssh.mkdir(parents=True)
        home.chmod(0o750)
        ssh.chmod(0o700)
        access = self.write("home/local/.ssh/authorized_keys", "private fixture")
        access.chmod(0o600)
        self.assertEqual(self.get("user-access").level, "ok")
        access.chmod(0o620)
        result = self.get("user-access")
        self.assertEqual(result.level, "high")
        self.assertIn("authorized_keys", result.evidence)
        self.assertNotIn("private fixture", result.evidence)
        access.unlink()
        ssh.rmdir()
        ssh.symlink_to("/etc")
        self.assertEqual(self.get("user-access").level, "unknown")

    def test_advisory_kernel_controls(self):
        prefix = "proc/sys/kernel/"
        for path in ("dmesg_restrict", "kptr_restrict", "yama/ptrace_scope",
                     "unprivileged_bpf_disabled"):
            self.write(prefix + path, "1\n")
        self.assertEqual(self.get("isolation").level, "ok")
        self.write(prefix + "unprivileged_bpf_disabled", "2\n")
        self.assertEqual(self.get("isolation").level, "ok")
        self.write(prefix + "kptr_restrict", "3\n")
        self.assertEqual(self.get("isolation").level, "unknown")
        self.write(prefix + "yama/ptrace_scope", "0\n")
        result = self.get("isolation")
        self.assertEqual(result.level, "review")
        self.assertIn("ptrace_scope", result.evidence)
        self.assertIn("kptr_restrict", result.evidence)
