import tempfile
import unittest
from pathlib import Path

from security_guardian import platform_info


class PlatformEvidence(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.write("proc/self/mountinfo", "1 0 0:7 / / rw - tmpfs tmpfs rw")
        self.write("proc/cmdline", "quiet root=UUID=private-host-disk")
        self.write("proc/cpuinfo", "processor : 0\nflags : fpu nx lm\nserial : private-id")

    def write(self, relative, text):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def scan(self):
        rows = platform_info.scan(self.root)
        self.assertEqual(3, len(rows))
        self.assertTrue(all(row.group == "System" for row in rows))
        self.assertNotIn("private", str(rows))
        return {row.code: row for row in rows}

    def test_explicit_open_platform_labels_without_attestation(self):
        self.write("sys/class/dmi/id/sys_vendor", "LENOVO")
        self.write("sys/class/dmi/id/product_name", "private-7471")
        self.write("sys/class/dmi/id/product_version", "ThinkPad X200")
        self.write("sys/class/dmi/id/bios_vendor", "coreboot")
        self.write("sys/class/dmi/id/bios_version", "Libreboot-2024-private")
        self.write("etc/os-release", 'ID=trisquel\nVERSION_ID="12.0"\nPRETTY_NAME=private')
        self.write("proc/sys/kernel/osrelease", "6.12.5-gnu-private")
        row = self.scan()["platform.identity"]
        self.assertEqual("info", row.level)
        for token in ("Lenovo ThinkPad X200", "Trisquel GNU/Linux 12.0", "Linux 6.12.5-gnu",
                      "Libreboot", "coreboot", "Linux-libre naming hint"):
            self.assertIn(token, row.evidence)
        self.assertIn("cannot verify", row.advice)
        self.assertEqual("ThinkPad X200 / Trisquel GNU/Linux 12.0", platform_info.machine(self.root))

    def test_coreboot_does_not_imply_libreboot_or_a_specific_kernel(self):
        self.write("sys/class/dmi/id/board_name", "X200s")
        self.write("sys/class/dmi/id/bios_vendor", "coreboot")
        self.write("usr/lib/os-release", 'ID="trisquel"\nVERSION_ID=11')
        self.write("proc/sys/kernel/osrelease", "6.8.0-52-generic-private")
        text = self.scan()["platform.identity"].evidence
        self.assertIn("ThinkPad X200s", text)
        self.assertIn("Trisquel", text)
        self.assertIn("6.8.0-52-generic", text)
        self.assertNotIn("Libreboot", text)
        self.assertNotIn("Linux-libre", text)

    def test_unrecognized_labels_and_missing_boot_firmware_are_neutral(self):
        self.write("sys/class/dmi/id/product_version", "ThinkPad private\x1b[2J")
        self.write("sys/class/dmi/id/bios_vendor", "private")
        self.write("etc/os-release", 'ID=private\nVERSION_ID="1234567899"')
        self.write("proc/sys/kernel/osrelease", "private")
        rows = self.scan()
        self.assertTrue(all(r.level == "info" for r in rows.values()))
        self.assertNotIn("1234567899", str(rows))
        self.assertEqual("Linux", platform_info.machine(self.root))

    def test_explicit_protection_overrides_and_nx_flag(self):
        self.write("proc/cmdline", "quiet private=secret mitigations=off noexec=off nopti")
        boot = self.scan()["platform.boot"]
        self.assertEqual("high", boot.level)
        self.assertIn("mitigations=off", boot.evidence)
        self.assertIn("noexec=off", boot.evidence)
        self.assertIn("NX is listed", boot.evidence)
        self.assertNotIn("secret", boot.evidence)

    def test_quoted_values_and_init_arguments_are_excluded(self):
        self.write("proc/cmdline", 'arg="private mitigations=off" label=nokaslr -- nospectre_v2')
        boot = self.scan()["platform.boot"]
        self.assertEqual("info", boot.level)
        self.assertNotIn("mitigations=off", boot.evidence)
        self.assertNotIn("nospectre_v2", boot.evidence)

    def test_absent_or_mixed_nx_flags_do_not_prove_disablement(self):
        for text in ("", "flags : lm sse2", "flags : nx\nflags : lm"):
            self.write("proc/cpuinfo", text)
            row = self.scan()["platform.boot"]
            self.assertIn("inconclusive", row.evidence)
            self.assertNotIn("disabled", row.evidence)

    def test_unavailable_or_malformed_boot_data(self):
        for text in ("", "quiet 'private", "x" * 17000):
            self.write("proc/cmdline", text)
            self.assertEqual("unknown", self.scan()["platform.boot"].level)

    def test_mount_flags_are_per_mount_even_on_one_partition(self):
        self.write("sys/devices/block/sdb/removable", "1")
        self.write("sys/devices/block/sdb/sdb1/partition", "1")
        links = self.root / "sys/dev/block"
        links.mkdir(parents=True)
        (links / "8:17").symlink_to("../../devices/block/sdb/sdb1")
        self.write("proc/self/mountinfo",
                   "1 0 8:17 / /private1 ro,nosuid,nodev shared:2 - vfat /dev/private rw\n"
                   "2 0 8:17 / /private2 rw - vfat /dev/private rw,nosuid,nodev\n")
        row = self.scan()["platform.media"]
        self.assertEqual("review", row.level)
        self.assertIn("2 mounts marked removable", row.evidence)
        self.assertIn("1 missing nosuid, 1 missing nodev", row.evidence)

    def test_explicit_removable_flag_required_and_no_mount_details(self):
        self.write("sys/dev/block/8:0/removable", "0")
        self.write("sys/dev/block/8:16/removable", "1")
        self.write("proc/self/mountinfo",
                   "1 0 8:0 / /private1 rw - ext4 /dev/private rw\n"
                   "2 0 8:16 / /private2 rw,nodev,nosuid - ext4 /dev/private rw\n")
        row = self.scan()["platform.media"]
        self.assertEqual("info", row.level)
        self.assertIn("0 missing nosuid, 0 missing nodev", row.evidence)

    def test_missing_or_untrusted_device_evidence_is_unknown(self):
        self.write("outside/removable", "1")
        parent = self.root / "sys/dev/block"
        parent.mkdir(parents=True)
        (parent / "8:0").symlink_to(self.root / "outside")
        for raw in ("bad", "1 0 8:0 / / rw - ext4 /dev/private rw",
                    "1 0 8:99 / / rw - ext4 /dev/private rw"):
            self.write("proc/self/mountinfo", raw)
            self.assertEqual("unknown", self.scan()["platform.media"].level)
