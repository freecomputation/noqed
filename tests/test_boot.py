import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from security_guardian import boot, integrity


class BootInventory(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.volume = self.root / "boot"
        self.state = self.root / "state"
        self.reference = self.state / "boot/baseline.json"

    def write(self, relative, data=b"private fixture contents"):
        path = self.volume / relative
        path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        path.write_bytes(data)
        path.chmod(0o644)
        return path

    def populate(self):
        for path in ("vmlinuz-6.8.0-gnu", "initrd.img-6.8.0-gnu", "System.map-6.8.0-gnu",
                     "config-6.8.0-gnu", "grub/grub.cfg", "grub/grubenv", "grub/custom.cfg",
                     "grub/i386-pc/core.img", "grub/i386-pc/normal.mod", "grub/i386-pc/moddep.lst"):
            self.write(path)

    def create(self, replace=False):
        return {row.code: row for row in boot.create(self.state, root=self.root, replace=replace)}

    def check(self):
        return {row.code: row for row in boot.check(self.state, root=self.root)}

    def test_missing_and_empty_volumes_do_not_write_or_interrupt_setup(self):
        self.assertEqual({"boot.missing"}, set(self.check()))
        self.assertEqual({"boot.unavailable"}, set(self.create()))
        self.volume.mkdir()
        self.assertEqual("unknown", self.create()["boot.unavailable"].level)
        self.assertFalse(self.state.exists())

    def test_private_independent_reference_and_unchanged_images(self):
        self.populate()
        (self.root / "etc").mkdir()
        (self.root / "etc/passwd").write_bytes(b"test")
        integrity.create(self.state, root=self.root)
        other = self.state / "baseline.json"
        saved = other.read_bytes()
        self.assertEqual({"boot.saved"}, set(self.create()))
        self.assertEqual("ok", self.check()["boot.match"].level)
        self.assertEqual(0o600, stat.S_IMODE(self.reference.stat().st_mode))
        self.assertEqual(0o700, stat.S_IMODE(self.reference.parent.stat().st_mode))
        self.assertEqual(saved, other.read_bytes())
        self.assertNotIn(b"private fixture contents", self.reference.read_bytes())

    def test_changes_to_kernel_initial_ram_disk_map_config_and_grub(self):
        self.populate()
        self.create()
        saved = self.reference.read_bytes()
        self.write("vmlinuz-6.8.0-gnu", b"private fixture contents"[::-1])
        self.write("initrd.img-6.8.0-gnu", b"replacement")
        self.write("grub/i386-pc/core.img", b"replacement")
        self.write("grub/grub.cfg", b"replacement")
        (self.volume / "config-6.8.0-gnu").chmod(0o600)
        (self.volume / "System.map-6.8.0-gnu").unlink()
        self.write("initramfs-6.12-gnu.img")
        results = self.check()
        self.assertEqual("high", results["boot.changed"].level)
        for detail in ("vmlinuz", "initrd.img", "core.img", "grub.cfg", "mode 0644 -> 0600"):
            self.assertIn(detail, results["boot.changed"].evidence)
        self.assertIn("initramfs", results["boot.added"].evidence)
        self.assertIn("System.map", results["boot.removed"].evidence)
        with self.assertRaises(ValueError):
            self.create()
        self.assertEqual(saved, self.reference.read_bytes())
        self.create(replace=True)
        self.assertIn("boot.match", self.check())

    def test_grub_environment_change_is_review_only(self):
        self.populate()
        self.create()
        self.write("grub/grubenv", b"next entry")
        results = self.check()
        self.assertEqual({"boot.environment"}, set(results))
        self.assertEqual("review", results["boot.environment"].level)

    def test_no_unselected_content_and_no_external_links_followed(self):
        self.populate()
        self.write("misc/home/private")
        self.write("grub/unrelated/vmlinuz")
        outside = self.root / "private-target"
        outside.write_bytes(b"untrusted data")
        (self.volume / "vmlinuz").symlink_to("vmlinuz-6.8.0-gnu")
        (self.volume / "initrd.img").symlink_to("/boot/initrd.img-6.8.0-gnu")
        self.create()
        self.assertIn("boot.match", self.check())
        self.assertNotIn(b"private", self.reference.read_bytes())
        (self.volume / "vmlinuz").unlink()
        (self.volume / "vmlinuz").symlink_to(outside)
        results = self.check()
        self.assertIn("link target", results["boot.changed"].evidence)
        self.assertIn("boot.coverage", results)
        self.assertNotIn("private-target", str(results))

    def test_missing_volume_preserves_previous_reference(self):
        self.populate()
        self.create()
        saved = self.reference.read_bytes()
        self.volume.rename(self.root / "unmounted")
        self.assertEqual({"boot.coverage"}, set(self.check()))
        self.assertIn("boot.unavailable", self.create(replace=True))
        self.assertEqual(saved, self.reference.read_bytes())

    def test_partial_layout_records_and_retains_unknown(self):
        self.write("vmlinuz")
        self.assertIn("boot.coverage", self.create())
        self.write("initramfs.img")
        self.write("libreboot_grub.cfg")
        self.assertIn("boot.coverage", self.check())
        self.create(replace=True)
        self.assertEqual({"boot.match"}, set(self.check()))

    def test_untrusted_directory_and_file_permissions(self):
        self.populate()
        self.create()
        (self.volume / "grub").chmod(0o777)
        (self.volume / "vmlinuz-6.8.0-gnu").chmod(0o666)
        results = self.check()
        self.assertEqual("high", results["boot.permissions"].level)
        self.assertIn("/boot/grub", results["boot.permissions"].evidence)
        self.assertIn("boot.coverage", results)
        self.assertNotIn("boot.removed", results)

    def test_symlink_directory_and_special_file_never_opened(self):
        self.populate()
        self.create()
        target = self.root / "other"
        (self.volume / "grub").rename(target)
        (self.volume / "grub").symlink_to(target)
        os.mkfifo(self.volume / "initrd.img-alt")
        results = self.check()
        self.assertIn("boot.coverage", results)
        self.assertIn("unexpected file type", results["boot.coverage"].evidence)
        self.assertNotIn("boot.removed", results)

    def test_incomplete_reads_do_not_imply_missing_images(self):
        self.populate()
        self.create()
        for failure in (PermissionError(), FileNotFoundError(), ValueError("unstable file")):
            with self.subTest(error=failure), patch.object(integrity, "_digest", side_effect=failure):
                self.assertEqual({"boot.coverage"}, set(self.check()))

    def test_inventory_limits_preserve_prior_copy(self):
        self.populate()
        self.create()
        saved = self.reference.read_bytes()
        prior_count = len(json.loads(saved)["snapshot"]["entries"])
        self.write("vmlinuz-added")
        for budget in ("_MAX_NAMES", "_MAX_RECORDS", "_MAX_TOTAL", "_MAX_FILE"):
            limit = prior_count if budget == "_MAX_RECORDS" else 1
            with self.subTest(budget=budget), patch.object(boot, budget, limit):
                self.assertIn("boot.unavailable", self.create(replace=True))
                self.assertIn("boot.coverage", self.check())
                self.assertEqual(saved, self.reference.read_bytes())

    def test_malformed_untrusted_or_substituted_reference(self):
        self.populate()
        self.create()
        original = self.reference.read_bytes()
        self.reference.chmod(0o644)
        self.assertIn("boot.invalid", self.check())
        self.reference.chmod(0o600)
        other = json.loads(original)["snapshot"]
        other["entries"]["/etc/passwd"] = other["entries"]["/boot/grub/grub.cfg"]
        for data in (b"{}", original[:-4], integrity._encode(other)):
            self.reference.write_bytes(data)
            self.assertEqual({"boot.invalid"}, set(self.check()))
        self.reference.unlink()
        self.reference.symlink_to(self.volume / "grub/grub.cfg")
        self.assertEqual({"boot.invalid"}, set(self.check()))
        with self.assertRaises(ValueError):
            self.create(replace=True)

    def test_terminal_characters_escaped_in_additions(self):
        self.populate()
        self.create()
        self.write("config-\x1b[2J\n")
        evidence = self.check()["boot.added"].evidence
        self.assertNotIn("\x1b", evidence)
        self.assertNotIn("\n", evidence)
