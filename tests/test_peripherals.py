"""Synthetic sysfs links and attributes. Never enumerate actual devices."""
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from security_guardian import guard, integrity, peripherals


class PeripheralTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        admin = patch.object(guard, "_ADMIN", os.geteuid())
        admin.start()
        self.addCleanup(admin.stop)
        self.state = self.root / "state"
        self.reference = self.state / "peripherals/baseline.json"
        self.usb = self.root / "sys/bus/usb/devices"
        self.usb.mkdir(parents=True)
        self.pci = self.root / "sys/bus/pci/devices"
        self.pci.mkdir(parents=True)
        self.controller = self.root / "sys/devices/pci0000:00/0000:00:1d.0"
        self.hub = self.expose(self.controller / "usb1", authorized_default="1",
                               interface_authorized_default="1")
        self.expose(self.hub / "1-0:1.0")
        for path in self.root.rglob("*"):
            if not path.is_symlink():
                path.chmod(0o700 if path.is_dir() else 0o600)

    def expose(self, path, *, pci=False, **attributes):
        bus = self.pci if pci else self.usb
        path.mkdir(parents=True, mode=0o700)
        (bus / path.name).symlink_to(os.path.relpath(path, bus))
        for key, value in attributes.items():
            (path / key).write_text(value + "\n")
            (path / key).chmod(0o600)
        return path

    def device(self, port="1-1", parent=None, classes=("030101",), authorized="1"):
        path = self.expose((parent or self.hub) / port, authorized=authorized,
                           idVendor="12AB", idProduct="3456", bDeviceClass="00",
                           bNumInterfaces=f"{len(classes):2d}")
        for i, code in enumerate(classes):
            self.expose(path / f"{port}:1.{i}", authorized="1", bInterfaceClass=code[:2],
                        bInterfaceSubClass=code[2:4], bInterfaceProtocol=code[4:])
        return path

    def create(self, replace=False):
        return peripherals.create(self.state, replace=replace, root=self.root)

    def check(self):
        rows = peripherals.check(self.state, root=self.root)
        self.assertEqual(len(rows), len({r.code for r in rows}))
        return {r.code: r for r in rows}

    def test_missing_private_and_unavailable_reference(self):
        self.assertIn("peripherals.missing", self.check())
        self.assertFalse(self.state.exists())
        self.create()
        self.assertEqual(stat.S_IMODE(self.reference.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.reference.parent.stat().st_mode), 0o700)
        with self.assertRaises(ValueError):
            self.create()
        self.reference.chmod(0o644)
        self.assertIn("peripherals.invalid", self.check())
        with self.assertRaises(ValueError):
            self.create(replace=True)

    def test_empty_bus_and_firewire_positive_only(self):
        for link in self.usb.iterdir():
            link.unlink()
        self.create()
        self.assertIn("peripherals.match", self.check())
        pci = self.expose(self.controller.parent / "0000:01:00.0", pci=True, **{"class": "0x030000"})
        self.assertNotIn("peripherals.firewire", self.check())
        (pci / "class").write_text("0x0c0010\n")
        row = self.check()["peripherals.firewire"]
        self.assertEqual(row.level, "info")
        self.assertIn("DMA exposure is unverified", row.evidence)
        self.usb.rmdir()
        before = self.reference.read_bytes()
        self.assertIn("peripherals.unavailable", {r.code for r in self.create(replace=True)})
        self.assertEqual(self.reference.read_bytes(), before)
        self.assertNotIn("peripherals.match", self.check())

    def test_replug_and_reordering_are_quiet_extra_copy_is_reviewed(self):
        self.device(classes=("030101", "080650"))
        self.create()
        before = self.reference.read_bytes()
        for link in self.usb.glob("1-1*"):
            link.unlink()
        self.assertIn("peripherals.match", self.check())
        self.device("1-3", classes=("080650", "030101"))
        self.assertIn("peripherals.match", self.check())
        self.device("1-4", classes=("080650", "030101"))
        row = self.check()["peripherals.added"]
        self.assertEqual(row.level, "review")
        self.assertIn("1 HID", row.evidence)
        self.assertEqual(before, self.reference.read_bytes())
        self.create(replace=True)
        self.assertIn("peripherals.match", self.check())

    def test_new_composite_network_and_hid_functions(self):
        path = self.device(classes=("080650",))
        self.create()
        self.expose(path / "1-1:1.1", authorized="1", bInterfaceClass="03",
                    bInterfaceSubClass="01", bInterfaceProtocol="01")
        self.expose(path / "1-1:1.2", authorized="1", bInterfaceClass="02",
                    bInterfaceSubClass="0D", bInterfaceProtocol="00")
        (path / "bNumInterfaces").write_text(" 3\n")
        row = self.check()["peripherals.added"]
        self.assertIn("1 HID, 1 network", row.evidence)
        self.assertIn("1 composite", row.evidence)
        self.assertIn("1 known", row.evidence)

    def test_deny_state_and_nested_hubs(self):
        path = self.device(classes=("090000",))
        nested = self.device("1-1.3", path, classes=("030101", "e00103"))
        (nested / "1-1.3:1.0/authorized").write_text("0\n")
        self.device("1-2", authorized="0", classes=())
        self.create()
        evidence = self.check()["peripherals.inventory"].evidence
        self.assertIn("0 HID, 1 network", evidence)
        self.assertIn("1 unauthorized device and 1 unauthorized interface", evidence)
        (nested / "1-1.3:1.0/authorized").write_text("1\n")
        self.assertIn("peripherals.added", self.check())

    def test_no_identifiers_or_labels_read_or_emitted(self):
        path = self.device(classes=("ff0000",))
        iface = path / "1-1:1.0"
        for attr in ("product", "manufacturer", "serial", "configuration"):
            (path / attr).write_text("PRIVATE-DEVICE\033[2J")
        (iface / "net/PRIVATE-IFACE").mkdir(parents=True)
        (iface / "net/PRIVATE-IFACE/address").write_text("PRIVATE-MAC")
        with patch.object(guard, "_file", wraps=guard._file) as reads:
            results = self.create() + list(self.check().values())
        opened = {call.args[1] for call in reads.call_args_list}
        self.assertFalse(opened & {"product", "configuration", "manufacturer", "serial", "address"})
        self.assertIn("1 network", str(results))
        self.assertNotIn("PRIVATE", str(results))
        self.assertNotIn("12ab", str(results))
        self.assertNotIn(b"PRIVATE", self.reference.read_bytes())
        self.assertNotIn(b"1-1:1.0", self.reference.read_bytes())

    def test_more_permissive_defaults_reviewed_and_tightening_quiet(self):
        default = self.hub / "authorized_default"
        default.write_text("2\n")
        self.create()
        default.write_text("0\n")
        self.assertNotIn("peripherals.relaxed", self.check())
        default.write_text("1\n")
        self.assertEqual(self.check()["peripherals.relaxed"].level, "review")
        default.write_text("2\n")
        interfaces = self.hub / "interface_authorized_default"
        interfaces.write_text("0\n")
        self.create(replace=True)
        interfaces.write_text("1\n")
        self.assertIn("peripherals.relaxed", self.check())

    def test_vendor_interface_gaining_network_child_is_reviewed(self):
        path = self.device(classes=("ff0000",))
        self.create()
        net = path / "1-1:1.0/net"
        net.mkdir(mode=0o700)
        self.assertIn("1 network indicator", self.check()["peripherals.added"].evidence)
        net.rmdir()
        net.symlink_to(self.root)
        self.assertIn("peripherals.unavailable", self.check())

    def test_unstable_links_do_not_replace_reference(self):
        self.create()
        previous = self.reference.read_bytes()
        self.device()
        original = peripherals._links
        observed = []

        def unplug(bus, kind):
            links = original(bus, kind)
            if kind == "usb" and not observed:
                observed.append(True)
                (self.usb / "1-1:1.0").unlink()
            return links

        with patch.object(peripherals, "_links", side_effect=unplug):
            rows = self.create(replace=True)
        self.assertIn("peripherals.unavailable", {r.code for r in rows})
        self.assertEqual(previous, self.reference.read_bytes())

    def test_unsafe_links_and_wrong_parent_cannot_be_enrolled(self):
        self.device()
        link = self.usb / "1-1:1.0"
        for target in ("/sys/devices/1-1:1.0", "../../../devices/usb2/1-1:1.0",
                       "../../../devices/../secret/1-1:1.0", "../../../devices/x/1-1:1.1"):
            link.unlink()
            link.symlink_to(target)
            self.assertIn("peripherals.unavailable", {r.code for r in self.create()})
            self.assertFalse(self.reference.exists())
        (self.usb / "PRIVATE-NAME").symlink_to("missing")
        self.assertNotIn("PRIVATE", str(self.check()))

    def test_symlinked_device_ancestors_or_attributes_refused(self):
        path = self.device()
        saved = self.controller.rename(self.root / "elsewhere")
        self.controller.symlink_to(saved)
        self.assertIn("peripherals.unavailable", self.check())
        self.controller.unlink()
        saved.rename(self.controller)
        (path / "authorized").unlink()
        (path / "authorized").symlink_to(path / "1-1:1.0/authorized")
        self.assertIn("peripherals.unavailable", self.check())
        (path / "authorized").unlink()
        os.mkfifo(path / "authorized")
        self.assertIn("peripherals.unavailable", self.check())

    def test_bad_values_partial_inventory_and_scan_bound(self):
        path = self.device()
        self.create()
        before = self.reference.read_bytes()
        for value in ("99", "X", "PRIVATE" * 3000):
            (path / "bNumInterfaces").write_text(value)
            rows = self.check()
            self.assertIn("peripherals.unavailable", rows)
            self.assertNotIn("peripherals.match", rows)
            self.assertNotIn("PRIVATE", str(rows))
        (path / "bNumInterfaces").write_text("1\n")
        with patch.object(peripherals, "_LIMIT", 3):
            self.assertIn("peripherals.unavailable", {r.code for r in self.create(replace=True)})
        self.assertEqual(self.reference.read_bytes(), before)

    def test_corrupt_oversized_or_foreign_inventory_is_untrusted(self):
        self.create()
        data = json.loads(self.reference.read_bytes())["snapshot"]
        for raw in (b"{}", b" " * 17000, integrity._encode(dict(data, uid=os.geteuid() + 1)),
                    integrity._encode(dict(data, profiles=["PRIVATE-DESCRIPTOR"])),
                    integrity._encode(dict(data, defaults=["10", "99"]))):
            self.reference.write_bytes(raw)
            rows = self.check()
            self.assertIn("peripherals.invalid", rows)
            self.assertNotIn("peripherals.match", rows)
            self.assertNotIn("PRIVATE", str(rows))
