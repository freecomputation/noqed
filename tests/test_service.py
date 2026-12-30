"""Validate generated units and boot notifications without installing anything."""
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from security_guardian import bundle, cli, deploy, units
from security_guardian.model import Finding


class ServiceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def test_reproducible_bundle_and_read_only_entry_points(self):
        app = self.root / "security-guardian"
        app.write_bytes(bundle.build())
        self.assertEqual(app.read_bytes(), bundle.build())
        app.chmod(0o755)
        for command in ("setup", "update", "rollback", "disable"):
            proc = subprocess.run([str(app), command, "--json"], check=True, cwd="/",
                                  capture_output=True, text=True, timeout=10)
            self.assertEqual(json.loads(proc.stdout)["findings"][0]["code"], "service.preview")

    def test_root_and_account_service_permissions(self):
        specs = units.definitions(1001, True)
        self.assertNotIn(units.HOME, units.definitions())
        self.assertIn(b"agent --firewall", specs[units.MAIN])
        self.assertIn(b"WatchdogSec=120s", specs[units.MAIN])
        self.assertIn(b"User=1001", specs[units.HOME])
        self.assertIn(b"After=local-fs.target security-guardian.service", specs[units.HOME])
        self.assertNotIn(b"ProtectKernelModules=yes", specs["security-guardian-packages.service"])
        self.assertIn(b"SystemCallFilter=~@module", specs["security-guardian-packages.service"])
        self.assertIn(b"ProtectKernelModules=yes", specs[units.MAIN])
        self.assertNotIn(b"CAP_NET_ADMIN", specs[units.HOME])
        for name, body in specs.items():
            self.assertNotIn(b"CAP_SYS_ADMIN", body)
            if name.endswith(".service"):
                self.assertIn(b"ProtectSystem=strict", body)
                self.assertIn(b"NoNewPrivileges=yes", body)
                self.assertIn(b"IPAddressDeny=any", body)
            else:
                self.assertIn(b"Persistent=yes", body)
        for uid in ("root", 0, True, -1, 2**32):
            with self.assertRaises(ValueError):
                units.definitions(uid)

    @unittest.skipUnless(shutil.which("systemd-analyze"), "systemd tools unavailable")
    def test_validate_systemd_units_without_loading_them(self):
        executable = self.root / "security-guardian"
        executable.write_bytes(bundle.build())
        executable.chmod(0o755)
        paths = []
        for name, content in units.definitions(1000, True).items():
            path = self.root / name
            path.write_bytes(content.replace(units.APP.encode(), os.fsencode(executable)))
            paths.append(str(path))
        proc = subprocess.run(["systemd-analyze", "verify", *paths], capture_output=True,
                              text=True, timeout=15)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        # systemd also parses unrelated installed units (e.g. snapd on Jammy).
        # Fail on any unknown key in the generated units.
        for line in proc.stderr.splitlines():
            if any(name in line for name in units.definitions(1000, True)):
                self.assertNotIn("Unknown key", line)

    def test_maintenance_reports_only_summary(self):
        item = Finding("dpkg.test", "Updates", "high", "Package mismatch", "private", "sensitive")
        with patch("security_guardian.packages.verify", return_value=[item]), redirect_stdout(StringIO()) as out:
            self.assertEqual(cli.main(["maintenance", "packages"]), 1)
        self.assertIn("Package mismatch", out.getvalue())
        self.assertNotIn("private", out.getvalue())
        self.assertNotIn("sensitive", out.getvalue())

    def test_no_activation_without_explicit_apply(self):
        with patch.object(deploy, "setup") as apply, redirect_stdout(StringIO()):
            self.assertEqual(cli.main(["setup", "--firewall"]), 0)
            apply.assert_not_called()
            apply.return_value = []
            self.assertEqual(cli.main(["setup", "--firewall", "--apply"]), 0)
            apply.assert_called_once_with(True)

    def test_readiness_watchdog_and_stop_over_real_local_socket(self):
        # The child only runs synthetic readings. It has no entry point to a real repair.
        address = str(self.root / "notify")
        try:
            server = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        except PermissionError:
            self.skipTest("Local UNIX datagrams denied in this environment")
        self.addCleanup(server.close)
        server.bind(address)
        server.settimeout(8)
        code = """
from unittest.mock import patch
from security_guardian import daemon
from security_guardian.engine import Report
from security_guardian.model import Finding
import time

class Idle:
    def __enter__(self): return self
    def __exit__(self,*args): pass
    def ready(self,delay):
        time.sleep(delay)
        return False

with patch.object(daemon.os, 'geteuid', return_value=0), patch.object(daemon, 'Activity', Idle), \\
        patch.object(daemon, '_kernel', return_value=[]), patch.object(daemon, '_firewall', return_value=[]), \\
        patch.object(daemon, 'Monitor') as monitor:
    row = Finding('health', 'System', 'ok', 'Synthetic reading', 'read', 'none')
    monitor.return_value.collect.return_value = Report('fixture', 1, 'root', [row])
    raise SystemExit(daemon.serve(firewall=True))
"""
        env = {"PATH": "/usr/bin:/bin", "NOTIFY_SOCKET": address, "WATCHDOG_USEC": "1500000"}
        with subprocess.Popen([sys.executable, "-B", "-c", code], env=env,
                              cwd=Path(__file__).resolve().parents[1]) as proc:
            try:
                self.assertIn(b"Starting", server.recv(1024))
                self.assertIn(b"READY=1", server.recv(1024))
                self.assertEqual(b"WATCHDOG=1", server.recv(1024))
                proc.send_signal(signal.SIGTERM)
                self.assertIn(b"STOPPING=1", server.recv(1024))
                self.assertEqual(proc.wait(timeout=5), 0)
            finally:
                if proc.poll() is None:
                    proc.kill()
