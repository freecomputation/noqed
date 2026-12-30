"""Exercise the installer in an isolated tree with no system or policy commands."""
import hashlib
import io
import json
import os
import stat
import tempfile
import unittest
from contextlib import ExitStack, redirect_stderr
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import call, patch

from security_guardian import deploy, enforce, firewall, guard, units
from security_guardian.model import Finding


FAILURE = Finding("test.degraded", "Kernel", "high", "Test failure", "fixture", "fixture")


class DeployTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.system = self.root.joinpath(*deploy.SYSTEM)
        self.system.mkdir(parents=True)
        (self.root / "run/systemd/system").mkdir(parents=True)
        self.store = self.root.joinpath(*deploy.STORE)
        self.app = self.store / deploy.CURRENT
        self.previous = self.store / deploy.PREVIOUS
        self.meta = self.store / deploy.META
        self.active, self.enabled, self.overrides = set(), set(), {}
        self.fail_once = None

        def mock(module, name, **options):
            return stack.enter_context(patch.object(module, name, **options))

        stack.enter_context(patch("subprocess.Popen", side_effect=AssertionError("live process")))
        stack.enter_context(patch.dict(os.environ, {}, clear=True))
        stack.enter_context(patch.object(deploy, "ROOT", self.root))
        stack.enter_context(patch.object(guard, "_ADMIN", os.geteuid()))
        stack.enter_context(redirect_stderr(io.StringIO()))
        self.confirm = stack.enter_context(patch("builtins.input", return_value="LOCAL"))
        self.tty = mock(os, "isatty", return_value=True)
        self.user = mock(deploy.pwd, "getpwuid", return_value=SimpleNamespace(
            pw_uid=1001, pw_gid=1001, pw_dir="/home/fixture"))
        self.ctl = mock(deploy, "_ctl", side_effect=self.control)
        self.info = mock(deploy, "_unit_info", side_effect=self.unit_info)
        self.bootstrap = mock(deploy, "_bootstrap", side_effect=lambda uid: [])
        self.run = mock(deploy, "run", return_value="security-guardian fixture")
        self.build = mock(deploy.bundle, "build", return_value=b"first")
        self.kernel = mock(enforce, "reconcile", return_value=[])
        self.restore = mock(enforce, "release", return_value=[])
        self.preflight = mock(firewall, "preflight")
        self.network = mock(firewall, "reconcile", return_value=[])
        self.remove = mock(firewall, "release", side_effect=lambda: [])

    def control(self, command, *names):
        if self.fail_once == command:
            self.fail_once = None
            raise OSError("simulated " + command + " failure")
        if command == "enable":
            self.enabled.update(names)
        elif command in ("start", "restart"):
            self.active.update(names)
        elif command == "stop":
            self.active.difference_update(names)
        elif command == "disable":
            self.enabled.difference_update(names)
            if "--now" in names:
                self.active.difference_update(names)
        elif command != "daemon-reload":
            self.fail("Unexpected manager command " + command)
        return ""

    def unit_info(self, name):
        return {"FragmentPath": "/etc/systemd/system/" + name, "DropInPaths": "",
                "ActiveState": "active" if name in self.active else "inactive",
                "UnitFileState": "enabled" if name in self.enabled else "disabled",
                "StatusText": "", "Result": "success", **self.overrides.get(name, {})}

    def installed(self, content):
        self.assertEqual(self.app.read_bytes(), content)
        self.assertEqual(stat.S_IMODE(self.app.stat().st_mode), 0o755)
        self.assertEqual(stat.S_IMODE(self.meta.stat().st_mode), 0o644)
        info = json.loads(self.meta.read_bytes())
        self.assertEqual(info["sha256"], hashlib.sha256(content).hexdigest())
        self.assertFalse(list(self.store.glob(".security-guardian-*")))
        return info

    def test_previews_and_unprivileged_requests_cannot_change_the_system(self):
        with patch.object(guard, "_ADMIN", os.geteuid() + 1):
            for command in ("setup", "disable", "update", "rollback"):
                self.assertEqual(deploy.preview(command)[0].code, "service.preview")
            for action in (lambda: deploy.setup(False), deploy.disable, deploy.update,
                           lambda: deploy.update(rollback=True)):
                with self.assertRaises(PermissionError):
                    action()
        self.assertFalse(self.store.exists())
        for command in (self.ctl, self.bootstrap, self.run, self.kernel, self.network):
            command.assert_not_called()

    def test_previous_layout_blocks_parallel_setup(self):
        for marker in deploy.PREVIOUS_LAYOUT:
            with self.subTest(marker=marker):
                path = self.root / marker
                path.parent.mkdir(parents=True, exist_ok=True)
                path.symlink_to("missing")
                with self.assertRaisesRegex(ValueError, "Earlier installation"):
                    deploy.setup(False)
                self.assertTrue(path.is_symlink())
                self.assertFalse(self.store.exists())
                path.unlink()
        for command in (self.ctl, self.bootstrap, self.kernel, self.network):
            command.assert_not_called()

    def test_setup_desktop_account_and_repeat_without_relearning(self):
        os.environ["SUDO_UID"] = "1001"
        deploy.setup(False)
        expected = set(units.enabled(1001))
        self.assertEqual(self.active, expected)
        self.assertEqual(self.enabled, expected)
        self.assertEqual(self.installed(b"first")["uid"], 1001)
        for name, content in units.definitions(1001, False).items():
            path = self.system / name
            self.assertEqual(path.read_bytes(), content)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o644)
        self.assertIn(b"User=1001", (self.system / units.HOME).read_bytes())
        self.build.return_value = b"second"
        deploy.setup(False)
        self.installed(b"first")
        self.bootstrap.assert_called_once_with(1001)
        self.kernel.assert_called_once()
        self.network.assert_not_called()
        self.confirm.assert_not_called()

    def test_invalid_invoking_account_fails_before_install(self):
        os.environ["SUDO_UID"] = "1001"
        self.user.return_value.pw_gid = 0
        with self.assertRaises(ValueError):
            deploy.setup(False)
        self.assertFalse(self.app.exists())
        self.bootstrap.assert_not_called()
        self.ctl.assert_not_called()

    def test_firewall_requires_tty_local_session_and_acknowledgement(self):
        self.tty.return_value = False
        with self.assertRaises(PermissionError):
            deploy.setup(True)
        self.tty.return_value = True
        with patch.dict(os.environ, {"SSH_CONNECTION": "remote"}):
            with self.assertRaises(PermissionError):
                deploy.setup(True)
        self.confirm.return_value = "no"
        with self.assertRaises(ValueError):
            deploy.setup(True)
        self.preflight.assert_not_called()
        self.confirm.return_value = "LOCAL"
        self.preflight.side_effect = OSError("preflight")
        with self.assertRaises(OSError):
            deploy.setup(True)
        self.assertFalse(self.app.exists())
        self.network.assert_not_called()
        self.ctl.assert_not_called()

    def test_status_rejects_external_overrides_even_when_files_are_intact(self):
        deploy.setup(False)
        self.overrides["security-guardian-packages.service"] = {"DropInPaths": "/etc/example.conf"}
        row = deploy.status()[0]
        self.assertEqual(row.code, "service.source")
        self.assertEqual(row.level, "high")

    def test_fresh_setup_does_not_adopt_a_preexisting_filter(self):
        self.preflight.side_effect = ValueError("already owned")
        with self.assertRaises(ValueError):
            deploy.setup(True)
        self.preflight.assert_called_once_with(fresh=True)
        self.assertFalse(self.app.exists())
        self.remove.assert_not_called()

    def test_firewall_choice_is_retained_on_disable(self):
        deploy.setup(True)
        self.assertIs(self.installed(b"first")["firewall"], True)
        self.assertIn(b"agent --firewall", (self.system / units.MAIN).read_bytes())
        self.preflight.assert_called_once()
        self.network.assert_called_once()
        with self.assertRaises(ValueError):
            deploy.setup(False)
        self.active.update(f"security-guardian-{task}.service" for task in units.TASKS)
        deploy.disable()
        self.assertFalse(self.enabled or self.active)
        self.remove.assert_called_once()
        self.restore.assert_called_once()
        self.installed(b"first")

    def test_degraded_kernel_remains_visible(self):
        self.kernel.return_value = [FAILURE]
        rows = deploy.setup(False)
        self.assertIn(FAILURE, rows)
        self.assertIn(units.MAIN, self.active)

    def test_firewall_failure_rolls_back_without_starting(self):
        self.network.return_value = [FAILURE]
        with self.assertRaises(OSError):
            deploy.setup(True)
        self.assertFalse(self.active or self.enabled)
        self.assertNotIn("start", [action.args[0] for action in self.ctl.call_args_list])
        self.remove.assert_called_once()
        self.restore.assert_called_once()

    def test_bootstrap_failure_does_not_release_unrelated_policy(self):
        self.bootstrap.side_effect = ValueError("invalid baseline")
        with self.assertRaises(OSError):
            deploy.setup(False)
        self.assertFalse(self.active or self.enabled)
        self.kernel.assert_not_called()
        self.restore.assert_not_called()
        self.remove.assert_not_called()

    def test_activation_failure_allows_retry_without_overwriting_files(self):
        self.fail_once = "start"
        with self.assertRaises(OSError):
            deploy.setup(False)
        self.assertFalse(self.active or self.enabled)
        self.restore.assert_called_once()
        self.remove.assert_not_called()
        self.build.return_value = b"other"
        deploy.setup(False)
        self.installed(b"first")
        self.assertEqual(self.active, set(units.enabled(None)))

    def test_activation_requires_active_and_enabled(self):
        for key, value in (("UnitFileState", "disabled"), ("ActiveState", "failed")):
            with self.subTest(key=key):
                self.overrides[units.MAIN] = {key: value}
                with self.assertRaises(OSError):
                    deploy.setup(False)
                self.assertFalse(self.active or self.enabled)

    def test_status_distinguishes_absence_degradation_and_edited_unit(self):
        self.assertEqual(deploy.status()[0].code, "service.absent")
        deploy.setup(False)

        def level():
            return next(row.level for row in deploy.status() if row.code == "service." + units.MAIN)

        self.assertEqual(level(), "ok")
        self.overrides[units.MAIN] = {"StatusText": "Degraded | 1 unknown"}
        self.assertIn(level(), ("review", "high"))
        self.enabled.remove(units.MAIN)
        self.assertEqual(level(), "high")
        (self.system / units.MAIN).write_bytes(b"unexpected")
        self.assertEqual(deploy.status()[0].code, "service.unverified")

    def test_unit_overrides_block_activation_or_privileged_update(self):
        self.overrides[units.MAIN] = {"DropInPaths": "/etc/systemd/system/other.conf"}
        with self.assertRaises((ValueError, OSError)):
            deploy.setup(False)
        self.kernel.assert_not_called()
        self.bootstrap.assert_not_called()
        self.overrides.clear()
        deploy.setup(False)
        self.overrides[units.MAIN] = {"FragmentPath": "/run/other.service"}
        with self.assertRaises(ValueError):
            deploy.update()
        self.run.assert_not_called()

    def test_update_and_rollback_restart_only_running_services(self):
        os.environ["SUDO_UID"] = "1001"
        deploy.setup(False)
        self.active.remove(units.HOME)
        self.ctl.reset_mock()
        self.build.return_value = b"second"
        deploy.update()
        self.installed(b"second")
        self.assertEqual(self.previous.read_bytes(), b"first")
        self.assertEqual(self.ctl.call_args_list, [call("restart", units.MAIN)])
        self.run.assert_called_once_with([units.APP, "--version"])
        self.build.reset_mock()
        deploy.update(rollback=True)
        self.build.assert_not_called()
        self.installed(b"first")
        self.assertEqual(self.previous.read_bytes(), b"second")
        self.bootstrap.assert_called_once()

    def test_unchanged_and_disabled_updates_do_not_start_services(self):
        deploy.setup(False)
        self.ctl.reset_mock()
        deploy.update()
        self.run.assert_not_called()
        with self.assertRaises(ValueError):
            deploy.update(rollback=True)
        self.ctl.assert_not_called()
        deploy.disable()
        self.ctl.reset_mock()
        self.build.return_value = b"second"
        deploy.update()
        self.installed(b"second")
        self.ctl.assert_not_called()
        self.assertFalse(self.active or self.enabled)

    def test_failed_first_update_restores_current_and_leaves_no_prior_slot(self):
        deploy.setup(False)
        self.build.return_value = b"broken"
        self.fail_once = "restart"
        with self.assertRaises(OSError):
            deploy.update()
        self.installed(b"first")
        self.assertFalse(self.previous.exists())
        self.assertIn(units.MAIN, self.active)

    def test_failed_restart_preserves_the_last_good_rollback_copy(self):
        deploy.setup(False)
        self.build.return_value = b"second"
        deploy.update()
        self.build.return_value = b"broken"
        self.fail_once = "restart"
        self.ctl.reset_mock()
        with self.assertRaises(OSError):
            deploy.update()
        self.installed(b"second")
        self.assertEqual(self.previous.read_bytes(), b"first")
        self.assertEqual(self.ctl.call_args_list, [call("restart", units.MAIN)] * 2)

    def test_unmanaged_unit_binary_or_backup_are_never_replaced(self):
        self.store.mkdir(parents=True)
        for path in (self.system / units.MAIN, self.root / "run/systemd/system" / units.MAIN,
                     self.app, self.previous):
            with self.subTest(path=path):
                path.write_bytes(b"unmanaged")
                path.chmod(0o755 if path.parent == self.store else 0o644)
                with self.assertRaises(ValueError):
                    deploy.setup(False)
                self.assertEqual(path.read_bytes(), b"unmanaged")
                path.unlink()
        self.ctl.assert_not_called()

    def test_store_refuses_symlink_and_group_writable_directories(self):
        target = self.root / "other"
        target.mkdir()
        (self.root / "usr").symlink_to(target)
        with self.assertRaises((OSError, ValueError)):
            deploy.setup(False)
        self.assertEqual(list(target.iterdir()), [])
        (self.root / "usr").unlink()
        self.store.mkdir(parents=True)
        self.store.chmod(0o775)
        with self.assertRaises(ValueError):
            deploy.setup(False)
        self.assertFalse(self.app.exists())
        self.ctl.assert_not_called()

    def test_updated_files_links_and_metadata_fail_closed(self):
        deploy.setup(False)
        self.ctl.reset_mock()
        unit = self.system / units.MAIN
        for path in (self.app, self.meta, unit):
            with self.subTest(path=path):
                original = path.read_bytes()
                path.write_bytes(b"changed")
                with self.assertRaises(ValueError):
                    deploy.update()
                self.assertEqual(path.read_bytes(), b"changed")
                path.write_bytes(original)
        os.link(self.app, self.root / "second-link")
        with self.assertRaises(ValueError):
            deploy.disable()
        self.ctl.assert_not_called()
        self.run.assert_not_called()

    def test_write_refuses_unexpected_existing_file_and_cleans_staging(self):
        self.store.mkdir(parents=True)
        self.app.write_bytes(b"original")
        self.app.chmod(0o755)
        with deploy._locked() as (app, _):
            with self.assertRaises(ValueError):
                deploy._write(app, deploy.CURRENT, b"new", 0o755, expected=b"wrong")
        self.assertEqual(self.app.read_bytes(), b"original")
        self.assertEqual(list(self.store.iterdir()), [self.app])

    def test_edited_backup_is_never_activated(self):
        deploy.setup(False)
        self.build.return_value = b"second"
        deploy.update()
        self.previous.write_bytes(b"unexpected")
        with self.assertRaises(ValueError):
            deploy.update(rollback=True)
        self.installed(b"second")

    def test_independent_recovery_when_firewall_fails(self):
        self.remove.side_effect = OSError("failed")
        self.assertEqual(deploy._release(True)[0].level, "high")
        self.restore.assert_called_once()

    def test_monitor_detects_application_change_or_manifest_loss(self):
        deploy.setup(False)
        self.assertEqual(deploy.installation(), [])
        self.app.write_bytes(b"modified")
        self.assertEqual(deploy.installation()[0].level, "high")
        self.app.write_bytes(b"first")
        self.meta.unlink()
        self.assertEqual(deploy.installation()[0].code, "service.integrity")

    def test_pending_reload_blocks_update_and_is_reported(self):
        deploy.setup(False)
        self.overrides[units.MAIN] = {"NeedDaemonReload": "yes"}
        with self.assertRaises(ValueError):
            deploy.update()
        self.assertEqual(deploy.status()[0].code, "service.source")

    def test_desktop_monitor_shows_system_failures(self):
        blocks = [f"Id={name}\nActiveState=active\nUnitFileState=enabled"
                  for name in units.enabled(None)]
        blocks[0] += "\nStatusText=Degraded | 1 high, 0 review, 1 unknown"
        blocks.extend(f"Id=security-guardian-{task}.service\nActiveState=failed" for task in units.TASKS)
        blocks = [block + "\nFragmentPath=/etc/systemd/system/" +
                  block.splitlines()[0].split("=")[1] for block in blocks]
        self.ctl.side_effect = None
        self.ctl.return_value = "\n\n".join(blocks)
        findings = deploy.supervision()
        self.assertEqual([f.level for f in findings], ["high"] * 3)
        self.ctl.return_value += "\nDropInPaths=/etc/override"
        self.assertTrue(any("source." in f.code for f in deploy.supervision()))
        self.ctl.return_value = ""
        self.assertEqual(deploy.supervision()[0].level, "unknown")
