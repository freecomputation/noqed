"""Use fixture inputs and pipes. No child programs or sandboxed payloads run here."""
import errno
import io
import os
import stat
import subprocess
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from security_guardian import confine


class ConfinementTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.popen = self.stack.enter_context(patch.object(subprocess, "Popen", autospec=True))
        self.popen.side_effect = AssertionError("unexpected process")
        self.directory = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.uid = self.stack.enter_context(patch.object(os, "getresuid", return_value=(1001,) * 3))
        self.gid = self.stack.enter_context(patch.object(os, "getresgid", return_value=(1001,) * 3))
        self.tools = self.stack.enter_context(patch.object(confine, "_available"))
        self.trusted = self.stack.enter_context(patch.object(confine, "_trusted"))
        self.argv = ["/usr/bin/cat", "/input"]

    def test_static_report_and_preview_never_start_a_process_or_read_user_data(self):
        with patch.object(confine, "_copy_input", side_effect=AssertionError("preview read")):
            rows = confine.preview(self.argv + ["secret"], input_file="/never-show-secret")
            self.assertIn("/input", rows[0].evidence)
            self.assertNotIn("secret", str(rows))
            self.assertIn("No host network", rows[0].evidence)
            self.assertEqual(confine.preview(self.argv, network=True)[0].level, "review")
            self.tools.side_effect = FileNotFoundError()
            self.assertIn("unavailable", confine.scan()[0].title)
        self.popen.assert_not_called()

    def test_no_fallback_when_unsupported_privileged_or_malformed(self):
        for argv in ([], "cat", ["cat"], ["--bind"], ["/home/me/test"], ["/input"],
                     ["/bin/../bin/test"], ["/usr/bin/a/b"], ["/bin/foo", "bad\0"],
                     ["/bin/cat", 3], ["/bin/cat", "x" * 65536]):
            with self.assertRaises(ValueError):
                confine.launch(argv)
        with self.assertRaises(ValueError):
            confine.launch(self.argv, network="false")
        for identity in (self.uid, self.gid):
            for ids in ((0, 0, 0), (1000, 0, 0), (1001, 1001, 0), (1001, 1010, 1001)):
                identity.return_value = ids
                with self.assertRaises(PermissionError):
                    confine.launch(self.argv)
            identity.return_value = (1001,) * 3
        self.tools.assert_not_called()
        self.tools.side_effect = ValueError("blocked user namespace")
        with self.assertRaisesRegex(ValueError, "blocked"):
            confine.launch(self.argv)
        self.popen.assert_not_called()

    def test_flags_and_input_use_only_two_descriptors(self):
        source = self.directory / "fixture input"
        source.write_bytes(b"sample")
        options = ["--ro-bind", "/", "/", "a;echo", "$HOME", "two words"]
        payload = self.argv + options
        fds = []

        def inspect(command, descriptors):
            self.assertEqual(command[0], "/usr/bin/bwrap")
            boundary = command.index("--")
            self.assertEqual(command[boundary + 1:], payload)
            setup = command[:boundary]
            for flag in ("--unshare-user", "--unshare-pid", "--unshare-uts", "--unshare-cgroup",
                         "--unshare-net", "--unshare-ipc", "--new-session", "--die-with-parent",
                         "--clearenv", "--seccomp"):
                self.assertIn(flag, setup)
            self.assertEqual(setup[setup.index("--cap-drop") + 1], "ALL")
            self.assertNotIn("--bind", setup)
            self.assertNotIn("--share-net", setup)
            binds = [setup[i + 1] for i, arg in enumerate(setup) if arg == "--ro-bind"]
            self.assertEqual(binds, ["/usr/bin", "/usr/lib", "/bin", "/lib", "/lib64"])
            self.assertEqual([setup[i + 1] for i, arg in enumerate(setup) if arg == "--tmpfs"],
                             ["/tmp", "/home"])
            self.assertNotIn(str(source), str(command))
            policy = int(setup[setup.index("--seccomp") + 1])
            position = setup.index("--ro-bind-data")
            data = int(setup[position + 1])
            self.assertEqual(setup[position + 2], "/input")
            self.assertEqual((policy, data), descriptors)
            fds.extend(descriptors)
            self.assertEqual(os.read(data, 64), b"sample")
            return 17

        with patch.object(confine, "_filter") as policy, patch.object(
                confine, "_execute", side_effect=inspect):
            self.assertEqual(confine.launch(payload, input_file=source), 17)
        self.trusted.assert_called_once_with("/usr/bin/cat", executable=True)
        policy.assert_called_once_with(fds[0], False)
        for fd in fds:
            with self.assertRaises(OSError):
                os.fstat(fd)

    def test_explicit_network_preserves_desktop_isolation(self):
        with patch.object(confine, "_filter") as policy, patch.object(
                confine, "_execute", return_value=1) as execute:
            self.assertEqual(confine.launch(self.argv, network=True), 1)
        command, descriptors = execute.call_args.args
        self.assertEqual(len(descriptors), 1)
        policy.assert_called_once_with(descriptors[0], True)
        self.assertNotIn("--unshare-net", command)
        self.assertNotIn("--ro-bind-data", command)
        self.assertIn("--unshare-ipc", command)
        self.assertIn("--seccomp", command)
        self.assertIn("/etc/resolv.conf", command)
        self.assertIn("/etc/ssl/certs/ca-certificates.crt", command)
        for name in ("/etc", "/run", "/run/user", "DISPLAY", "DBUS_SESSION_BUS_ADDRESS"):
            self.assertNotIn(name, command)

    def test_policy_failure_never_runs_an_unconfined_program(self):
        with patch.object(confine, "_filter", side_effect=OSError("unsupported filter")) as policy:
            with self.assertRaisesRegex(OSError, "unsupported"):
                confine.launch(self.argv)
            with self.assertRaises(OSError):
                os.fstat(policy.call_args.args[0])
        self.popen.assert_not_called()

    def test_reject_special_oversized_and_linked_files(self):
        target = self.directory / "target"
        target.write_bytes(b"hello")
        link = self.directory / "link"
        link.symlink_to(target)
        parent = self.directory / "linked-parent"
        parent.symlink_to(self.directory)
        fifo = self.directory / "fifo"
        os.mkfifo(fifo)
        cases = [link, parent / "target", self.directory, fifo, self.directory / ".." / "x"]
        for path in cases:
            with self.subTest(name=path), self.assertRaises((ValueError, OSError)):
                confine._copy_input(self.stack, path)
        with patch.object(confine, "_MAX_INPUT", 4), self.assertRaises(ValueError):
            confine._copy_input(self.stack, target)

    def test_replacement_during_copy_does_not_follow_a_new_path(self):
        selected = self.directory / "selected"
        other = self.directory / "other"
        selected.write_bytes(b"first")
        other.write_bytes(b"second")
        original = open

        def swap(path, *args, **kwargs):
            self.assertTrue(path.startswith("/proc/self/fd/"))
            selected.rename(self.directory / "old")
            selected.symlink_to(other)
            return original(path, *args, **kwargs)

        with patch("builtins.open", side_effect=swap):
            try:
                data = confine._copy_input(self.stack, selected)
            except ValueError as error:
                self.assertIn("changed", str(error))
            else:
                self.assertEqual(os.read(data, 12), b"first")

    def child(self, output, errors, status=0):
        def pipe(data):
            read, write = os.pipe()
            with os.fdopen(write, "wb") as stream:
                stream.write(data)
            return self.stack.enter_context(os.fdopen(read, "rb"))

        self.popen.side_effect = None
        job = self.popen.return_value.__enter__.return_value
        job.stdout = pipe(output)
        job.stderr = pipe(errors)
        job.wait.return_value = job.returncode = status
        return job

    def test_process_environment_and_terminal_safety(self):
        job = self.child(b"OK\n\x1b]52;test\x07\r\x9b", b"\xe2\x80\xae\n", status=9)
        with patch("sys.stdout", new_callable=io.StringIO) as output, patch(
                "sys.stderr", new_callable=io.StringIO) as errors:
            self.assertEqual(confine._execute(["/usr/bin/bwrap"], (11,)), 9)
        self.assertEqual(output.getvalue(), "OK\n\\x1b]52;test\\x07\\x0d\\x9b")
        self.assertEqual(errors.getvalue(), "\\xe2\\x80\\xae\n")
        self.popen.assert_called_once_with(["/usr/bin/bwrap"], stdin=subprocess.DEVNULL,
                                           stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                           close_fds=True, pass_fds=(11,), cwd="/",
                                           env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                                           start_new_session=True)
        job.kill.assert_not_called()

    def test_timeout_or_output_limit_terminates_the_helper(self):
        job = self.child(b"123", b"456", status=None)
        with patch.object(confine, "_MAX_OUTPUT", 5), self.assertRaises(ValueError):
            confine._execute([], ())
        job.kill.assert_called_once_with()
        job.kill.reset_mock()
        job = self.child(b"", b"", status=None)
        job.wait.side_effect = subprocess.TimeoutExpired([], 1)
        with self.assertRaises(TimeoutError):
            confine._execute([], ())
        job.kill.assert_called_once_with()


class Prerequisites(unittest.TestCase):
    def test_unsafe_modes_and_file_capabilities_are_refused(self):
        target = Path("/usr/bin/tool")
        directory = SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o755)
        binary = SimpleNamespace(st_uid=0, st_mode=stat.S_IFREG | 0o755)
        with patch.object(Path, "resolve", return_value=target), patch.object(
                Path, "lstat", lambda path: binary if path == target else directory), patch.object(
                    os, "access", return_value=True), patch.object(os, "getxattr") as attr:
            attr.return_value = b"privileged"
            with self.assertRaises(ValueError):
                confine._trusted(target, executable=True)
            attr.side_effect = OSError(errno.ENODATA, "none")
            confine._trusted(target, executable=True)
            for extra in (0o4000, 0o2000, 0o020, 0o002):
                binary.st_mode = stat.S_IFREG | 0o755 | extra
                with self.assertRaises(ValueError):
                    confine._trusted(target, executable=True)
            binary.st_mode = stat.S_IFREG | 0o755
            binary.st_uid = 1000
            with self.assertRaises(ValueError):
                confine._trusted(target, executable=True)

    def test_no_live_probe_when_user_namespaces_disabled(self):
        with patch.object(confine, "_trusted"), patch("builtins.open", return_value=io.BytesIO(b"0\n")):
            self.assertIn("unavailable", confine.scan()[0].title)

    @unittest.skipUnless(Path(confine._LIB).is_file() and os.uname().machine == "x86_64",
                         "optional amd64 libseccomp not installed")
    def test_export_native_filters_to_memory_without_loading_them(self):
        exports = []
        with ExitStack() as stack:
            for network in (False, True):
                fd = confine._memory(stack, "test")
                confine._filter(fd, network)
                exports.append(os.read(fd, 65536))
                self.assertTrue(exports[-1])
                self.assertEqual(len(exports[-1]) % 8, 0)
        self.assertNotEqual(*exports)


if __name__ == "__main__":
    unittest.main()
