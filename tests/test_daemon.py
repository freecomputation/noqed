"""Exercise the agent with an isolated clock, fake policies and local datagrams."""
import io
import os
import signal
import socket
import unittest
from contextlib import redirect_stdout
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

from security_guardian import daemon, enforce, firewall
from security_guardian.model import Finding


def finding(code="test.ok", level="ok"):
    return Finding(code, "System", level, "Local condition", "private evidence", "private advice")


class Clock:
    def __init__(self):
        self.now = 0.0
        self.sleeps = 0
        self.on_sleep = None

    def monotonic(self):
        return self.now

    def sleep(self, duration):
        self.sleeps += 1
        if self.sleeps > 1000 or not 0 < duration <= 2.0:
            raise AssertionError("Unbounded wait or retry")
        self.now += duration
        if self.on_sleep:
            self.on_sleep()

    def idle(self, duration):
        self.sleep(duration)
        return False


class TestDaemon(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.channel = Mock()
        self.messages = []
        self.channel.send.side_effect = self.capture
        self.activity = Mock()
        self.activity.ready.side_effect = self.clock.idle
        self.kernel = self.mock(enforce, "reconcile", return_value=[finding("enforce.a")])
        self.rules = self.mock(firewall, "reconcile", return_value=[finding("firewall.input")])
        self.mock(daemon, "time", new=self.clock)
        self.monitor = self.mock(daemon, "Monitor").return_value
        self.monitor.collect.return_value = SimpleNamespace(findings=[finding()])
        self.log = io.StringIO()

    def mock(self, obj, name, **kwargs):
        active = patch.object(obj, name, **kwargs)
        self.addCleanup(active.stop)
        return active.start()

    def capture(self, data):
        self.messages.append((self.clock.now, data.decode("ascii")))
        return len(data)

    def loop(self, seconds, enabled=False):
        with redirect_stdout(self.log):
            daemon._run(self.channel, lambda: self.clock.now >= seconds,
                        self.activity, enabled, 30)

    def test_periodic_work_and_watchdog_without_firewall(self):
        self.loop(125)
        self.assertEqual(3, self.kernel.call_count)
        self.assertEqual(3, self.monitor.collect.call_count)
        self.rules.assert_not_called()
        self.assertEqual([30, 60, 90, 120], [t for t, msg in self.messages if msg == "WATCHDOG=1"])
        self.assertEqual([0], [t for t, msg in self.messages if "READY=1" in msg])
        self.assertIn("STATUS=Monitoring", self.messages[0][1])

    def test_resume_rechecks_network_and_kernel_before_periodic_deadline(self):
        self.clock.CLOCK_BOOTTIME = 7
        def boot_time(clock):
            self.assertEqual(clock, 7)
            return self.clock.now + (1800 if self.clock.now >= 5 else 0)
        self.clock.clock_gettime = boot_time
        times = []
        self.rules.side_effect = lambda: times.append(self.clock.now) or [finding("firewall.input")]
        self.loop(72, enabled=True)
        self.assertEqual(len(times), 3)
        self.assertEqual(times[0], 0)
        self.assertTrue(5 <= times[1] <= 7)
        self.assertEqual(times[2] - times[1], 60)
        self.assertEqual(self.kernel.call_count, 3)
        self.assertEqual(self.monitor.collect.call_count, 3)
        self.assertEqual(sum("READY=1" in msg for _, msg in self.messages), 1)

    def test_unavailable_boottime_keeps_periodic_work(self):
        self.clock.CLOCK_BOOTTIME = 7
        self.clock.clock_gettime = Mock(side_effect=OSError("unsupported"))
        self.loop(65)
        self.assertEqual(self.kernel.call_count, 2)

    def test_event_storm_is_debounced_and_cannot_delay_repairs(self):
        self.activity.ready.side_effect = lambda wait: True
        times = []
        self.kernel.side_effect = lambda: times.append(self.clock.now) or [finding("enforce.a")]
        self.loop(125, enabled=True)
        self.assertEqual([0, 60, 120], times)
        self.assertEqual(3, self.rules.call_count)
        self.assertGreater(self.monitor.collect.call_count, 3)
        self.assertLessEqual(self.monitor.collect.call_count, 45)
        self.assertEqual(4, sum(msg == "WATCHDOG=1" for _, msg in self.messages))

    def test_failure_isolation_degraded_status_and_redacted_recovery(self):
        self.kernel.side_effect = [RuntimeError("private source"), [finding("enforce.a")]]
        self.rules.side_effect = [[finding("firewall.input", "high")], [finding("firewall.input")]]
        self.loop(65, enabled=True)
        self.assertEqual(2, self.monitor.collect.call_count)
        self.assertIn("READY=1\nSTATUS=Degraded", self.messages[0][1])
        self.assertIn("2 high", self.messages[0][1])
        self.assertIn("Firewall unconfirmed", self.messages[0][1])
        self.assertIn("Kernel controls unconfirmed", self.messages[0][1])
        self.assertTrue(any("STATUS=Monitoring" in msg for _, msg in self.messages))
        log = self.log.getvalue()
        self.assertIn("observed HIGH agent.kernel", log)
        self.assertIn("no-longer-reported HIGH agent.kernel", log)
        self.assertIn("changed OK firewall.input", log)
        self.assertNotIn("private", log + str(self.messages))

    def test_empty_observation_never_signals_readiness(self):
        self.monitor.collect.return_value = SimpleNamespace(findings=[])
        self.loop(6)
        self.assertEqual(2, self.monitor.collect.call_count)
        for _, msg in self.messages:
            self.assertNotIn("READY=1", msg)
            self.assertIn("Monitor failed", msg)

    def test_startup_waits_for_a_monitor_pass(self):
        self.monitor.collect.side_effect = [
            OSError("private"), SimpleNamespace(findings=[finding("signal.x", "high")])]
        self.loop(9)
        self.assertNotIn("READY=1", self.messages[0][1])
        self.assertIn("Monitor failed", self.messages[0][1])
        self.assertEqual([5], [t for t, msg in self.messages if "READY=1" in msg])
        self.assertEqual(1, self.kernel.call_count)
        self.assertIn("1 high", self.messages[1][1])

    def test_failed_sample_does_not_clear_a_previous_alert(self):
        self.monitor.collect.side_effect = [
            SimpleNamespace(findings=[finding("alert", "high")]), ValueError("private")]
        self.loop(64)
        self.assertIn("HIGH agent.monitor", self.log.getvalue())
        self.assertNotIn("no-longer-reported HIGH alert", self.log.getvalue())
        self.assertEqual(2, self.kernel.call_count)

    def test_failed_event_source_falls_back_to_periodic_checks(self):
        self.activity.ready.side_effect = RuntimeError("private")
        self.loop(65)
        self.assertEqual(2, self.kernel.call_count)
        self.assertEqual(1, self.activity.ready.call_count)
        self.assertIn("HIGH agent.activity", self.log.getvalue())
        self.assertIn("Directory events unavailable", self.messages[1][1])

    def test_journal_failure_does_not_stop_supervision(self):
        with patch.object(daemon.output, "emit", side_effect=BrokenPipeError):
            self.loop(65, enabled=True)
        self.assertIn("Journal output failed", self.messages[0][1])
        self.assertEqual(2, self.rules.call_count)
        self.assertIn((30.0, "WATCHDOG=1"), self.messages)

    def test_watchdog_scope_and_timeout(self):
        with patch.dict(os.environ, {"WATCHDOG_PID": str(os.getpid()), "WATCHDOG_USEC": "60000000"}):
            self.assertEqual(20, daemon._heartbeat())
            os.environ["WATCHDOG_PID"] = str(os.getpid() + 1)
            self.assertEqual(float("inf"), daemon._heartbeat())
            del os.environ["WATCHDOG_PID"]
            os.environ["WATCHDOG_USEC"] = "-1"
            with self.assertRaises(ValueError):
                daemon._heartbeat()

    def test_socket_validation_and_no_write_before_local_connection(self):
        for value in ("", "notify", "@", "/", "/tmp/../x", "/tmp//x", "udp://local",
                      "vsock:1:1234", "/test\nREADY=1", "/" + "x" * 107):
            with self.subTest(value=value), self.assertRaises(ValueError):
                daemon._address(value)
        self.assertEqual(b"\0notify", daemon._address("@notify"))
        with patch.object(os, "geteuid", return_value=1000):
            with self.assertRaises(ValueError):
                daemon.serve(firewall=True)
        channel = self.mock(socket, "socket").return_value.__enter__.return_value
        channel.connect.side_effect = OSError("missing socket")
        with patch.object(os, "geteuid", return_value=0), patch.object(signal, "signal"), \
                patch.dict(os.environ, {"NOTIFY_SOCKET": "/run/systemd/notify"}):
            with self.assertRaises(OSError):
                daemon.serve(firewall=True)
        self.kernel.assert_not_called()
        self.rules.assert_not_called()

    def test_systemd_datagrams_and_sigterm_do_not_release_policy(self):
        # Dispatch the captured handler directly. Never signal the test process.
        old = object()
        registration = self.mock(signal, "signal", return_value=old)
        self.clock.on_sleep = lambda: registration.call_args.args[1](signal.SIGTERM, None)
        source = self.mock(daemon, "Activity").return_value
        source.__enter__.return_value = self.activity
        create = self.mock(socket, "socket")
        create.return_value.__enter__.return_value = self.channel
        address = "/run/systemd/notify"
        with patch.object(os, "geteuid", return_value=0), patch.object(enforce, "release") as undo, \
                patch.object(firewall, "release") as release, redirect_stdout(self.log), \
                patch.dict(os.environ, {"NOTIFY_SOCKET": address, "WATCHDOG_USEC": "120000000"}):
            self.assertEqual(0, daemon.serve(firewall=True))
        create.assert_called_once_with(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.channel.connect.assert_called_once_with(address.encode("ascii"))
        self.assertIn("STATUS=Starting", self.messages[0][1])
        self.assertIn("READY=1\nSTATUS=Monitoring", self.messages[1][1])
        self.assertIn("STOPPING=1", self.messages[2][1])
        release.assert_not_called()
        undo.assert_not_called()
        self.assertEqual(call(signal.SIGTERM, old), registration.call_args)
        self.assertEqual(1, self.kernel.call_count)
        self.assertEqual(1, self.rules.call_count)
        source.__exit__.assert_called_once()
