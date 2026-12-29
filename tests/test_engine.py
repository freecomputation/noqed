"""Integration across collectors, intervention gates, CLI and output formats."""
import io
import json
import os
import subprocess
import sys
import unittest
from contextlib import ExitStack, redirect_stdout, redirect_stderr
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from noqed_core import cli, engine, output, sensors
from noqed_core.model import Finding

BASE = Path(__file__).resolve().parents[1]
ALERT = Finding("integrity.changed", "Integrity", "high", "Changed", "/private", "private advice")
NOTE = Finding("net.binds", "Network", "ok", "Sample", "Nothing", "Continue checking")


def sample(*rows):
    return engine.Report("2026-01-01T12:00:00+00:00", 20, "user", list(rows))


class EngineTests(unittest.TestCase):
    def test_correlated_findings_keep_separate_evidence(self):
        login = replace(ALERT, code="auth.window", level="review")
        self.assertEqual(engine.correlate([login], {"new"}), [])
        self.assertEqual(engine.correlate([login, replace(ALERT, level="review")], set()), [])
        signal = engine.correlate([login, ALERT], {"new"})
        self.assertEqual({r.code for r in signal}, {"signal.access", "signal.exposure"})

    def test_network_reference_is_per_complete_table_and_session(self):
        with ExitStack() as ctx:
            for target in ("host.scan", "guard.scan", "persist.status", "platform_info.scan", "integrity.check", "sensors.auth",
                           "sensors.firewall"):
                ctx.enter_context(patch("noqed_core.engine." + target, return_value=[]))
            ctx.enter_context(patch.object(engine, "state_path", return_value=Path("/unused")))
            observations = iter([{"tcp": set()}, {"tcp6": {"existing"}, "tcp": {"port"}},
                                 {"tcp": {"port"}}, {}, {"tcp": set()}])

            def probe(*, tables):
                tables.update(next(observations))
                return [], None

            ctx.enter_context(patch.object(sensors, "network", side_effect=probe))
            monitor = engine.Monitor(check_service=False)
            results = [monitor.collect().findings for _ in range(5)]
            self.assertEqual([len(rows) for rows in results], [0, 1, 1, 0, 0])
            self.assertEqual(results[1][0].code, "net.new")
            self.assertEqual(results[1][0].evidence, "port")

    def test_home_from_account_database_and_root_is_separate(self):
        with patch.dict(os.environ, {"HOME": "/tmp/other"}), patch("os.geteuid", return_value=0):
            self.assertEqual(engine.state_path(), Path("/var/lib/noqed"))
        with patch("os.geteuid", return_value=1000), patch("pwd.getpwuid") as lookup:
            lookup.return_value = SimpleNamespace(pw_dir="/home/reader")
            self.assertEqual(engine.state_path(), Path("/home/reader/.local/state/noqed"))
            lookup.side_effect = KeyError()
            with self.assertRaises(ValueError):
                engine.state_path()

    def test_stream_is_quiet_until_evidence_changes(self):
        past = sample(ALERT)
        current = sample(ALERT, NOTE)
        self.assertEqual(list(engine.changes(past, past)), [])
        self.assertEqual(list(engine.changes(past, current)), [("observed", NOTE)])
        self.assertEqual(list(engine.changes(current, past)), [("no-longer-reported", NOTE)])
        revised = replace(ALERT, evidence="different")
        self.assertEqual(list(engine.changes(current, sample(revised, NOTE))), [("changed", revised)])

    def test_summary_omits_sensitive_fields_and_emits_recovery(self):
        with redirect_stdout(io.StringIO()) as capture:
            output.emit(None, sample(ALERT, NOTE), True, True, True)
            output.emit(sample(ALERT), sample(replace(ALERT, level="ok")), True, True, True)
        self.assertNotIn("private", capture.getvalue())
        events = [json.loads(line) for line in capture.getvalue().splitlines()]
        self.assertEqual([item["event"] for item in events], ["observed", "changed"])
        self.assertEqual(events[-1]["finding"]["level"], "ok")

    def test_terminal_output_cannot_inject_escape_sequences(self):
        bad = replace(ALERT, evidence="hi\033[2J\n\r\x07\u202e")
        with redirect_stdout(io.StringIO()) as capture:
            output.display(sample(bad))
            output.emit(None, sample(bad), False, False)
        self.assertNotRegex(capture.getvalue(), r"[\x00-\x09\x0b-\x1f\u202e]")


class DispatchTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.out = stack.enter_context(redirect_stdout(io.StringIO()))
        self.err = stack.enter_context(redirect_stderr(io.StringIO()))

    def test_mutating_flags_cannot_be_abbreviated(self):
        for argv in (["harden", "--app"], ["undo", "--ap"], ["init", "--rep"],
                     ["shield", "--release", "--apply"], ["watch", "--interval", "0"],
                     ["watch", "--interval", "3601"], ["scan", "--apply"]):
            with self.subTest(argv=argv), self.assertRaises(SystemExit) as failure:
                cli.parser().parse_args(argv)
            self.assertEqual(failure.exception.code, 2)

    def test_default_redirected_and_previews_never_write(self):
        with patch.object(cli, "interactive", return_value=False), patch.object(
                cli.Monitor, "collect", return_value=sample(NOTE)), patch.object(
                cli.guard, "apply") as apply, patch.object(cli.guard, "undo") as undo, patch.object(
                cli.shield, "change") as change, patch.object(cli.guard, "scan", return_value=[]), patch.object(
                cli.guard, "preview_undo", return_value=[]):
            for command in ([], ["harden"], ["undo"], ["shield"]):
                self.assertEqual(cli.main(command), 0)
            apply.assert_not_called()
            undo.assert_not_called()
            change.assert_not_called()

    def test_strict_and_brief_json_preserve_full_counts(self):
        with patch.object(cli.Monitor, "collect", return_value=sample(ALERT, NOTE)):
            self.assertEqual(cli.main(["scan", "--strict", "--brief", "--json"]), 1)
        doc = json.loads(self.out.getvalue())
        self.assertEqual(doc["counts"], {"high": 1, "ok": 1})
        self.assertEqual(len(doc["findings"]), 1)
        for level in ("ok", "info", "unknown", "review", "high"):
            with patch.object(cli.Monitor, "collect", return_value=sample(replace(NOTE, level=level))):
                self.assertEqual(cli.main(["scan", "--strict"]), int(level in ("unknown", "review", "high")))
                self.assertEqual(cli.main(["scan"]), 0)

    def test_init_explicit_replace_and_failure(self):
        with patch.object(cli, "state_path", return_value=Path("/example")), patch.object(
                cli.integrity, "create", return_value=[NOTE]) as create:
            self.assertEqual(cli.main(["init"]), 0)
            create.assert_called_once_with(Path("/example"), replace=False)
            self.assertEqual(cli.main(["init", "--replace"]), 0)
            create.assert_called_with(Path("/example"), replace=True)
            create.side_effect = ValueError("private folder required")
            self.assertEqual(cli.main(["init"]), 2)
            self.assertIn("private folder required", self.err.getvalue())

    def test_launcher_from_unrelated_directory(self):
        test = subprocess.run([sys.executable, "-I", str(BASE / "noqed"), "scan", "--json"],
                              cwd="/", check=True, capture_output=True, text=True, timeout=20)
        doc = json.loads(test.stdout)
        self.assertEqual(doc["schema"], 1)
        self.assertEqual(sum(doc["counts"].values()), len(doc["findings"]))
        codes = [r["code"] for r in doc["findings"]]
        self.assertEqual(len(codes), len(set(codes)))
        self.assertIn("host.cpu", codes)
