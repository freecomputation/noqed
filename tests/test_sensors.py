"""Exercise local evidence handling without querying live firewall or log data."""
import ipaddress
import json
import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from security_guardian import local, sensors


def socket_row(address, port, state="0A", uid=1000):
    # Linux displays each native-endian 32-bit word as eight hexadecimal digits.
    packed = ipaddress.ip_address(address).packed
    host = "".join(f"{word:08X}" for word, in struct.iter_unpack("=I", packed))
    return (f" 0: {host}:{port:04X} {'0' * len(host)}:0000 {state} "
            f"00000000:00000000 00:00000000 00000000 {uid} 0 12345\n")


class SocketTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.net = self.root / "proc/net"
        self.net.mkdir(parents=True)
        for table in ("tcp", "udp", "tcp6", "udp6"):
            self.table(table)

    def table(self, name, *rows):
        header = " sl local_address rem_address st tx_queue tr retrnsmt uid timeout inode\n"
        (self.net / name).write_text(header + "".join(rows))

    def test_loopback_mapped_and_connected_are_excluded(self):
        self.table("tcp", socket_row("127.7.8.9", 22), socket_row("192.0.2.1", 22, "01"))
        self.table("tcp6", socket_row("::1", 443), socket_row("::ffff:127.0.0.1", 22))
        self.table("udp", socket_row("192.0.2.12", 53, "01"))
        self.table("udp6", socket_row("::1", 53, "07"))
        results, sockets = sensors.network(self.root)
        self.assertEqual(sockets, set())
        self.assertEqual([(r.code, r.level) for r in results], [("net.binds", "ok")])

    def test_listener_families_udp_and_duplicates(self):
        wildcard = socket_row("0.0.0.0", 22, uid=0)
        self.table("tcp", wildcard, wildcard)
        self.table("tcp6", socket_row("2001:db8::1", 443), socket_row("::ffff:192.0.2.1", 80))
        self.table("udp", socket_row("192.0.2.1", 5353, "07"))
        self.table("udp6", socket_row("::", 9999, "07", uid=99))
        results, sockets = sensors.network(self.root)
        # Python releases vary in how they print IPv4-mapped addresses.
        mapped = ipaddress.IPv6Address("::ffff:192.0.2.1")
        self.assertEqual(sockets, {
            "tcp 0.0.0.0:22 uid=0", "tcp [2001:db8::1]:443 uid=1000",
            f"tcp [{mapped}]:80 uid=1000", "udp 192.0.2.1:5353 uid=1000",
            "udp [::]:9999 uid=99",
        })
        self.assertEqual(results[0].level, "review")

    def test_missing_tables_do_not_imply_an_empty_baseline(self):
        (self.net / "udp6").unlink()
        (self.net / "tcp6").write_text("wrong header\n")
        results, sockets = sensors.network(self.root)
        self.assertIsNone(sockets)
        self.assertEqual([(r.code, r.level) for r in results], [("net.partial", "unknown")])
        self.assertIn("udp6", results[0].evidence)
        self.table("tcp", socket_row("0.0.0.0", 80))
        results, sockets = sensors.network(self.root)
        self.assertIsNone(sockets)
        self.assertEqual({r.level for r in results}, {"unknown", "review"})

    def test_bad_rows_mark_table_incomplete(self):
        valid = socket_row("0.0.0.0", 22)
        for bad in ("short row\n", valid.rstrip(), "x" * 1024 + "\n",
                    valid.replace("00000000:", "BAD:", 1),
                    valid.replace("00000000:", "Z0000000:", 1),
                    socket_row("0.0.0.0", 65536), socket_row("0.0.0.0", 22, uid=-1)):
            with self.subTest(bad=bad[:64]):
                self.table("tcp", bad)
                self.assertEqual(sensors.listeners(self.root), (set(), ["tcp"]))

    def test_limit_preserves_positive_evidence_and_marks_gap(self):
        self.table("tcp", socket_row("0.0.0.0", 81), socket_row("0.0.0.0", 82))
        with patch.object(sensors, "MAX_SOCKETS", 1):
            found, gaps = sensors.listeners(self.root)
        self.assertEqual(found, {"tcp 0.0.0.0:81 uid=1000"})
        self.assertEqual(gaps, ["tcp"])
        self.assertEqual(sensors.summarize({"z", "a", "b"}, maximum=2), "a, b (+1 more)")


def nft_policy(family="inet", *, policy="drop", hook="input", flags=()):
    return [
        {"table": {"family": family, "name": "sample", "flags": list(flags)}},
        {"chain": {"family": family, "table": "sample", "name": "incoming",
                   "hook": hook, "type": "filter", "policy": policy, "prio": 0}},
    ]


def event(comm, message):
    return json.dumps({"_COMM": comm, "MESSAGE": message})


class CommandSensorTests(unittest.TestCase):
    def setUp(self):
        uid = patch.object(sensors.os, "geteuid", return_value=0)
        self.uid = uid.start()
        self.addCleanup(uid.stop)
        run = patch.object(sensors, "run", autospec=True)
        self.run = run.start()
        self.addCleanup(run.stop)

    def firewall(self, nft, ufw=None):
        replies = {sensors.NFT: nft, sensors.UFW: ufw}

        def command(argv, **kwargs):
            reply = replies[argv[0]]
            if reply is None:
                raise FileNotFoundError
            return reply

        self.run.side_effect = command
        return next(f for f in sensors.firewall() if f.code == "net.filter")

    def test_user_does_not_invoke_privileged_commands(self):
        self.uid.return_value = 1000
        self.assertEqual(sensors.firewall()[0].level, "unknown")
        self.assertEqual(sensors.auth()[0].level, "unknown")
        self.run.assert_not_called()

    def test_missing_or_invalid_firewall_tools(self):
        for output in (None, "invalid", "{}", '{"nftables":[null]}'):
            with self.subTest(output=output):
                self.assertEqual(self.firewall(output).level, "unknown")

    def test_default_drop_is_evidence_only(self):
        for rules in (nft_policy(), nft_policy("ip") + nft_policy("ip6"),
                      nft_policy("ip", flags=["dormant"]) + nft_policy("inet")):
            finding = self.firewall(json.dumps({"nftables": rules}))
            self.assertEqual(finding.level, "info")
            self.assertIn("unverified", finding.evidence.lower())

    def test_incomplete_or_dormant_policies_do_not_count_as_dual_stack(self):
        for rules in ([], nft_policy("ip"), nft_policy("ip6"), nft_policy("bridge"),
                      nft_policy(policy="accept"), nft_policy(hook="forward"),
                      nft_policy(flags=["dormant"]),
                      nft_policy("ip") + nft_policy("ip6", flags=["dormant"])):
            with self.subTest(rules=rules):
                finding = self.firewall(json.dumps({"nftables": rules}))
                self.assertEqual(finding.level, "review")

    def test_ufw_fallback_never_implies_verified_coverage(self):
        for policy in ("deny", "reject"):
            ufw = f"Status: active\nDefault: {policy} (incoming), allow (outgoing)\n"
            finding = self.firewall(None, ufw)
            self.assertEqual(finding.level, "info")
            self.assertIn("unverified", finding.evidence)
        self.assertEqual(self.firewall("bad", "Status: active\nDefault: allow (incoming)\n").level,
                         "review")
        self.assertNotIn(self.firewall(None, "Status: inactive\n").level, {"ok", "info"})

    def test_lease_status_is_separate_from_firewall_coverage(self):
        for protocols in ([6, 17], []):
            lease = {"set": {"family": "inet", "table": "security_guardian_guard",
                             "name": "security_guardian_15min_v1", "elem": protocols}}
            self.run.side_effect = [json.dumps({"nftables": [lease]}), FileNotFoundError()]
            findings = {item.code: item for item in sensors.firewall()}
            self.assertEqual(findings["net.filter"].level, "review")
            self.assertEqual(findings["net.shield"].level, "info")
            self.assertIn(f"{len(protocols)} protocol", findings["net.shield"].evidence)

    def test_verified_workstation_drops_replace_generic_warning(self):
        from tests.test_firewall import INVENTORY, PRESENT, READ, full, sample

        self.run.side_effect = [full(sample()), FileNotFoundError()]
        with patch("security_guardian.firewall.run", side_effect=[PRESENT, full(sample())]) as inspect:
            results = sensors.firewall()
        self.assertEqual(inspect.call_args_list, [INVENTORY, READ])
        self.assertEqual([(f.code, f.level) for f in results], [("net.filter", "info")])
        self.assertIn("guard verified", results[0].title)
        self.assertIn("TCP and UDP", results[0].evidence)

    def test_changed_workstation_rule_is_not_trusted_by_name(self):
        from tests.test_firewall import INVENTORY, PRESENT, READ, full, sample

        altered = sample()
        altered[-1]["rule"]["expr"][-1] = {"accept": None}
        self.run.side_effect = [full(altered), "Status: active\nDefault: deny (incoming)\n"]
        with patch("security_guardian.firewall.run", side_effect=[PRESENT, full(altered)]) as inspect:
            results = {f.code: f for f in sensors.firewall()}
        self.assertEqual(inspect.call_args_list, [INVENTORY, READ])
        self.assertEqual(results["net.filter"].level, "high")
        self.assertEqual(results["net.ufw"].level, "info")

    def test_workstation_recheck_and_other_policies_are_independent(self):
        lease = {"set": {"family": "inet", "table": "security_guardian_guard", "name": "security_guardian_15min_v1"}}
        table = {"table": {"family": "inet", "name": "security_guardian_input"}}
        self.run.return_value = json.dumps({"nftables": [table, lease] + nft_policy()})
        with patch("security_guardian.firewall.inspect_table", side_effect=[None, TimeoutError(), 12]):
            for level in ("unknown", "unknown", "info"):
                results = {f.code: f.level for f in sensors.firewall()}
                self.assertEqual(results, {"net.filter": level, "net.shield": "info",
                                           "net.default": "info"})

    def test_auth_missing_and_malformed_journal(self):
        for response in (FileNotFoundError(), TimeoutError(), "bad", "{}",
                         event("login", [128]), event(42, "ignored")):
            self.run.side_effect = [response]
            self.assertEqual(sensors.auth()[0].level, "unknown")

    def test_empty_journal_distinguished_from_no_matching_logins(self):
        self.run.side_effect = ["", ""]
        self.assertEqual(sensors.auth()[0].level, "unknown")
        self.run.side_effect = ["", '{"_COMM":"systemd"}']
        self.assertEqual(sensors.auth()[0].level, "ok")

    def test_auth_severity_edges(self):
        failure = event("sshd", "Failed password for user from 192.0.2.1")
        for count, expected in ((1, "review"), (7, "review"), (8, "high")):
            self.run.return_value = "\n".join([failure] * count)
            finding = sensors.auth()[0]
            self.assertEqual(finding.level, expected)
            self.assertIn(f"{count} failure", finding.evidence)

    def test_auth_aggregates_without_identifiers_or_addresses(self):
        self.run.return_value = "\n".join((
            event("sshd-session", "Accepted publickey for root from 192.0.2.5"),
            event("sshd-auth", "Accepted password for sample-user from 192.0.2.1"),
            event("sshd", "Failed publickey for sample-user from 192.0.2.1"),
            event("sshd", "Failed keyboard-interactive/pam for sample-user"),
            event("sudo", "pam_unix(sudo:auth): authentication failure user=sample-user"),
        ))
        finding = sensors.auth()[0]
        self.assertEqual(finding.level, "high")
        self.assertIn("3 failure messages", finding.evidence)
        self.assertIn("2 accepted SSH", finding.evidence)
        self.assertIn("1 SSH root", finding.evidence)
        self.assertNotIn("sample-user", str(finding))
        self.assertNotIn("192.0.2.", str(finding))

    def test_capped_auth_sample_has_explicit_coverage_gap(self):
        self.run.return_value = "\n".join([event("login", "session started")] * 401)
        findings = sensors.auth()
        self.assertIn(("auth.partial", "unknown"), [(f.code, f.level) for f in findings])


class LocalRunnerTests(unittest.TestCase):
    @staticmethod
    def python(code, **kwargs):
        return local.run([sys.executable, "-I", "-S", "-c", code], **kwargs)

    def test_input_limits_checked_before_launch(self):
        with patch.object(local.subprocess, "Popen") as launch:
            with self.assertRaises(ValueError):
                local.run(["relative"])
            with self.assertRaises(ValueError):
                self.python("pass", data=b"x" * 4097)
            launch.assert_not_called()

    def test_input_is_literal_and_environment_is_limited(self):
        code = ("import os, sys; print(os.getcwd(), os.getenv('SECURITY_GUARDIAN_PRIVATE'), "
                "os.getenv('LC_ALL'), sys.stdin.read())")
        with patch.dict(os.environ, {"SECURITY_GUARDIAN_PRIVATE": "private"}):
            output = self.python(code, data=b"$HOME && literal")
        self.assertEqual(output, "/ None C $HOME && literal\n")

    def test_output_limit_combines_both_streams(self):
        code = "import os; os.write(1, b'1234'); os.write(2, b'5678')"
        self.assertEqual(self.python(code, limit=8), "1234")
        with self.assertRaisesRegex(OSError, "limit"):
            self.python(code, limit=7)

    def test_nonzero_exit_redacts_stderr_and_stdout(self):
        with self.assertRaises(OSError) as error:
            self.python("import sys; print('private'); sys.exit('secret')")
        self.assertNotIn("private", str(error.exception))
        self.assertNotIn("secret", str(error.exception))

    def test_invalid_utf8_rejected(self):
        with self.assertRaises(ValueError):
            self.python("import os; os.write(1, bytes([255]))")

    def test_timeout_bounds_both_live_pipes_and_wait_for_exit(self):
        for setup in ("", "os.close(1); os.close(2); "):
            with self.assertRaises(TimeoutError):
                self.python("import os, time; " + setup + "time.sleep(10)", timeout=0.1)
