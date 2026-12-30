"""Simulate the shield's nft transactions. No privileges or live firewall needed."""
import io
import json
import unittest
from contextlib import ExitStack, redirect_stderr
from unittest.mock import call, patch

from security_guardian import shield


NFT = "/usr/sbin/nft"
INSPECT = call([NFT, "-j", "-a", "-n", "list", "table", "inet", "security_guardian_guard"])
PREFLIGHT = call([NFT, "-c", "-f", "-"], data=shield.RULES.encode())
APPLY = call([NFT, "-f", "-"], data=shield.RULES.encode())


def objects(protocols=(6, 17), expires=895):
    base = {"family": "inet", "table": "security_guardian_guard"}
    chain = "security_guardian_input_v1"
    entries = [{"elem": {"val": proto, "timeout": 900, "expires": expires}}
               for proto in protocols]
    lease = {**base, "name": "security_guardian_15min_v1", "type": "inet_proto", "flags": ["timeout"]}
    if entries:
        lease["elem"] = entries
    return [
        {"metainfo": {"json_schema_version": 1}},
        {"table": {"family": "inet", "name": "security_guardian_guard", "handle": 42}},
        {"set": lease},
        {"chain": {**base, "name": chain, "hook": "input", "prio": 10,
                   "policy": "accept", "type": "filter"}},
        *[{"rule": {**base, "chain": chain, "comment": "security-guardian-v1-" + tag}}
          for tag in ("lo", "established", "continuation", "dhcp4", "dhcp6", "lease")],
    ]


def listing(items):
    return json.dumps({"nftables": items})


class ShieldTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.run = stack.enter_context(patch.object(shield, "run", autospec=True))
        self.os = stack.enter_context(patch.object(shield, "os"))
        self.os.geteuid.return_value = 0
        self.os.isatty.return_value = True
        self.os.environ = {}
        self.input = stack.enter_context(patch("builtins.input", return_value="LOCAL"))
        self.warning = stack.enter_context(redirect_stderr(io.StringIO()))

    def test_preview_is_read_only(self):
        self.assertEqual(shield.preview()[0].code, "shield.plan")
        self.run.assert_not_called()
        self.input.assert_not_called()

    def test_privilege_and_console_gates_precede_any_command(self):
        self.os.geteuid.return_value = 1000
        for release in (False, True):
            with self.assertRaises(PermissionError):
                shield.change(release=release)
        self.os.geteuid.return_value = 0
        self.os.isatty.return_value = False
        with self.assertRaises(PermissionError):
            shield.change()
        self.os.isatty.return_value = True
        for key in ("SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"):
            self.os.environ = {key: "present"}
            with self.assertRaises(PermissionError):
                shield.change()
        self.run.assert_not_called()
        self.input.assert_not_called()

    def test_cancellation_prevents_preflight_and_apply(self):
        for response in ("", "yes", "local", "LOCAL please"):
            self.input.return_value = response
            with self.assertRaisesRegex(ValueError, "cancelled"):
                shield.change()
        self.assertIn("SSH", self.warning.getvalue())
        self.run.assert_not_called()

    def test_preflight_error_stops_installation(self):
        self.run.side_effect = OSError("cannot check")
        with self.assertRaisesRegex(OSError, "preflight failed"):
            shield.change()
        self.assertEqual(self.run.call_args_list, [PREFLIGHT])

    def test_only_check_and_apply_identical_timed_rules_then_verify(self):
        for protocols in ((6, 17), ("udp", "tcp")):
            self.run.reset_mock()
            self.run.side_effect = ["", "", listing(objects(protocols))]
            self.assertEqual(shield.change()[0].code, "shield.start")
            self.assertEqual(self.run.call_args_list, [PREFLIGHT, APPLY, INSPECT])
        rules = shield.RULES
        self.assertTrue(rules.startswith("create table inet security_guardian_guard\n"))
        self.assertIn("tcp timeout 15m, udp timeout 15m", rules)
        self.assertIn("policy accept;", rules)
        self.assertIn("meta l4proto @security_guardian_15min_v1 counter drop", rules)
        self.assertIn("tcp flags & (syn | ack) == ack accept", rules)
        self.assertNotIn("flush", rules)
        self.assertNotIn("delete", rules)

    def test_unconfirmed_installation_never_issues_a_blind_delete(self):
        for reply in (listing(objects(())), listing(objects((6,))), listing(objects((6, 6))),
                      listing(objects((6, 1))), listing(objects(expires=0)), "{}", TimeoutError()):
            with self.subTest(reply=str(reply)[:50]):
                self.run.reset_mock()
                self.run.side_effect = ["", "", reply]
                with self.assertRaisesRegex(OSError, "may be active"):
                    shield.change()
                self.assertEqual(self.run.call_args_list, [PREFLIGHT, APPLY, INSPECT])

    def test_release_by_verified_handle_even_when_lease_expired(self):
        for protocols in ((6, 17), ()):
            self.run.reset_mock()
            self.run.side_effect = [listing(objects(protocols)), ""]
            self.assertEqual(shield.change(release=True)[0].code, "shield.stop")
            self.assertEqual(self.run.call_args_list, [
                INSPECT, call([NFT, "delete", "table", "inet", "handle", "42"])])
        self.input.assert_not_called()

    def test_release_refuses_malformed_or_foreign_tables(self):
        bad = ["not json", "null", listing([None]), listing(objects()[:-1]),
               listing(objects() + [objects()[-1]])]
        for index, changes in (
            (1, {"name": "other"}), (1, {"flags": ["dormant"]}),
            (1, {"handle": False}), (1, {"handle": -1}), (1, {"handle": "42"}),
            (2, {"name": "other"}), (2, {"flags": []}),
            (3, {"prio": 0}), (3, {"hook": "output"}), (3, {"policy": "drop"}),
            (4, {"comment": "foreign"}), (5, {"family": "ip"}), (6, {"chain": "other"}),
        ):
            items = objects()
            next(iter(items[index].values())).update(changes)
            bad.append(listing(items))
        for index, invalid in enumerate(bad):
            with self.subTest(case=index):
                self.run.reset_mock()
                self.run.return_value = invalid
                with self.assertRaisesRegex(ValueError, "No removal attempted"):
                    shield.change(release=True)
                self.assertEqual(self.run.call_args_list, [INSPECT])


    def test_older_filter_can_be_released_but_cannot_pass_new_installation_checks(self):
        old = objects()
        del old[6]
        self.run.return_value = listing(old)
        self.assertEqual(shield.inspect_table(), 42)
        with self.assertRaises(ValueError):
            shield.inspect_table(installing=True)
