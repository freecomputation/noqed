"""Use synthetic nft JSON and a mocked runner. Never change a live firewall."""
import json
import unittest
from contextlib import ExitStack
from unittest.mock import call, patch

from security_guardian import firewall

NFT = "/usr/sbin/nft"
INVENTORY = call([NFT, "-j", "-a", "-n", "list", "tables", "inet"])
READ = call([NFT, "-j", "-a", "-n", "list", "table", "inet", "security_guardian_input"])
CHECK = call([NFT, "-c", "-f", "-"], data=firewall.RULES.encode())
APPLY = call([NFT, "-f", "-"], data=firewall.RULES.encode())
DELETE = call([NFT, "delete", "table", "inet", "handle", "73"])
META = {"metainfo": {"json_schema_version": 1}}
OTHER = {"table": {"family": "inet", "name": "unrelated", "handle": 1}}
TABLE = {"table": {"family": "inet", "name": "security_guardian_input", "handle": 73}}
ABSENT = json.dumps({"nftables": [META, OTHER]})
PRESENT = json.dumps({"nftables": [META, OTHER, TABLE]})


def sample(symbolic=False):
    def match(left, right, op="=="):
        return {"match": {"left": left, "op": op, "right": right}}

    def meta(name, value):
        return match({"meta": {"key": name}}, value)

    def port(field, value):
        return match({"payload": {"field": field, "protocol": "udp"}}, value)

    syn, ack = ("syn", "ack") if symbolic else (2, 16)
    mask = {"&": [{"payload": {"field": "flags", "protocol": "tcp"}}, {"|": [syn, ack]}]}
    state = ["established", "related"] if symbolic else [2, 4]
    accept = {"accept": None}
    drop = {"drop": None}
    entries = [
        ("lo", [meta("iifname", "lo"), accept]),
        ("tracked", [match({"ct": {"key": "state"}}, state, "in"), accept]),
        ("continuation", [match(mask, ack), accept]),
        ("dhcp4", [meta("nfproto", "ipv4" if symbolic else 2), port("sport", 67),
                   port("dport", 68), accept]),
        ("dhcp6", [meta("nfproto", "ipv6" if symbolic else 10), port("sport", 547),
                   port("dport", 546), accept]),
        ("tcp", [meta("l4proto", "tcp" if symbolic else 6), drop]),
        ("udp", [meta("l4proto", "udp" if symbolic else 17), drop]),
    ]
    base = {"family": "inet", "table": "security_guardian_input"}
    name = "security_guardian_workstation_v1"
    return [META, {"table": TABLE["table"].copy()},
            {"chain": {**base, "name": name, "type": "filter", "hook": "input",
                       "prio": 10, "policy": "accept", "handle": 1}},
            *[{"rule": {**base, "chain": name, "expr": expr, "handle": index,
                        "comment": "security-guardian-input-v1-" + label}}
              for index, (label, expr) in enumerate(entries, 2)]]


def full(items):
    return json.dumps({"nftables": items})


class FirewallTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.run = stack.enter_context(patch.object(firewall, "run", autospec=True))
        self.uid = stack.enter_context(patch.object(firewall.os, "geteuid", return_value=0))

    def test_unprivileged_actions_never_invoke_nft(self):
        self.uid.return_value = 1000
        with self.assertRaises(PermissionError):
            firewall.preflight()
        self.assertEqual(firewall.reconcile()[0].level, "high")
        self.assertEqual(firewall.release()[0].level, "high")
        self.run.assert_not_called()

    def test_preflight_never_applies(self):
        self.run.side_effect = [ABSENT, "", PRESENT, full(sample())]
        firewall.preflight()
        firewall.preflight()
        self.assertEqual(self.run.call_args_list, [INVENTORY, CHECK, INVENTORY, READ])

    def test_only_missing_table_is_created_then_checked(self):
        self.run.side_effect = [ABSENT, "", "", PRESENT, full(sample())]
        self.assertEqual(firewall.reconcile()[0].level, "info")
        self.assertEqual(self.run.call_args_list, [INVENTORY, CHECK, APPLY, INVENTORY, READ])
        rules = firewall.RULES
        self.assertTrue(rules.startswith("create table inet security_guardian_input\n"))
        self.assertIn("type filter hook input priority 10; policy accept;", rules)
        self.assertIn("tcp flags & (syn | ack) == ack accept", rules)
        self.assertIn("ct state established,related accept", rules)
        self.assertIn("udp sport 547 udp dport 546 accept", rules)
        self.assertIn("udp sport 67 udp dport 68 accept", rules)
        self.assertIn('iifname "lo" accept', rules)
        for protocol in ("tcp", "udp"):
            self.assertIn(f"meta l4proto {protocol} drop", rules)
        for token in ("flush", "delete", "timeout", "replace", "output", "forward"):
            self.assertNotIn(token, rules)

    def test_first_installation_does_not_take_over_matching_table(self):
        self.run.side_effect = [PRESENT, full(sample())]
        with self.assertRaisesRegex(ValueError, "already exists"):
            firewall.preflight(fresh=True)
        self.assertEqual(self.run.call_count, 2)

    def test_existing_matching_table_is_left_untouched(self):
        for symbolic in (False, True):
            self.run.reset_mock()
            self.run.side_effect = [PRESENT, full(sample(symbolic))]
            self.assertEqual(firewall.reconcile()[0].level, "info")
            self.assertEqual(self.run.call_args_list, [INVENTORY, READ])

    def test_jammy_flat_tcp_flag_mask(self):
        for mask in ([2, 16], [16, 2], ["syn", "ack"], ["ack", "syn"]):
            data = sample(symbolic=isinstance(mask[0], str))
            data[5]["rule"]["expr"][0]["match"]["left"]["&"][1] = mask
            self.run.side_effect = [PRESENT, full(data)]
            self.assertEqual(firewall.inspect_table(), 73)
        for mask in ([2], [16], [2, 16, 4], ["rst", "ack"]):
            data = sample()
            data[5]["rule"]["expr"][0]["match"]["left"]["&"][1] = mask
            self.run.side_effect = [PRESENT, full(data)]
            with self.assertRaises(ValueError):
                firewall.inspect_table()

    def test_release_rechecks_absence_and_can_repeat(self):
        self.run.side_effect = [PRESENT, full(sample()), "", ABSENT, ABSENT]
        self.assertEqual(firewall.release()[0].level, "info")
        self.assertEqual(firewall.release()[0].level, "info")
        self.assertEqual(self.run.call_args_list, [INVENTORY, READ, DELETE, INVENTORY, INVENTORY])

    def test_edited_or_foreign_table_is_never_rewritten_or_removed(self):
        bad = [sample()[:-1], sample() + [sample()[3]], [OTHER]]
        for index, changes in (
            (1, {"flags": ["dormant"]}), (1, {"handle": True}), (1, {"handle": 74}),
            (2, {"policy": "drop"}), (2, {"prio": 9}), (2, {"hook": "forward"}),
            (3, {"comment": "other"}), (4, {"family": "ip"}), (5, {"chain": "other"}),
            (6, {"table": "elsewhere"}), (7, {"handle": 0}), (8, {"expr": [{"accept": None}]}),
        ):
            items = sample()
            next(iter(items[index].values())).update(changes)
            bad.append(items)
        # Changing just a match or verdict must fail even if the tag survives.
        modified = sample()
        modified[6]["rule"]["expr"][2]["match"]["right"] = 22
        bad.append(modified)
        modified = sample()
        modified[-1]["rule"]["expr"][-1] = {"accept": None}
        bad.append(modified)
        for index, invalid in enumerate(bad):
            for action in (firewall.reconcile, firewall.release):
                with self.subTest(case=index, action=action.__name__):
                    self.run.reset_mock()
                    self.run.side_effect = [PRESENT, full(invalid)]
                    self.assertEqual(action()[0].level, "high")
                    self.assertEqual(self.run.call_args_list, [INVENTORY, READ])

    def test_unreadable_inventory_is_never_treated_as_absence(self):
        for result in (OSError(), TimeoutError(), "bad", "null", full([None]), full([{}])):
            self.run.reset_mock()
            self.run.side_effect = [result]
            self.assertEqual(firewall.reconcile()[0].level, "high")
            self.assertEqual(self.run.call_args_list, [INVENTORY])

    def test_failed_check_racing_create_or_disappearance_is_reported(self):
        for responses, calls in (
            ([ABSENT, OSError()], [INVENTORY, CHECK]),
            ([ABSENT, "", OSError()], [INVENTORY, CHECK, APPLY]),
            ([ABSENT, "", "", ABSENT], [INVENTORY, CHECK, APPLY, INVENTORY]),
            ([PRESENT, OSError()], [INVENTORY, READ]),
        ):
            self.run.reset_mock()
            self.run.side_effect = responses
            self.assertEqual(firewall.reconcile()[0].level, "high")
            self.assertEqual(self.run.call_args_list, calls)

    def test_replacement_after_release_is_not_removed_again(self):
        self.run.side_effect = [PRESENT, full(sample()), "", PRESENT, full(sample())]
        self.assertEqual(firewall.release()[0].level, "high")
        self.assertEqual(self.run.call_args_list, [INVENTORY, READ, DELETE, INVENTORY, READ])
