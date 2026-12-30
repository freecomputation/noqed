"""Opt-in workstation input policy. Only create an absent table or remove our own."""
import json
import os
from typing import List, Optional

from .local import run
from .model import Finding
from .sensors import NFT

TABLE = "security_guardian_input"
CHAIN = "security_guardian_workstation_v1"
_REVIEW = ("Inspect sudo nft list table inet security_guardian_input from the local console. "
           "Resolve conflicting policies before restarting security-guardian.")


def _match(left, right, op="=="):
    return {"match": {"op": op, "left": left, "right": right}}


def _meta(key, value):
    return _match({"meta": {"key": key}}, value)


def _port(field, port):
    return _match({"payload": {"protocol": "udp", "field": field}}, port)


def _continuation():
    flags = {"payload": {"protocol": "tcp", "field": "flags"}}
    for syn, ack in ((2, 16), ("syn", "ack")):
        # nft 1.0.2 on Jammy emits a flat list for the bitwise flag mask.
        for mask in ({"|": [syn, ack]}, {"|": [ack, syn]}, [syn, ack], [ack, syn], 18):
            yield [_match({"&": [flags, mask]}, ack)]


def _dhcp(version, source, destination):
    for family in (version, 2 if version == "ipv4" else 10):
        yield [_meta("nfproto", family), _port("sport", source), _port("dport", destination)]


# Each rule pairs the fixed source and allowed expressions from nft's JSON dump.
# Some versions serialize symbolic constants even when numeric output is requested.
_RULES = (
    ("lo", 'iifname "lo" accept', [[_meta("iifname", "lo")]]),
    ("tracked", "ct state established,related accept", [
        [_match({"ct": {"key": "state"}}, states, "in")]
        for states in ([2, 4], ["established", "related"], [4, 2], ["related", "established"])
    ]),
    ("continuation", "tcp flags & (syn | ack) == ack accept", list(_continuation())),
    ("dhcp4", "meta nfproto ipv4 udp sport 67 udp dport 68 accept", list(_dhcp("ipv4", 67, 68))),
    ("dhcp6", "meta nfproto ipv6 udp sport 547 udp dport 546 accept", list(_dhcp("ipv6", 547, 546))),
    ("tcp", "meta l4proto tcp drop", [[_meta("l4proto", value)] for value in (6, "tcp")]),
    ("udp", "meta l4proto udp drop", [[_meta("l4proto", value)] for value in (17, "udp")]),
)
RULES = (
    f"create table inet {TABLE}\n"
    f"add chain inet {TABLE} {CHAIN} {{ type filter hook input priority 10; policy accept; }}\n"
    + "".join(f'add rule inet {TABLE} {CHAIN} {rule} comment "security-guardian-input-v1-{tag}"\n'
              for tag, rule, _ in _RULES)
)


def _objects(*args):
    raw = run([NFT, "-j", "-a", "-n", "list", *args])
    try:
        entries = json.loads(raw)["nftables"]
        if not isinstance(entries, list):
            raise ValueError
        result = []
        for entry in entries:
            (kind, body), = entry.items()
            if not isinstance(body, dict):
                raise ValueError
            if kind != "metainfo":
                result.append((kind, body))
        return result
    except (AttributeError, KeyError, RecursionError, TypeError, ValueError):
        raise ValueError("Cannot interpret the nftables inventory.") from None


def _handle(body):
    value = body.get("handle")
    if type(value) is not int or value <= 0:
        raise ValueError("Invalid nftables handle.")
    return value


def _validate(entries):
    if [kind for kind, _ in entries] != ["table", "chain"] + ["rule"] * len(_RULES):
        raise ValueError
    table = entries[0][1]
    handle = _handle(table)
    if table.get("flags") == []:
        table.pop("flags")
    if table != {"family": "inet", "name": TABLE, "handle": handle}:
        raise ValueError
    base = {"family": "inet", "table": TABLE}
    chain = entries[1][1]
    if chain != {**base, "name": CHAIN, "type": "filter", "hook": "input",
                 "prio": 10, "policy": "accept", "handle": _handle(chain)}:
        raise ValueError
    for (_, rule), (tag, text, variants) in zip(entries[2:], _RULES):
        expr = rule.pop("expr", None)
        if rule != {**base, "chain": CHAIN, "handle": _handle(rule),
                    "comment": "security-guardian-input-v1-" + tag}:
            raise ValueError
        verdict = text.split()[-1]
        if not isinstance(expr, list) or not expr or expr[-1] != {verdict: None}:
            raise ValueError
        if expr[:-1] not in variants:
            raise ValueError
    return handle


def inspect_table() -> Optional[int]:
    """Return the verified handle, or None only after a successful inventory."""
    if os.geteuid() != 0:
        raise PermissionError("The workstation firewall requires administrator access.")
    tables = _objects("tables", "inet")
    if any(kind != "table" or not isinstance(body.get("name"), str)
           or not isinstance(body.get("family"), str) for kind, body in tables):
        raise ValueError("Unexpected nftables inventory.")
    found = [body for _, body in tables if body["family"] == "inet" and body["name"] == TABLE]
    if not found:
        return None
    entries = _objects("table", "inet", TABLE)
    try:
        handle = _validate(entries)
        if len(found) != 1 or found[0].get("handle", handle) != handle or found[0].get("flags"):
            raise ValueError
        return handle
    except (TypeError, ValueError, RecursionError):
        raise ValueError("Unrecognized or changed workstation firewall. " + _REVIEW) from None


def preflight(*, fresh=False):
    """Check privileges, existing policy or the proposed transaction without writing."""
    if inspect_table() is None:
        run([NFT, "-c", "-f", "-"], data=RULES.encode())
    elif fresh:
        raise ValueError("The workstation table already exists. Review ownership before setup.")


def _failed(operation):
    return [Finding("firewall.input", "Network", "high", "Workstation firewall unconfirmed",
                    f"Could not verify {operation}. The table may be absent, changed, "
                    "in use by another policy or unreadable.", _REVIEW)]


def reconcile() -> List[Finding]:
    """The kernel's exclusive create also handles a concurrent table creation."""
    try:
        installed = inspect_table() is None
        if installed:
            run([NFT, "-c", "-f", "-"], data=RULES.encode())
            run([NFT, "-f", "-"], data=RULES.encode())
            if inspect_table() is None:
                return _failed("installation")
    except (OSError, ValueError):
        return _failed("the active policy")
    action = "Installed and verified" if installed else "Verified"
    return [Finding("firewall.input", "Network", "info", "Workstation input guard",
                    action + " the security-guardian IPv4 and IPv6 input rules for TCP and UDP.",
                    "Review inbound service needs at the local console before disabling protection.")]


def release() -> List[Finding]:
    """Remove only an exact policy match, using the observed table handle."""
    try:
        handle = inspect_table()
        if handle is not None:
            run([NFT, "delete", "table", "inet", "handle", str(handle)])
            if inspect_table() is not None:
                return _failed("removal")
    except (OSError, ValueError):
        return _failed("removal")
    return [Finding("firewall.input", "Network", "info", "Workstation guard absent",
                    "The dedicated inet security_guardian_input table is absent.",
                    "Review the permanent firewall before connecting to an untrusted network.")]
