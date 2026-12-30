"""A short-lived workstation input filter. All nft commands use fixed tokens."""
import json
import os
import sys

from .local import run
from .model import Finding
from .sensors import NFT

TABLE = "security_guardian_guard"
CHAIN = "security_guardian_input_v1"
LEASE = "security_guardian_15min_v1"

# Existing TCP flows can predate conntrack. Let non-SYN acknowledgments reach TCP.
# The timeout is in the kernel. Losing the CLI or terminal cannot extend it.
RULES = f"""create table inet {TABLE}
add set inet {TABLE} {LEASE} {{ type inet_proto; flags timeout; }}
add element inet {TABLE} {LEASE} {{ tcp timeout 15m, udp timeout 15m }}
add chain inet {TABLE} {CHAIN} {{ type filter hook input priority 10; policy accept; }}
add rule inet {TABLE} {CHAIN} iifname "lo" accept comment "security-guardian-v1-lo"
add rule inet {TABLE} {CHAIN} ct state established,related accept comment "security-guardian-v1-established"
add rule inet {TABLE} {CHAIN} tcp flags & (syn | ack) == ack accept comment "security-guardian-v1-continuation"
add rule inet {TABLE} {CHAIN} meta nfproto ipv4 udp sport 67 udp dport 68 accept comment "security-guardian-v1-dhcp4"
add rule inet {TABLE} {CHAIN} meta nfproto ipv6 udp sport 547 udp dport 546 accept comment "security-guardian-v1-dhcp6"
add rule inet {TABLE} {CHAIN} meta l4proto @{LEASE} counter drop comment "security-guardian-v1-lease"
"""

REVIEW = ("Inspect with sudo nft list table inet security_guardian_guard. "
          "Use sudo ./security-guardian shield --release to remove the dedicated table, even after expiry.")


def preview():
    return [Finding("shield.plan", "Network", "info", "15-minute inbound shield - preview",
                    "Block new inbound TCP sessions and unsolicited UDP over IPv4 and IPv6. "
                    "Keep loopback, tracked replies, TCP continuation packets and DHCP client replies. "
                    "New SSH sessions, local sharing and discovery may stop.",
                    "From a local console only, use sudo ./security-guardian shield --apply. " + REVIEW)]


def inspect_table(*, installing=False):
    """Never remove an unrelated table that happens to have the same name."""
    raw = run([NFT, "-j", "-a", "-n", "list", "table", "inet", TABLE])
    try:
        objects = json.loads(raw)["nftables"]
        seen = []
        tags = []
        handle = None
        for obj in objects:
            (kind, body), = obj.items()
            if kind == "metainfo":
                continue
            if body["family"] != "inet":
                raise ValueError
            if kind == "table":
                if body["name"] != TABLE or "dormant" in body.get("flags", ()):
                    raise ValueError
                handle = body["handle"]
            elif body["table"] != TABLE:
                raise ValueError
            elif kind == "set":
                if (body["name"] != LEASE or body["type"] != "inet_proto"
                        or "timeout" not in body["flags"]):
                    raise ValueError
                if installing:
                    entries = body["elem"]
                    if len(entries) != 2 or any(item["elem"]["expires"] <= 0 for item in entries):
                        raise ValueError
                    if {str(item["elem"]["val"]) for item in entries} not in (
                            {"6", "17"}, {"tcp", "udp"}):
                        raise ValueError
            elif kind == "chain":
                if (body["name"] != CHAIN or body["hook"] != "input"
                        or body["prio"] != 10 or body["policy"] != "accept" or body["type"] != "filter"):
                    raise ValueError
            elif kind == "rule":
                tags.append(body["comment"])
                if body["chain"] != CHAIN:
                    raise ValueError
            else:
                raise ValueError
            seen.append(kind)
        expected = ["security-guardian-v1-" + tag for tag in
                    ("lo", "established", "continuation", "dhcp4", "dhcp6", "lease")]
        # Permit release of the first version while requiring the current layout on install.
        if tags != expected and (installing or tags != expected[:2] + expected[3:]):
            raise ValueError
        if (type(handle) is not int or handle <= 0 or
                sorted(seen) != ["chain"] + ["rule"] * len(tags) + ["set", "table"]):
            raise ValueError
        return handle
    except (KeyError, ValueError, AttributeError, TypeError, RecursionError):
        raise ValueError("Unexpected table layout. No removal attempted. " + REVIEW) from None


def change(*, release=False):
    if os.geteuid() != 0:
        raise PermissionError("The temporary shield requires root and nftables")
    if release:
        handle = inspect_table()
        # Reference the observed numeric handle so a replacement table is not selected by name.
        run([NFT, "delete", "table", "inet", "handle", str(handle)])
        return [Finding("shield.stop", "Network", "info", "Shield table removed",
                        "Only the dedicated inet security_guardian_guard table was deleted.",
                        "Review your permanent firewall rules.")]
    if any(os.environ.get(k) for k in ("SSH_TTY", "SSH_CONNECTION", "SSH_CLIENT")):
        raise PermissionError("Use the local console to activate the shield")
    if not os.isatty(0):
        raise PermissionError("Shield activation needs an interactive console")
    print("New incoming SSH, sharing and discovery can stop for 15 minutes. "
          "Use the machine's local console. Type LOCAL to continue.", file=sys.stderr)
    if input().strip() != "LOCAL":
        raise ValueError("Shield cancelled before any change")
    try:
        run([NFT, "-c", "-f", "-"], data=RULES.encode())
    except OSError as error:
        raise OSError(f"Shield preflight failed ({error}). Check nftables and permissions. "
                      "An existing shield must be released before reuse. " + REVIEW) from error
    try:
        run([NFT, "-f", "-"], data=RULES.encode())
        inspect_table(installing=True)
    except (OSError, ValueError) as error:
        raise OSError(f"Shield installation unconfirmed ({error}). "
                      "The timed filter may be active. " + REVIEW) from error
    return [Finding("shield.start", "Network", "info", "Timed shield installed",
                    "The kernel expires the TCP and UDP set elements after 15 minutes. "
                    "The inactive table remains until released or rebooted.", REVIEW)]
