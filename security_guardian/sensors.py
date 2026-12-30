"""Read evidence from this network namespace and the local system journal."""
import ipaddress
import json
import os
import re
import sys
from pathlib import Path

from .local import run
from .model import Finding

NFT = "/usr/sbin/nft"
UFW = "/usr/sbin/ufw"
JOURNAL = "/usr/bin/journalctl"
MAX_SOCKETS = 16384


def _addr(encoded, ipv6):
    if len(encoded) != (32 if ipv6 else 8) or not re.fullmatch("[0-9A-Fa-f]+", encoded):
        raise ValueError("address width")
    words = (int(encoded[i:i + 8], 16) for i in range(0, len(encoded), 8))
    return ipaddress.ip_address(b"".join(w.to_bytes(4, sys.byteorder) for w in words))


def listeners(root=Path("/"), *, tables=None):
    """Include unconnected UDP bindings. Never connect to a port or resolve names."""
    found = set()
    gaps = []
    for name in ("tcp", "tcp6", "udp", "udp6"):
        ipv6 = name.endswith("6")
        tcp = name.startswith("tcp")
        path = root / "proc/net" / name
        rows = set()
        try:
            with path.open("rb") as stream:
                if b"local_address" not in stream.readline(1024):
                    raise ValueError("bad header")
                for i in range(MAX_SOCKETS + 1):
                    line = stream.readline(1024)
                    if not line:
                        break
                    if i == MAX_SOCKETS or not line.endswith(b"\n"):
                        raise ValueError("truncated table")
                    fields = line.decode("ascii").split()
                    if len(fields) < 10 or not re.fullmatch("[0-9A-Fa-f]{2}", fields[3]):
                        raise ValueError("short row")
                    if fields[3].upper() != ("0A" if tcp else "07"):
                        continue
                    host, port = fields[1].split(":")
                    address = _addr(host, ipv6)
                    mapped = getattr(address, "ipv4_mapped", None)
                    if (mapped or address).is_loopback:
                        continue
                    port = int(port, 16)
                    uid = int(fields[7])
                    if not 0 <= port <= 65535 or uid < 0:
                        raise ValueError("bad socket")
                    label = f"[{address}]" if ipv6 else str(address)
                    rows.add(f"{name[:3]} {label}:{port} uid={uid}")
        except (OSError, ValueError, OverflowError):
            gaps.append(name)
        else:
            if tables is not None:
                tables[name] = rows
        found.update(rows)
    return found, gaps


def summarize(values, maximum=12):
    entries = sorted(values)
    rest = len(entries) - maximum
    return ", ".join(entries[:maximum]) + (f" (+{rest} more)" if rest > 0 else "")


def network(root=Path("/"), *, tables=None):
    sockets, gaps = listeners(root, tables=tables)
    results = []
    if gaps:
        results.append(Finding(
            "net.partial", "Network", "unknown", "Socket visibility is incomplete",
            "Unavailable, oversized or invalid tables: " + ", ".join(gaps),
            "Inspect the network namespace and /proc/net. An absent IPv6 stack also causes this."))
    if sockets or not gaps:
        results.append(Finding(
            "net.binds", "Network", "review" if sockets else "ok",
            f"{len(sockets)} non-loopback TCP/UDP binding{'s' if len(sockets) != 1 else ''}",
            summarize(sockets) or "No TCP listeners or unconnected UDP sockets beyond loopback.",
            "Check owners with sudo ss -lntup. Bindings can include DHCP and discovery. "
            "A binding alone does not establish reachability."))
    return results, sockets if not gaps else None


def _drop_families(doc):
    dormant = {(obj["table"]["family"], obj["table"]["name"])
               for obj in doc["nftables"] if "table" in obj
               and "dormant" in obj["table"].get("flags", ())}
    families = set()
    for obj in doc["nftables"]:
        chain = obj.get("chain", {})
        if (chain.get("hook") == "input" and chain.get("type") == "filter"
                and chain.get("policy") == "drop"
                and (chain["family"], chain["table"]) not in dormant):
            families.add(chain["family"])
    return families & {"ip", "ip6", "inet"}


def _shield_status(doc):
    for item in doc["nftables"]:
        entry = item.get("set", {})
        if (entry.get("family") == "inet" and entry.get("table") == "security_guardian_guard"
                and entry.get("name") == "security_guardian_15min_v1"):
            count = len(entry.get("elem", []))
            return [Finding("net.shield", "Network", "info", "Temporary shield table present",
                            f"{count} protocol entries reported. Empty means the lease has expired. "
                            "Rule effectiveness is unverified.",
                            "Inspect sudo nft list table inet security_guardian_guard. "
                            "Use sudo ./security-guardian shield --release to remove it.")]
    return []


def _workstation_status(doc):
    # The workstation chain has an accept policy and explicit terminal drops.
    # A name match alone says nothing about the expressions or rule order.
    if not any(t.get("family") == "inet" and t.get("name") == "security_guardian_input"
               for t in (obj.get("table", {}) for obj in doc["nftables"])):
        return None
    from .firewall import inspect_table
    advice = "Inspect sudo nft list table inet security_guardian_input from the local console."
    try:
        handle = inspect_table()
    except ValueError:
        return Finding("net.filter", "Network", "high", "security-guardian input rules unrecognized",
                       "The live inventory or workstation rules failed validation.", advice)
    except OSError:
        handle = None
    if handle is None:
        return Finding("net.filter", "Network", "unknown", "security-guardian input guard unconfirmed",
                       "The table disappeared or could not be read during verification.", advice)
    return Finding("net.filter", "Network", "info", "security-guardian workstation input guard verified",
                   "IPv4 and IPv6 TCP and UDP drop rules match the workstation profile. "
                   "Exceptions include loopback, tracked flows, TCP continuation and DHCP replies.",
                   advice)


def firewall():
    advice = ("Review input rules and exceptions at the local console with sudo nft list ruleset "
              "or sudo ufw status verbose. Verify both IP families before relying on filtering.")
    extra = []
    if os.geteuid() == 0:
        families = None
        workstation = None
        try:
            doc = json.loads(run([NFT, "-j", "-n", "list", "ruleset"]))
            workstation = _workstation_status(doc)
            if workstation:
                extra.append(workstation)
            families = _drop_families(doc)
            extra.extend(_shield_status(doc))
            if "inet" in families or {"ip", "ip6"} <= families:
                code = "net.default" if workstation else "net.filter"
                return extra + [Finding(code, "Network", "info", "Default-drop input policy observed",
                                "nftables families: " + ", ".join(sorted(families))
                                + ". Exceptions and legacy rules are unverified.", advice)]
        except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
            pass
        try:
            status = run([UFW, "status", "verbose"])
            if status.startswith("Status: active\n"):
                restrictive = any(line.startswith(("Default: deny (incoming)", "Default: reject (incoming)"))
                                  for line in status.splitlines())
                code = "net.ufw" if workstation else "net.filter"
                return extra + [Finding(code, "Network", "info" if restrictive else "review",
                                "UFW reports active", ("Incoming default deny/reject reported."
                                if restrictive else "Incoming deny default unconfirmed.")
                                + " IPv6 coverage and exceptions unverified.", advice)]
        except (OSError, ValueError):
            pass
        if workstation:
            return extra
        if families is not None:
            return extra + [Finding("net.filter", "Network", "review", "Check inbound firewall coverage",
                            "Default drop for both IP families was not observed. "
                            "Explicit drop rules or another firewall may still apply.", advice)]
    return extra + [Finding("net.filter", "Network", "unknown", "Firewall policy unverified",
                    "Reading live rules needs privileges and a supported nft or UFW tool.", advice)]


def auth():
    """Count events only. Exclude journal fields, IP addresses and account names from results."""
    advice = ("Review authentication logs locally with sudo journalctl --since=-15min. "
              "Confirm the sessions you recognize and investigate unexpected access.")
    if os.geteuid() != 0:
        return [Finding("auth.window", "Access", "unknown", "System sign-in history unavailable",
                        "A user journal may omit system authentication events.", advice)]
    args = [JOURNAL, "--system", "--no-pager", "-q", "--since=-15min", "-n", "401",
            "-o", "json", "--output-fields=MESSAGE,_COMM",
            "_UID=0", "_COMM=sshd", "_COMM=sshd-session", "_COMM=sshd-auth", "_COMM=login",
            "_COMM=su", "_COMM=sudo", "_COMM=lightdm", "_COMM=gdm-password"]
    try:
        lines = run(args).splitlines()
        failures = roots = ssh = 0
        if not lines:
            # journalctl also succeeds on hosts with no journal files.
            if not run([JOURNAL, "-q", "--system", "--no-pager", "-n", "1",
                        "-o", "json", "--output-fields=_COMM"]).strip():
                raise ValueError("no system journal")
        for line in lines:
            event = json.loads(line)
            msg, comm = event["MESSAGE"], event["_COMM"]
            if not isinstance(msg, str) or not isinstance(comm, str):
                raise ValueError("binary journal field")
            if comm.startswith("sshd"):
                if msg.startswith(("Failed password ", "Failed publickey ", "Failed keyboard-interactive")):
                    failures += 1
                elif msg.startswith("Accepted "):
                    ssh += 1
                    roots += int(" for root from " in msg)
            elif "authentication failure" in msg.lower():
                failures += 1
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return [Finding("auth.window", "Access", "unknown", "Sign-in history unavailable",
                        "The system journal could not be read within the local limits.", advice)]
    level = "high" if roots or failures >= 8 else "review" if failures or ssh else "ok"
    rows = [Finding("auth.window", "Access", level, "Privileged sign-in logs over 15 minutes",
                    f"{failures} failure messages, {ssh} accepted SSH messages, "
                    f"{roots} SSH root acceptance messages in sampled services.", advice)]
    if len(lines) >= 401:
        rows.append(Finding("auth.partial", "Access", "unknown", "Sign-in sample capped",
                            "Only the newest 401 matching journal records were examined.", advice))
    return rows
