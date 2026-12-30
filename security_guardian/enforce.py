"""Continuously enforce a small, fixed profile and track verified ownership."""
import fcntl
import json
import os
import re
import socket
from contextlib import contextmanager
from pathlib import Path

from . import guard
from .model import Finding

_STORE = "security-guardian-enforce"
_MAX_INTERFACES = 32
_REDIRECT = guard._Rule(0, 1, "IPv4 redirects", "Disable ICMP route redirects on this host.")
_IFNAME = r"[a-zA-Z0-9_+-][a-zA-Z0-9_.+-]{0,14}"
_DEVICE = re.compile(r"net\.ipv4\.conf\.(" + _IFNAME +
                     r")\.(send_redirects|accept_redirects)@([1-9][0-9]{0,9})")
_RULES = {
    **guard._RULES,
    "kernel.dmesg_restrict": guard._Rule(
        1, 1, "Kernel log access", "Reading the kernel log buffer can require CAP_SYSLOG."),
    "kernel.kptr_restrict": guard._Rule(
        1, 2, "Kernel pointer disclosure", "Restrict kernel pointers printed with %pK."),
    "net.ipv4.tcp_syncookies": guard._Rule(
        1, 2, "TCP SYN cookies", "Allow fallback SYN cookies when the listen backlog overflows."),
    "net.ipv4.conf.all.accept_source_route": guard._Rule(
        0, 1, "IPv4 source routing", "Reject IPv4 source-route options using the global gate."),
    **{f"net.ipv4.conf.{scope}.{setting}": _REDIRECT
       for scope in ("all", "default") for setting in ("send_redirects", "accept_redirects")},
}


def _rule(key):
    if key in _RULES:
        return _RULES[key]
    match = _DEVICE.fullmatch(key)
    if not match or match[1] in ("all", "default") or int(match[3]) > 2147483647:
        raise ValueError("Unexpected network interface control")
    return _REDIRECT


def _needs_repair(key, value):
    rule = _rule(key)
    return value != 0 if rule.minimum == 0 else value < rule.minimum


def _devices(root):
    # Never expand an unbounded or ambiguous set of network namespace entries.
    with guard._directory(root, "proc", "sys", "net", "ipv4", "conf") as directory:
        devices = []
        skipped = 0
        with os.scandir(directory) as entries:
            for entry in entries:
                name = entry.name
                if name in ("all", "default"):
                    continue
                if len(devices) + skipped >= _MAX_INTERFACES:
                    raise ValueError("Too many network interfaces")
                if not re.fullmatch(_IFNAME, name) or not entry.is_dir(follow_symlinks=False):
                    skipped += 1
                    continue
                devices.append((name, socket.if_nametoindex(name)))
    rules = {f"net.ipv4.conf.{name}.{setting}@{index}": _REDIRECT
             for name, index in sorted(devices) for setting in ("send_redirects", "accept_redirects")}
    return rules, skipped


class _Replaced(ValueError):
    """An interface name now belongs to a different kernel interface."""


@contextmanager
def _knob(root, key, mode=os.O_RDONLY):
    if key in _RULES:
        parts = key.split(".")
    else:
        _rule(key)  # Strict allowlist before using a journal entry as a path.
        name, leaf, index = _DEVICE.fullmatch(key).groups()
        parts = ("net", "ipv4", "conf", name, leaf)
    with guard._directory(root, "proc", "sys", *parts[:-1]) as directory:
        with guard._file(directory, parts[-1], mode) as fd:
            if key not in _RULES and socket.if_nametoindex(name) != int(index):
                raise _Replaced("Network interface identity changed")
            yield fd


def _yama(root):
    key = "kernel.yama.ptrace_scope"
    try:
        with guard._directory(root, "proc", "sys", "kernel", "yama") as parent:
            with guard._file(parent, "ptrace_scope") as fd:
                raw = os.read(fd, 64)
        if not re.fullmatch(rb"[0-3]\n?", raw):
            raise ValueError("Unexpected Yama value")
    except (ValueError, OSError) as error:
        return _finding(key, "unknown", "Yama scope unavailable", f"could not be read ({error}).",
                        "Check Yama support and local kernel policy.")
    value = int(raw)
    return _finding(key, "review" if value == 0 else "ok", "Yama tracing policy",
                    f"= {value}. Advisory only.",
                    "Scope 1 restricts attaching to unrelated processes. Review debugger needs.")


@contextmanager
def _locked(root, create):
    if os.geteuid() != guard._ADMIN:
        raise PermissionError("Kernel enforcement requires root")
    with guard._directory(root, "run") as run:
        try:
            os.stat(_STORE, dir_fd=run, follow_symlinks=False)
        except FileNotFoundError:
            if not create:
                yield None, None
                return
            try:
                os.mkdir(_STORE, mode=0o700, dir_fd=run)
            except FileExistsError:
                pass
        with guard._directory(root, "run", _STORE) as store:
            if os.fstat(store).st_mode & 0o077:
                raise ValueError("Kernel enforcement directory must be private")
            fcntl.flock(store, fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield store, guard._boot(root)


def _load(store, boot):
    if store is None:
        return {}
    try:
        with guard._file(store, guard._RECORD, private=True) as fd:
            raw = os.read(fd, 16385)
    except FileNotFoundError:
        return {}
    if len(raw) > 16384:
        raise ValueError("Oversize kernel enforcement record")
    try:
        record = json.loads(raw, object_pairs_hook=guard._unique)
    except RecursionError as error:
        raise ValueError("Malformed kernel enforcement record") from error
    if (not isinstance(record, dict) or set(record) != {"boot", "before"}
            or record["boot"] != boot or not isinstance(record["before"], dict)
            or not record["before"] or len(record["before"]) > len(_RULES) + 2 * _MAX_INTERFACES):
        raise ValueError("Invalid kernel enforcement record or boot ID mismatch")
    for key, entry in record["before"].items():
        rule = _rule(key)
        if (not isinstance(entry, dict)
                or set(entry) != {"old", "target", "verified"}
                or type(entry["old"]) is not int or type(entry["target"]) is not int
                or type(entry["verified"]) is not bool
                or entry["target"] != rule.minimum or not 0 <= entry["old"] <= rule.maximum
                or not _needs_repair(key, entry["old"])):
            raise ValueError("Unexpected kernel enforcement record entry")
    return record["before"]


def _read(root, key):
    if key in guard._RULES:
        return guard._value(root, key)
    with _knob(root, key) as fd:
        data = os.read(fd, 64)
    if data not in (b"0", b"1", b"2", b"0\n", b"1\n", b"2\n") or int(data) > _rule(key).maximum:
        raise ValueError(f"Unrecognized value for {key}")
    return int(data)


def _change(root, key, expected, target):
    with _knob(root, key, os.O_WRONLY) as fd:
        if _read(root, key) != expected:
            raise ValueError(f"{key} changed before the write")
        if key in guard._RULES:
            guard._write(root, key, fd, target)
        else:
            raw = f"{target}\n".encode("ascii")
            if os.write(fd, raw) != len(raw) or _read(root, key) != target:
                raise OSError(f"Cannot verify {key} after writing")


def _finding(key, level, title, evidence, advice):
    # Service summaries omit evidence. Keep custom interface names out of codes.
    match = _DEVICE.fullmatch(key)
    code = f"net.ipv4.ifindex{match[3]}.{match[2]}" if match else key
    return Finding("enforce." + code, "Kernel", level, title, f"{key} {evidence}", advice)


def reconcile(root=Path("/")):
    """Keep independent controls working even if the kernel lacks one of them."""
    findings = []
    with _locked(root, True) as (store, boot):
        records = _load(store, boot)
        try:
            devices, skipped = _devices(root)
        except (ValueError, OSError) as error:
            devices = {}
            findings.append(_finding("interfaces", "unknown", "IPv4 interface checks incomplete",
                                     f"could not be enumerated ({error}).",
                                     "Verify network interface names, count and permissions."))
        else:
            if skipped:
                findings.append(_finding("interfaces", "unknown", "IPv4 interface checks incomplete",
                                         f"skipped {skipped} unsupported entries.",
                                         "Review the interface names and procfs layout."))
            for key in list(records):
                if key not in _RULES and key not in devices:
                    del records[key]
                    guard._save(store, boot, records)
        for key, rule in {**_RULES, **devices}.items():
            try:
                current = _read(root, key)
            except (ValueError, OSError) as error:
                findings.append(_finding(key, "unknown", rule.label + " unavailable",
                                         f"could not be read ({error}).",
                                         "Check kernel support, permissions and procfs access."))
                continue

            target = rule.minimum
            if not _needs_repair(key, current):
                entry = records.get(key)
                if entry and (current != entry["target"] or not entry["verified"]):
                    # A stronger independent setting, or a crash before verification.
                    # Never claim this value as our own on a later release.
                    del records[key]
                    guard._save(store, boot, records)
                    findings.append(_finding(key, "review", "Restoration claim dropped",
                                             f"= {current}. Previous write unconfirmed or superseded.",
                                             "Current protection meets the minimum. Review local policy."))
                else:
                    expected = "off" if target == 0 else f"minimum {target}"
                    findings.append(_finding(key, "ok", rule.label,
                                             f"= {current}  /  {expected}", rule.purpose))
                continue

            # A new decrease supersedes our old claim. Only the value observed
            # immediately before this repair is a candidate for restoration.
            records[key] = {"old": current, "target": target, "verified": False}
            guard._save(store, boot, records)
            try:
                _change(root, key, current, target)
            except (ValueError, OSError) as error:
                findings.append(_finding(key, "high", "Kernel repair unconfirmed",
                                         f"= {current} -> {target} failed ({error}).",
                                         "Check permissions and competing policy writers. "
                                         "Automatic restoration requires a verified change."))
                continue
            records[key]["verified"] = True
            guard._save(store, boot, records)
            findings.append(_finding(key, "info", "Kernel protection raised",
                                     f"= {current} -> {target}. Read back successfully.",
                                     "Investigate repeated corrections to this value."))
    findings.append(_yama(root))
    return findings


def release(root=Path("/")):
    """Revert verified, still-current repairs only. Preserve failed entries for retry."""
    findings = []
    with _locked(root, False) as (store, boot):
        records = _load(store, boot)
        devices = None
        if any(key not in _RULES for key in records):
            try:
                devices, _ = _devices(root)
            except (OSError, ValueError):
                pass  # Individual checks below still verify the interface index.
        for key, entry in list(records.items()):
            old, target = entry["old"], entry["target"]
            if not entry["verified"]:
                result = _finding(key, "review", "Unconfirmed write left untouched",
                                  "has no verified repair.", "Check the current value manually.")
            elif devices is not None and key not in _RULES and key not in devices:
                result = _finding(key, "review", "Interface removed or replaced",
                                  "no longer matches the recorded device.", "No restoration attempted.")
            else:
                try:
                    current = _read(root, key)
                    if current == target:
                        _change(root, key, current, old)
                        result = _finding(key, "info", "Previous setting restored",
                                          f"= {target} -> {old}. Read back successfully.",
                                          "The previous setting provides less protection.")
                    else:
                        result = _finding(key, "review", "Independent setting preserved",
                                          f"= {current}. Last verified repair was {target}.",
                                          "Check the current value against local policy.")
                except _Replaced:
                    result = _finding(key, "review", "Replacement interface preserved",
                                      "now identifies a different device.", "Check interface policy.")
                except (ValueError, OSError) as error:
                    findings.append(_finding(key, "high", "Kernel restoration unconfirmed",
                                             f"could not be restored ({error}).",
                                             "Check permissions and local policy. "
                                             "The record is retained for another release attempt."))
                    continue
            findings.append(result)
            del records[key]
            guard._save(store, boot, records)
    return findings or [Finding("enforce.release", "Kernel", "info", "No kernel changes to restore",
                                "No coordinator changes recorded for this boot.", "No action needed.")]
