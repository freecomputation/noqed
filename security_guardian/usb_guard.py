"""Short, opt-in USB admission hold. Never change an attached device's authorization."""
import fcntl
import json
import os
import re
import sys
import uuid
from contextlib import contextmanager
from pathlib import Path

from . import bundle, deploy, guard, units
from .local import run
from .model import Finding

_STORE = "security-guardian-usb"
_RECORD = "lease.json"
_HUB = re.compile(r"usb[1-9][0-9]{0,3}")
_TOKEN = re.compile("[a-f0-9]{32}")
_INDEX = ("sys", "bus", "usb", "devices")
_RELEASE = ("Run sudo ./security-guardian usb-guard --release locally. Reconnect a trusted device "
            "after release if needed. A reboot clears runtime-only changes.")


def _item(code, level, title, evidence, advice=_RELEASE):
    return [Finding("usb." + code, "System", level, title, evidence, advice)]


def _hubs(root):
    with guard._directory(root, *_INDEX) as directory:
        with os.scandir(directory) as it:
            names = []
            for count, entry in enumerate(it, 1):
                if count > 4096 or len(names) > 32:
                    raise ValueError("USB inventory exceeds the safety limit")
                if _HUB.fullmatch(entry.name):
                    names.append(entry.name)
    if not 1 <= len(names) <= 32:
        raise ValueError("Expected one to 32 USB root hubs")
    return sorted(names)


@contextmanager
def _knob(root, name, writable=False):
    """Accept only the kernel's direct bus link to a pinned USB root hub."""
    if not _HUB.fullmatch(name):
        raise ValueError("Unexpected USB root hub")
    with guard._directory(root, *_INDEX) as directory:
        parts = os.readlink(name, dir_fd=directory).split("/")
    if (parts[:4] != ["..", "..", "..", "devices"] or not 6 <= len(parts) <= 32
            or parts[-1] != name or any(part in ("", ".", "..") for part in parts[4:])):
        raise ValueError("Unsupported USB root hub path")
    with guard._directory(root, "sys", *parts[3:]) as parent:
        identity = os.fstat(parent)
        mode = os.O_RDWR if writable else os.O_RDONLY
        with guard._file(parent, "authorized_default", mode) as fd:
            yield fd, [identity.st_dev, identity.st_ino, os.fstat(fd).st_ino]


def _value(fd):
    os.lseek(fd, 0, os.SEEK_SET)
    raw = os.read(fd, 16)
    if raw not in (b"0\n", b"1\n", b"2\n", b"0", b"1", b"2"):
        raise ValueError("Unknown USB authorization policy")
    return int(raw)


def _set(fd, value):
    raw = f"{value}\n".encode("ascii")
    os.lseek(fd, 0, os.SEEK_SET)
    if os.write(fd, raw) != len(raw) or _value(fd) != value:
        raise OSError("Cannot verify USB root hub setting")


@contextmanager
def _locked(root, *, create=False):
    if os.geteuid() != guard._ADMIN:
        raise PermissionError("USB admission changes require a local administrator")
    with guard._directory(root, "run") as parent:
        if create:
            try:
                os.mkdir(_STORE, 0o700, dir_fd=parent)
            except FileExistsError:
                pass
        try:
            os.stat(_STORE, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            yield None
            return
        with guard._directory(root, "run", _STORE) as directory:
            if os.fstat(directory).st_mode & 0o077:
                raise ValueError("USB recovery directory must be private")
            fcntl.flock(directory, fcntl.LOCK_EX)
            yield directory


def _load(root, directory):
    if directory is None:
        return None, None
    raw = deploy._read(directory, _RECORD, 0o600)
    if raw is None:
        return None, None
    try:
        data = json.loads(raw, object_pairs_hook=guard._unique)
        if (not isinstance(data, dict) or set(data) != {"boot", "token", "hubs"}
                or data["boot"] != guard._boot(root) or not _TOKEN.fullmatch(data["token"])
                or not isinstance(data["hubs"], dict) or not 1 <= len(data["hubs"]) <= 32):
            raise ValueError
        for name, record in data["hubs"].items():
            if (not _HUB.fullmatch(name) or not isinstance(record, list) or len(record) != 5
                    or any(type(n) is not int or n < 0 for n in record[:4])
                    or record[3] not in (1, 2) or type(record[4]) is not bool):
                raise ValueError
    except (TypeError, ValueError, RecursionError):
        raise ValueError("Invalid USB recovery record. Review locally before proceeding.") from None
    return data, raw


def _save(directory, data, expected):
    raw = json.dumps(data, sort_keys=True).encode("ascii")
    deploy._write(directory, _RECORD, raw, 0o600, expected=expected)
    return raw


def _restore(root, directory, token=None):
    data, raw = _load(root, directory)
    if not data or (token is not None and token != data["token"]):
        return _item("idle", "info", "No matching USB hold", "No settings changed.", "No action needed.")
    restored = skipped = 0
    unresolved = {}
    for name, record in data["hubs"].items():
        try:
            with _knob(root, name, True) as (fd, identity):
                if identity != record[:3] or _value(fd) != 0:
                    skipped += 1
                elif not record[4]:
                    # A power loss or interruption might have happened during a write.
                    unresolved[name] = record
                else:
                    _set(fd, record[3])
                    restored += 1
        except FileNotFoundError:
            skipped += 1
        except (OSError, ValueError):
            unresolved[name] = record
    detail = f"{restored} restored, {skipped} changed or absent, {len(unresolved)} unconfirmed."
    if unresolved:
        data["hubs"] = unresolved
        _save(directory, data, raw)
        return _item("recovery", "high", "USB release incomplete", detail)
    os.unlink(_RECORD, dir_fd=directory)
    os.fsync(directory)
    return _item("released", "info", "USB hold released", detail,
                 "Reconnect trusted devices that arrived during the hold.")


def release(token=None, *, root=Path("/")):
    with _locked(root) as directory:
        return _restore(root, directory, token)


def pending(root=Path("/")):
    with _locked(root) as directory:
        return bool(_load(root, directory)[0])


def status(root=Path("/")):
    """Check an existing hold, without automatically overriding another manager."""
    if os.geteuid() != guard._ADMIN:
        return []
    try:
        with _locked(root) as directory:
            data, _ = _load(root, directory)
            if not data:
                return []
            timer = "security-guardian-usb-" + data["token"] + ".timer"
            if deploy._unit_info(timer).get("ActiveState") != "active":
                raise ValueError("Inactive release timer")
            hubs = set(_hubs(root))
            if not hubs.issuperset(data["hubs"]):
                raise ValueError("Controller detached")
            for name in hubs:
                with _knob(root, name) as (fd, identity):
                    entry = data["hubs"].get(name)
                    if _value(fd) != 0 or (entry and (not entry[4] or entry[:3] != identity)):
                        raise ValueError("Controller or default changed")
    except (OSError, ValueError):
        return _item("unverified", "high", "USB hold or release timer unverified",
                     "Review controller defaults, recovery state and the systemd timer locally.")
    return _item("active", "info", "Temporary USB hold confirmed",
                 "Current root hub defaults restrict new devices. The release timer is active.")


def _arm(token):
    # A stale timer cannot release a later hold. The running checkout is never
    # a target for unattended execution. Time here excludes system suspend.
    run(["/usr/bin/systemd-run", "--quiet", "--no-ask-password", "--collect",
         "--service-type=oneshot", "--unit=security-guardian-usb-" + token, "--on-active=15min", "--timer-property=AccuracySec=1s",
         "--property=NoNewPrivileges=yes", "--property=ProtectHome=yes", units.APP,
         "usb-expire", token], timeout=15)


def _activate(root):
    with _locked(root, create=True) as directory:
        if _load(root, directory)[0]:
            raise ValueError("A USB hold already exists. Release it before starting another.")
        data = {"boot": guard._boot(root), "token": uuid.uuid4().hex, "hubs": {}}
        hubs = _hubs(root)
        for name in hubs:
            with _knob(root, name) as (fd, identity):
                old = _value(fd)
                if old:
                    data["hubs"][name] = identity + [old, False]
        if not data["hubs"]:
            return _item("unchanged", "info", "USB defaults already restricted",
                         "An independent policy restricts all observed hubs.", "No action needed.")
        _arm(data["token"])  # No sysfs write unless systemd accepted the release timer.
        raw = _save(directory, data, None)
        try:
            for name, record in data["hubs"].items():
                with _knob(root, name, True) as (fd, identity):
                    if identity != record[:3] or _value(fd) != record[3]:
                        raise ValueError("USB root hub changed before activation")
                    _set(fd, 0)
                    record[4] = True
                    raw = _save(directory, data, raw)
            if hubs != _hubs(root):
                raise ValueError("USB topology changed during activation")
        except (OSError, ValueError, KeyboardInterrupt) as exc:
            result = _restore(root, directory)[0]
            raise OSError(f"USB activation interrupted. {result.evidence} {_RELEASE}") from exc
    return _item("active", "info", "New USB devices restricted",
                 f"Changed {len(data['hubs'])} root hubs. Release scheduled in 15 awake minutes.")


def apply():
    if os.geteuid() != 0 or not os.isatty(0) or any(
            os.getenv(key) for key in ("SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY")):
        raise PermissionError("Use sudo at the physical laptop with a working built-in keyboard")
    print("Reconnected USB keyboards, storage and network adapters can stop working. "
          "Use the built-in keyboard. Type LOCAL to hold new USB connections for 15 awake minutes.",
          file=sys.stderr)
    if input().strip() != "LOCAL":
        raise ValueError("USB hold cancelled")
    with deploy._locked() as (app, system):
        if deploy._verify(app, system)[2] != bundle.build():
            raise ValueError("Use the installed version for USB protection")
        return _activate(Path("/"))


def preview():
    return _item("preview", "info", "Temporary USB admission hold",
                 "Keep currently attached devices authorized. Block new USB devices on current "
                 "root hubs until release. Reconnecting or resuming may interrupt USB devices.",
                 "Requires an installed matching build. At the laptop use sudo ./security-guardian "
                 "usb-guard --apply. Release early with sudo ./security-guardian usb-guard --release.")
