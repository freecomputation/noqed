"""Conservative, reversible changes to a fixed set of Linux runtime sysctls."""
import fcntl
import json
import os
import stat
import uuid
from contextlib import ExitStack, contextmanager
from pathlib import Path
from typing import NamedTuple

from .model import Finding


class _Rule(NamedTuple):
    minimum: int
    maximum: int
    label: str
    purpose: str


_RULES = {
    "kernel.randomize_va_space": _Rule(
        2, 2, "Process address randomization",
        "Randomize the heap as well as the stack and mappings in new processes."),
    "fs.protected_hardlinks": _Rule(
        1, 1, "Hard link restrictions",
        "Restrict hard links to files owned by other users."),
    "fs.protected_symlinks": _Rule(
        1, 1, "Symbolic link restrictions",
        "Check ownership before following links in shared sticky directories."),
    "fs.protected_regular": _Rule(
        1, 2, "Shared file creation",
        "Check ownership on create-mode opens in world-writable sticky directories."),
    "fs.protected_fifos": _Rule(
        1, 2, "Shared pipe creation",
        "Check pipe ownership on create-mode opens in world-writable sticky directories."),
}
_ADMIN = 0
_STORAGE = "security-guardian-kernel"
_RECORD = "undo.json"
_FLAGS = os.O_NOFOLLOW | os.O_NONBLOCK


@contextmanager
def _directory(root, *parts):
    # Pin each directory and reject a replaced component, including the leaf.
    with ExitStack() as stack:
        parent = None
        for part in (root, *parts):
            parent = os.open(part, os.O_RDONLY | os.O_DIRECTORY | _FLAGS, dir_fd=parent)
            stack.callback(os.close, parent)
            info = os.fstat(parent)
            if info.st_uid != _ADMIN or info.st_mode & 0o022:
                raise ValueError(f"Unsafe owner or write access on {part}")
        yield parent


@contextmanager
def _file(parent, name, flags=os.O_RDONLY, private=False):
    fd = os.open(name, flags | _FLAGS, dir_fd=parent)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_uid != _ADMIN or info.st_mode & (0o077 if private else 0o022)):
            raise ValueError(f"Unsafe file type, ownership or permissions on {name}")
        yield fd
    finally:
        os.close(fd)


@contextmanager
def _knob(root, key, mode=os.O_RDONLY):
    section, name = key.split(".")
    with _directory(root, "proc", "sys", section) as parent:
        with _file(parent, name, mode) as fd:
            yield fd


def _value(root, key):
    with _knob(root, key) as fd:
        raw = os.read(fd, 64)
    if raw not in (b"0\n", b"1\n", b"2\n", b"0", b"1", b"2") or int(raw) > _RULES[key].maximum:
        raise ValueError(f"Unrecognized value for {key}")
    return int(raw)


def scan(root=Path("/")):
    """Read each setting independently, without creating any runtime files."""
    findings = []
    for key, rule in _RULES.items():
        code = "kernel." + key.split(".")[1]
        try:
            current = _value(root, key)
        except (OSError, ValueError) as exc:
            findings.append(Finding(code, "Kernel", "unknown", rule.label,
                                    f"{key} unavailable ({exc})",
                                    "Check kernel support and permission to read this setting."))
            continue
        level = "ok" if current >= rule.minimum else "review"
        if key == "kernel.randomize_va_space" and current == 0:
            level = "high"
        details = f"{key} = {current}  /  minimum {rule.minimum}"
        advice = rule.purpose
        if level != "ok":
            advice += " Review docs/kernel.md before using harden --apply."
        findings.append(Finding(code, "Kernel", level, rule.label, details, advice))
    return findings


def _boot(root):
    with _directory(root, "proc", "sys", "kernel", "random") as parent:
        with _file(parent, "boot_id") as fd:
            value = os.read(fd, 64).decode("ascii").strip()
    if str(uuid.UUID(value)) != value:
        raise ValueError("Invalid boot ID")
    return value


@contextmanager
def _locked(root, create=True):
    if os.geteuid() != _ADMIN:
        raise PermissionError("Kernel changes and access to rollback data require root")
    with _directory(root, "run") as run:
        if create:
            try:
                os.mkdir(_STORAGE, mode=0o700, dir_fd=run)
            except FileExistsError:
                pass
        else:
            try:
                os.stat(_STORAGE, dir_fd=run, follow_symlinks=False)
            except FileNotFoundError:
                yield None, None
                return
        with _directory(root, "run", _STORAGE) as store:
            if os.fstat(store).st_mode & 0o077:
                raise ValueError("Kernel rollback directory must be private")
            try:
                fcntl.flock(store, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise ValueError("Another kernel transaction is running") from exc
            yield store, _boot(root)


def _unique(pairs):
    data = dict(pairs)
    if len(data) != len(pairs):
        raise ValueError("Duplicate key in kernel rollback record")
    return data


def _load(store, boot):
    try:
        with _file(store, _RECORD, private=True) as fd:
            raw = os.read(fd, 2049)
    except FileNotFoundError:
        return {}
    if len(raw) > 2048:
        raise ValueError("Oversize kernel rollback record")
    try:
        record = json.loads(raw, object_pairs_hook=_unique)
    except RecursionError as exc:
        raise ValueError("Malformed kernel rollback record") from exc
    if (not isinstance(record, dict) or set(record) != {"boot", "before"}
            or record["boot"] != boot):
        raise ValueError("Invalid rollback record or boot ID mismatch")
    before = record["before"]
    if (not isinstance(before, dict) or not before
            or any(key not in _RULES or type(old) is not int
                   or not 0 <= old < _RULES[key].minimum for key, old in before.items())):
        raise ValueError("Invalid settings in kernel rollback record")
    return before


def _save(store, boot, before):
    if not before:
        try:
            os.unlink(_RECORD, dir_fd=store)
        except FileNotFoundError:
            return
    else:
        raw = json.dumps({"boot": boot, "before": before}).encode("ascii")
        temp = ".pending-" + uuid.uuid4().hex
        fd = os.open(temp, os.O_CREAT | os.O_EXCL | os.O_WRONLY | _FLAGS, 0o600, dir_fd=store)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temp, _RECORD, src_dir_fd=store, dst_dir_fd=store)
        finally:
            try:
                os.unlink(temp, dir_fd=store)
            except FileNotFoundError:
                pass
    os.fsync(store)


def _write(root, key, fd, target):
    data = f"{target}\n".encode("ascii")
    if os.write(fd, data) != len(data) or _value(root, key) != target:
        raise OSError(f"Could not verify {key} after writing")


def _result(changes, restoring=False, preview=False):
    if not changes:
        return [Finding("kernel.change", "Kernel", "info", "No kernel changes",
                        "No recorded changes need restoring." if restoring else
                        "All five settings already meet the profile.",
                        "No action needed.")]
    if preview:
        verb = "Would restore"
        advice = "This lowers protection. Use undo --apply only if the previous policy is required."
    elif restoring:
        verb = "Restored"
        advice = "Check your local policy."
    else:
        verb = "Hardened"
        advice = "Use undo --apply to restore the previous value during this boot."
    return [
        Finding("kernel." + key.split(".")[1], "Kernel", "info",
                f"{verb} {_RULES[key].label.lower()}", f"{key} = {old} -> {new}", advice)
        for key, (old, new) in changes.items()
    ]


def _restore(root, store, boot, before, preview=False):
    changes = {}
    with ExitStack() as stack:
        writers = {}
        for key, old in before.items():
            current = _value(root, key)
            if current == old:  # interrupted apply or a prior partial undo
                continue
            if current != _RULES[key].minimum:
                raise ValueError(f"{key} changed independently. Leaving it untouched")
            changes[key] = current, old
            if not preview:
                writers[key] = stack.enter_context(_knob(root, key, os.O_WRONLY))
        if preview:
            return _result(changes, restoring=True, preview=True)
        for key, (expected, old) in changes.items():
            if _value(root, key) != expected:
                raise ValueError(f"{key} changed during undo. Review and retry")
            _write(root, key, writers[key], old)
        if any(_value(root, key) != old for key, old in before.items()):
            raise ValueError("Kernel settings changed during undo. Review and retry")
        _save(store, boot, {})
    return _result(changes, restoring=True)


def apply(root=Path("/")):
    """Preflight every change, journal each step, then verify each write."""
    with _locked(root) as (store, boot), ExitStack() as stack:
        existing = _load(store, boot)
        changes = {}
        writers = {}
        for key, rule in _RULES.items():
            current = _value(root, key)
            if current < rule.minimum:
                changes[key] = current, rule.minimum
                writers[key] = stack.enter_context(_knob(root, key, os.O_WRONLY))
        if not changes:
            return _result({})
        if existing:
            raise ValueError("An undo record already exists. Review it and undo before reapplying")

        attempted = {}
        try:
            for key, (current, target) in changes.items():
                # Journal only this step and earlier attempts. Do not grant
                # undo authority over settings we have not reached yet.
                _save(store, boot, {**attempted, key: current})
                if _value(root, key) != current:
                    raise ValueError(f"{key} changed during preflight. Review and retry")
                attempted[key] = current
                _write(root, key, writers[key], target)
            if any(_value(root, key) < rule.minimum for key, rule in _RULES.items()):
                raise ValueError("Kernel profile changed during apply. Review and retry")
        except (OSError, ValueError, KeyboardInterrupt) as exc:
            try:
                _restore(root, store, boot, attempted)
            except (OSError, ValueError) as recovery:
                raise OSError(f"Apply failed ({exc}). Rollback incomplete ({recovery}). "
                              "Review /run/security-guardian-kernel/undo.json and retry undo --apply") from exc
            raise
        return _result(changes)


def preview_undo(root=Path("/")):
    """Read and validate the rollback plan without creating any files."""
    with _locked(root, create=False) as (store, boot):
        before = _load(store, boot) if store is not None else {}
        return _restore(root, store, boot, before, preview=True)


def undo(root=Path("/")):
    """Revert only recorded changes for this boot. Keep the journal on failure."""
    with _locked(root) as (store, boot):
        return _restore(root, store, boot, _load(store, boot))
