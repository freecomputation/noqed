"""Opt-in reference for executable files with special mode bits or Linux capabilities."""
import errno
import hashlib
import json
import os
import re
import stat
from contextlib import contextmanager
from pathlib import Path

from . import integrity as files
from .model import Finding

_DIRS = (
    "usr/bin", "usr/sbin", "bin", "sbin", "usr/local/bin", "usr/local/sbin",
    "usr/libexec", "usr/lib/dbus-1.0", "usr/lib/openssh", "usr/lib/polkit-1",
    "usr/lib/xorg", "usr/lib/eject",
)
_ALIASES = {
    "bin": {"usr/bin", "/usr/bin"},
    "sbin": {"usr/sbin", "/usr/sbin", "usr/bin", "/usr/bin"},
    "usr/sbin": {"bin", "/usr/bin"},
}
_BITS = stat.S_ISUID | stat.S_ISGID
_MAX_NAMES = 16384
_MAX_RECORDS = 1024
_MAX_FILE = 16 * 1024 * 1024
_MAX_TOTAL = 64 * 1024 * 1024
_KIND = "security-guardian-privilege-1"
_NO_CAPS = "file capability lookup unavailable"


@contextmanager
def _trusted(base, relative, owner):
    """Pin each directory. Known merged-/usr aliases are already in the scope."""
    fd = os.dup(base)
    try:
        parts = relative.split("/")
        for index, part in enumerate(parts):
            final = index == len(parts) - 1
            if final and relative in _ALIASES:
                meta = os.stat(part, dir_fd=fd, follow_symlinks=False)
                if stat.S_ISLNK(meta.st_mode) and os.readlink(part, dir_fd=fd) in _ALIASES[relative]:
                    yield None
                    return
            flags = os.O_RDONLY if final else os.O_PATH
            child = os.open(part, files._DIR | flags, dir_fd=fd)
            os.close(fd)
            fd = child
            meta = os.fstat(fd)
            if meta.st_uid != owner or meta.st_mode & 0o022:
                raise ValueError("untrusted directory ownership or write access")
        yield fd
    finally:
        os.close(fd)


def _capability(parent, name, before):
    """Fingerprint only the security.capability attribute visible to this process."""
    fd = os.open(name, files._READ, dir_fd=parent)
    try:
        current = os.fstat(fd)
        if not stat.S_ISREG(current.st_mode) or files._identity(current) != files._identity(before):
            raise ValueError("executable changed during inspection")
        try:
            raw = os.getxattr(fd, "security.capability")
        except OSError as error:
            if error.errno == errno.ENODATA:
                return ""
            if error.errno in (errno.ENOTSUP, errno.ENOSYS):
                return None
            raise
        except (AttributeError, TypeError, NotImplementedError):
            return None
        return hashlib.sha256(raw).hexdigest()
    finally:
        os.close(fd)


def _snapshot(root):
    entries, gaps = {}, {}
    examined = total = 0
    # Test roots are private synthetic installations owned by the test account.
    owner = 0 if Path(root).absolute() == Path("/") else os.geteuid()
    data = {"kind": _KIND, "uid": os.geteuid(), "entries": entries, "gaps": gaps}

    def inspect(fd, name, folder):
        nonlocal total
        path = folder + "/" + name
        try:
            meta = os.stat(name, dir_fd=fd, follow_symlinks=False)
            mode = meta.st_mode
            if not stat.S_ISREG(mode) or not mode & 0o111:
                return
            try:
                cap = _capability(fd, name, meta)
                if cap is None:
                    gaps[folder] = _NO_CAPS
            except OSError as error:
                gaps[path] = error.strerror or "cannot inspect executable"
                cap = None
            tracked = mode & _BITS or cap
            digest = None
            if tracked:
                if meta.st_size > _MAX_FILE or total + meta.st_size > _MAX_TOTAL:
                    gaps[path] = "content hashing limit reached"
                else:
                    total += meta.st_size
                    digest = files._digest(fd, name, meta)
            after = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if files._identity(meta) != files._identity(after):
                raise ValueError("executable changed during inspection")
            if tracked:
                entries[path] = [mode, meta.st_uid, meta.st_gid, digest, cap]
        except (OSError, ValueError) as error:
            gaps[path] = str(error)

    seen = set()
    with files._directory(root) as base:
        for relative in _DIRS:
            folder = "/" + relative
            try:
                with _trusted(base, relative, owner) as fd:
                    if fd is None:
                        continue
                    before = files._identity(os.fstat(fd))
                    seen.add(relative)
                    with os.scandir(fd) as items:
                        for item in items:
                            examined += 1
                            if examined > _MAX_NAMES or len(entries) >= _MAX_RECORDS or len(gaps) >= 128:
                                gaps["/"] = "inventory limit reached"
                                return data
                            inspect(fd, item.name, folder)
                    if files._identity(os.fstat(fd)) != before:
                        gaps[folder] = "directory changed during inventory"
            except FileNotFoundError:
                if relative in seen:
                    gaps[folder] = "directory disappeared during inventory"
                continue
            except (OSError, ValueError) as error:
                gaps[folder] = str(error)
    if not seen.intersection(("usr/bin", "bin")):
        gaps["/"] = "no trusted system command directory available"
    return data


def _valid_entry(path, item):
    parent, _, name = path.rpartition("/")
    if (not path.startswith("/") or parent[1:] not in _DIRS or name in ("", ".", "..")
            or not isinstance(item, list) or len(item) != 5
            or not all(type(n) is int and 0 <= n <= 0xffffffff for n in item[:3])):
        return False
    mode, _, _, digest, cap = item
    return (mode <= 0o177777 and stat.S_ISREG(mode) and mode & 0o111
            and (mode & _BITS or cap)
            and (digest is None or re.fullmatch("[0-9a-f]{64}", digest))
            and (cap in ("", None) or re.fullmatch("[0-9a-f]{64}", cap)))


def _load(directory):
    before = os.stat(files._FILE, dir_fd=directory, follow_symlinks=False)
    files._private_file(before)
    with os.fdopen(os.open(files._FILE, files._READ, dir_fd=directory), "rb") as stream:
        files._private_file(os.fstat(stream.fileno()))
        raw = stream.read(files._MAX_STATE + 1)
        if (len(raw) > files._MAX_STATE or
                files._identity(before) != files._identity(os.fstat(stream.fileno()))):
            raise ValueError("Privilege reference unavailable or unstable")
    try:
        data = json.loads(raw)["snapshot"]
        if (files._encode(data) != raw or set(data) != {"kind", "uid", "entries", "gaps"}
                or data["kind"] != _KIND or type(data["uid"]) is not int
                or data["uid"] != os.geteuid() or not isinstance(data["entries"], dict)
                or len(data["entries"]) > _MAX_RECORDS or not isinstance(data["gaps"], dict)
                or not all(isinstance(v, str) for v in data["gaps"].values())):
            raise ValueError
        for path, entry in data["entries"].items():
            if not _valid_entry(path, entry) or (
                    None in entry and files._covered(path, data["gaps"])):
                raise ValueError
    except (ValueError, KeyError, TypeError, OverflowError, RecursionError):
        raise ValueError("Damaged, incompatible or foreign privilege reference") from None
    return data


def _label(path, item):
    mode, uid, gid, _, cap = item
    labels = [f"{stat.S_IMODE(mode):04o}", f"owner {uid}:{gid}"]
    if mode & stat.S_ISUID:
        labels.append("setuid")
    if mode & stat.S_ISGID:
        labels.append("setgid")
    if cap:
        labels.append("file capabilities")
    return f"{path} ({', '.join(labels)})"


def _changed(path, old, new):
    details = []
    if old[0] != new[0]:
        details.append(f"mode {stat.S_IMODE(old[0]):04o} -> {stat.S_IMODE(new[0]):04o}")
    if old[1:3] != new[1:3]:
        details.append(f"owner {old[1]}:{old[2]} -> {new[1]}:{new[2]}")
    for index, label in ((3, "content"), (4, "file capabilities")):
        if old[index] is not None and new[index] is not None and old[index] != new[index]:
            details.append(label)
    return f"{path} ({', '.join(details)})" if details else None


def _coverage(gaps):
    return Finding("privilege.coverage", "Integrity", "unknown", "Incomplete executable inventory",
                   files._describe(f"{path} ({gaps[path]})" for path in sorted(gaps)),
                   "Check directory ownership, permissions and attribute support. Resolve gaps "
                   "before accepting a new privilege reference.")


def create(state: Path, *, replace=False, root=Path("/")):
    """Record the current privilege inventory independently from the fast scan."""
    data = _snapshot(root)
    if "/" in data["gaps"]:
        raise ValueError("Cannot save privilege reference. " + data["gaps"]["/"])
    with files._directory(state, private=True, create=True):
        with files._directory(state / "privilege", private=True, create=True) as directory:
            try:
                files._publish(directory, data, replace)
            except FileExistsError:
                raise ValueError("Reference exists. Review security-guardian privilege check before "
                                 "security-guardian privilege init --replace.") from None
    entries = data["entries"]
    rows = [Finding("privilege.saved", "Integrity", "info", "Privilege reference saved",
                    f"Recorded {len(entries)} marked executable{'s' if len(entries) != 1 else ''}. " +
                    files._describe(_label(p, entries[p]) for p in sorted(entries)),
                    "Review this inventory and run security-guardian privilege check as the same user.")]
    if data["gaps"]:
        rows.append(_coverage(data["gaps"]))
    return rows


def _comparable(path, item, gaps):
    # Even when a filesystem lacks xattrs, set-ID membership is observable.
    if item[0] & _BITS and gaps.get(path.rpartition("/")[0]) == _NO_CAPS:
        return "/" not in gaps and path not in gaps
    return files._covered(path, gaps)


def check(state: Path, *, root=Path("/")):
    """Report newly marked, changed or missing executables without updating trust."""
    try:
        with files._directory(state, private=True):
            with files._directory(state / "privilege", private=True) as directory:
                previous = _load(directory)
    except FileNotFoundError:
        return [Finding("privilege.missing", "Integrity", "unknown", "No privilege reference",
                        "This account has no saved executable inventory.",
                        "On a trusted host, run security-guardian privilege init.")]
    except (OSError, ValueError) as error:
        return [Finding("privilege.invalid", "Integrity", "unknown", "Cannot trust privilege reference",
                        str(error), "Verify the reference and its owner independently.")]
    try:
        current = _snapshot(root)
    except (OSError, ValueError) as error:
        return [_coverage({"/": str(error)})]
    old, new = previous["entries"], current["entries"]
    gaps = {**previous["gaps"], **current["gaps"]}
    rows = []
    for kind, level, items in (
        ("added", "high", [_label(p, new[p]) for p in sorted(new.keys() - old.keys())
                           if _comparable(p, new[p], previous["gaps"])]),
        ("changed", "high", [_changed(p, old[p], new[p]) for p in sorted(new.keys() & old.keys())]),
        ("removed", "review", [_label(p, old[p]) for p in sorted(old.keys() - new.keys())
                               if _comparable(p, old[p], current["gaps"])]),
    ):
        evidence = [item for item in items if item]
        if evidence:
            rows.append(Finding(
                "privilege." + kind, "Integrity", level, f"Marked executables {kind} ({len(evidence)})",
                files._describe(evidence),
                "Compare mode, owner, file capabilities and contents with a trusted package. "
                "Removal includes files that lost their special markings or execute bits."))
    if gaps:
        rows.append(_coverage(gaps))
    if not rows:
        rows.append(Finding("privilege.match", "Integrity", "ok", "Privilege inventory matches",
                            f"Matched {len(old)} marked executable{'s' if len(old) != 1 else ''}.",
                            "Repeat after package changes. Keep a trusted copy offline."))
    return rows
