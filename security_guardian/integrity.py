"""Local trust-on-first-use baselines. An owner with write access can replace them."""
import hashlib
import json
import os
import pwd
import secrets
import stat
from contextlib import contextmanager
from pathlib import Path

from .model import Finding

_FILE = "baseline.json"
_SCHEMA = 1
_MAX_FILE = 2 * 1024 * 1024
_MAX_TOTAL = 16 * 1024 * 1024
_MAX_ENTRIES = 4096
_MAX_STATE = 2 * 1024 * 1024
_DIR = os.O_DIRECTORY | os.O_NOFOLLOW
_READ = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY

# Keep the scope small enough for a laptop timer. Do not enumerate other homes.
_SYSTEM = """
etc/passwd etc/shadow etc/group etc/gshadow etc/sudoers etc/sudoers.d
etc/pam.conf etc/pam.d etc/security etc/login.defs etc/polkit-1/rules.d
etc/ssh/sshd_config etc/ssh/sshd_config.d etc/ssh/sshrc etc/ssh/ssh_config etc/ssh/ssh_config.d
etc/hosts etc/hosts.allow etc/hosts.deny etc/NetworkManager/dispatcher.d
etc/nftables.conf etc/ufw etc/default/ufw etc/iptables etc/apparmor.d
etc/apt/sources.list etc/apt/sources.list.d etc/apt/apt.conf etc/apt/apt.conf.d
etc/apt/keyrings etc/apt/trusted.gpg etc/apt/trusted.gpg.d etc/apt/preferences etc/apt/preferences.d
etc/crontab etc/cron.d etc/cron.hourly etc/cron.daily etc/cron.weekly
etc/cron.monthly etc/anacrontab var/spool/cron/crontabs
etc/systemd/system etc/systemd/user etc/init.d etc/rc.local etc/xdg/autostart
etc/systemd/system-generators etc/systemd/user-generators etc/systemd/system.conf.d
usr/local/lib/systemd/system usr/local/lib/systemd/user
etc/profile etc/profile.d etc/bash.bashrc etc/environment etc/environment.d
etc/ld.so.preload etc/ld.so.conf etc/ld.so.conf.d etc/fstab etc/crypttab
etc/modules etc/modules-load.d etc/modprobe.d etc/udev/rules.d
etc/sysctl.conf etc/sysctl.d etc/default/grub etc/default/grub.d
""".split()
_USER = """
.ssh/authorized_keys .ssh/authorized_keys2 .ssh/rc .ssh/config .config/autostart
.config/systemd/user .local/share/systemd/user .config/environment.d
.profile .bash_profile .bash_login .bashrc .zshrc .xprofile .xinitrc
""".split()


@contextmanager
def _directory(path, *, private=False, create=False):
    """Pin each component. A private state directory must belong to this UID."""
    parts = Path(path).absolute().parts[1:]
    if ".." in parts or (private and not parts):
        raise ValueError("Invalid directory path")
    fd = os.open("/", _DIR | os.O_PATH)
    try:
        for i, part in enumerate(parts):
            final = private and i == len(parts) - 1
            if create:
                try:
                    os.mkdir(part, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
            child = os.open(part, _DIR | (os.O_RDONLY if final else os.O_PATH), dir_fd=fd)
            os.close(fd)
            fd = child
            if private:
                meta = os.fstat(fd)
                if final:
                    if meta.st_uid != os.geteuid() or stat.S_IMODE(meta.st_mode) != 0o700:
                        raise ValueError("security-guardian state must be owned by this user with mode 0700")
                elif meta.st_uid not in (0, os.geteuid()) or (
                        meta.st_mode & 0o022 and not meta.st_mode & stat.S_ISVTX):
                    raise ValueError(f"Unsafe owner or write access on state parent {part!r}")
        yield fd
    finally:
        os.close(fd)


def _identity(meta):
    return meta.st_dev, meta.st_ino, meta.st_ctime_ns, meta.st_mtime_ns, meta.st_size


def _digest(parent, name, before):
    fd = os.open(name, _READ, dir_fd=parent)
    try:
        current = os.fstat(fd)
        if not stat.S_ISREG(current.st_mode) or _identity(current) != _identity(before):
            raise ValueError("file changed before reading")
        digest = hashlib.sha256()
        remaining = before.st_size
        while remaining:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                raise ValueError("short read")
            digest.update(chunk)
            remaining -= len(chunk)
        if _identity(os.fstat(fd)) != _identity(before):
            raise ValueError("file changed during read")
        return digest.hexdigest()
    finally:
        os.close(fd)


class _Full(Exception):
    """Stop walking before an unusually large tree exhausts resources."""


def snapshot(root=Path("/")):
    """Fingerprint selected paths under root, including unreadable coverage gaps."""
    entries, gaps = {}, {}
    paths = list(_SYSTEM)
    try:
        home = Path(pwd.getpwuid(os.geteuid()).pw_dir)
        if home.anchor != "/" or ".." in home.parts or home == Path("/"):
            raise KeyError
        paths.extend(str(home.relative_to("/") / item) for item in _USER)
    except (KeyError, OSError):
        gaps["~"] = "no local home directory"
    count = total = 0

    def visit(parent, name, path, depth=0):
        nonlocal count, total
        count += 1
        if count > _MAX_ENTRIES:
            raise _Full("entry limit reached")
        if depth > 8 or len(os.fsencode(path)) > 512:
            gaps[path] = "path limit reached"
            return
        before = None
        try:
            before = os.stat(name, dir_fd=parent, follow_symlinks=False)
            mode = before.st_mode
            digest = ""
            if stat.S_ISLNK(mode):
                target = os.readlink(name, dir_fd=parent)
                digest = hashlib.sha256(os.fsencode(target)).hexdigest()
                if depth == 0:
                    gaps[path] = "link target outside coverage"
            elif stat.S_ISREG(mode):
                if before.st_size > _MAX_FILE:
                    raise ValueError("file exceeds size limit")
                total += before.st_size
                if total > _MAX_TOTAL:
                    raise _Full("byte limit reached")
                digest = _digest(parent, name, before)
            elif stat.S_ISDIR(mode):
                child = os.open(name, _DIR | os.O_RDONLY, dir_fd=parent)
                try:
                    if _identity(os.fstat(child)) != _identity(before):
                        raise ValueError("directory changed before reading")
                    with os.scandir(child) as items:
                        for item in items:
                            visit(child, item.name, path + "/" + item.name, depth + 1)
                finally:
                    os.close(child)
            else:
                raise ValueError("special file skipped")
            after = os.stat(name, dir_fd=parent, follow_symlinks=False)
            if _identity(before) != _identity(after):
                raise ValueError("path changed while scanning")
            entries[path] = [mode, before.st_uid, before.st_gid, digest]
        except FileNotFoundError:
            if depth or before is not None:
                gaps[path] = "path disappeared while scanning"
        except OSError as exc:
            gaps[path] = exc.strerror or "read failed"
        except ValueError as exc:
            gaps[path] = str(exc)

    # Open ancestors individually so a symlink in e.g. ~/.config cannot redirect
    # the scan. Missing optional paths are normal until they first appear.
    with _directory(root) as base:
        for relative in paths:
            path = "/" + relative
            parts = relative.split("/")
            parent = os.dup(base)
            try:
                for part in parts[:-1]:
                    child = os.open(part, _DIR | os.O_PATH, dir_fd=parent)
                    os.close(parent)
                    parent = child
                visit(parent, parts[-1], path)
            except FileNotFoundError:
                pass
            except OSError as exc:
                gaps[path] = exc.strerror or "read failed"
            except _Full as exc:
                gaps["/"] = str(exc)
                break
            finally:
                os.close(parent)
    return {"schema": _SCHEMA, "uid": os.geteuid(), "entries": entries, "gaps": gaps}


def _encode(data):
    raw = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("ascii")
    checksum = hashlib.sha256(raw).hexdigest().encode("ascii")
    return b'{"sha256":"' + checksum + b'","snapshot":' + raw + b'}\n'


def _private_file(meta):
    if (not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1 or
            meta.st_uid != os.geteuid() or stat.S_IMODE(meta.st_mode) != 0o600):
        raise ValueError("Expected a private, singly linked 0600 baseline owned by this user")


def _load(directory):
    before = os.stat(_FILE, dir_fd=directory, follow_symlinks=False)
    _private_file(before)
    with os.fdopen(os.open(_FILE, _READ, dir_fd=directory), "rb") as stream:
        _private_file(os.fstat(stream.fileno()))
        raw = stream.read(_MAX_STATE + 1)
        if len(raw) > _MAX_STATE:
            raise ValueError("Baseline exceeds size limit")
        if _identity(before) != _identity(os.fstat(stream.fileno())):
            raise ValueError("Baseline changed during read")
    try:
        data = json.loads(raw)["snapshot"]
        if (_encode(data) != raw or set(data) != {"schema", "uid", "entries", "gaps"} or
                type(data["schema"]) is not int or data["schema"] != _SCHEMA or
                type(data["uid"]) is not int or data["uid"] != os.geteuid() or
                not isinstance(data["entries"], dict) or not data["entries"] or
                len(data["entries"]) > _MAX_ENTRIES or
                not isinstance(data["gaps"], dict)):
            raise ValueError
        for path, entry in data["entries"].items():
            if (not path.startswith("/") or not isinstance(entry, list) or len(entry) != 4 or
                    not all(type(n) is int and n >= 0 for n in entry[:3]) or
                    not isinstance(entry[3], str) or entry[0] > 0o177777 or
                    not (stat.S_ISDIR(entry[0]) or stat.S_ISREG(entry[0]) or stat.S_ISLNK(entry[0])) or
                    not all(c in "0123456789abcdef" for c in entry[3]) or
                    len(entry[3]) != (0 if stat.S_ISDIR(entry[0]) else 64)):
                raise ValueError
        if not all(isinstance(reason, str) for reason in data["gaps"].values()):
            raise ValueError
    except (ValueError, KeyError, TypeError, OverflowError, RecursionError):
        raise ValueError("Damaged, incompatible or foreign baseline") from None
    return data


def _publish(directory, data, replace):
    raw = _encode(data)
    if len(raw) > _MAX_STATE:
        raise ValueError("Baseline exceeds size limit")
    if replace:
        try:
            _private_file(os.stat(_FILE, dir_fd=directory, follow_symlinks=False))
        except FileNotFoundError:
            pass
    tmp = ".baseline-" + secrets.token_hex(12)
    fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600, dir_fd=directory)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(fd, 0o600)
            stream.write(raw)
            stream.flush()
            os.fsync(fd)
        if replace:
            os.replace(tmp, _FILE, src_dir_fd=directory, dst_dir_fd=directory)
        else:
            os.link(tmp, _FILE, src_dir_fd=directory, dst_dir_fd=directory)
    finally:
        try:
            os.unlink(tmp, dir_fd=directory)
        except FileNotFoundError:
            pass
    os.fsync(directory)


def _describe(items):
    # Filenames are untrusted terminal input, including when redirected to logs.
    text = ""
    for item in items:
        text += (", " if text else "") + ascii(item)[1:-1]
        if len(text) > 1024:
            return text[:1000] + " ... (list shortened)"
    return text


def _coverage(gaps, count):
    return Finding("integrity.coverage", "Integrity", "unknown",
                   f"Integrity coverage incomplete ({count} recorded, {len(gaps)} gaps)",
                   _describe(f"{key} ({gaps[key]})" for key in sorted(gaps)),
                   "Inspect skipped paths. A root scan uses a separate root baseline. "
                   "Rebuild with security-guardian init --replace only after independent review.")


def create(state: Path, *, replace=False, root=Path("/")):
    """Write a new trust anchor, refusing an implicit replacement."""
    data = snapshot(root)
    count = len(data["entries"])
    if not count or "/" in data["gaps"]:
        raise ValueError("No usable snapshot or scan limit reached. Baseline not saved.")
    with _directory(state, private=True, create=True) as directory:
        try:
            _publish(directory, data, replace)
        except FileExistsError:
            raise ValueError("Baseline exists. Review security-guardian scan before security-guardian init --replace.") from None
    results = [Finding("integrity.saved", "Integrity", "info", "Baseline saved",
                       f"{count} file, directory and link records for UID {data['uid']}.",
                       "Run security-guardian scan as the same user to check for changes.")]
    if data["gaps"]:
        results.append(_coverage(data["gaps"], count))
    return results


def _covered(path, gaps):
    while path:
        if path in gaps:
            return False
        path = path.rpartition("/")[0]
    return "/" not in gaps


def _sensitive(path):
    return path.startswith(("/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow",
                            "/etc/pam", "/etc/sudoers", "/etc/ld.so.preload",
                            "/etc/ssh/", "/etc/polkit-1/")) or "/.ssh/" in path


def _difference(path, old, new):
    details = []
    if stat.S_IFMT(old[0]) != stat.S_IFMT(new[0]):
        details.append("file type")
    a, b = stat.S_IMODE(old[0]), stat.S_IMODE(new[0])
    if a != b:
        details.append(f"mode {a:04o} -> {b:04o}")
    if old[1:3] != new[1:3]:
        details.append(f"owner {old[1]}:{old[2]} -> {new[1]}:{new[2]}")
    if old[3] != new[3]:
        details.append("link target" if stat.S_ISLNK(new[0]) else "content")
    return f"{path} ({', '.join(details)})"


def check(state: Path, *, root=Path("/")):
    """Compare two observations without learning or accepting new changes."""
    try:
        with _directory(state, private=True) as directory:
            previous = _load(directory)
    except FileNotFoundError:
        return [Finding("integrity.missing", "Integrity", "unknown", "No baseline for this user",
                        "File integrity has no reference yet.",
                        "On a known-good host, run security-guardian init. Then repeat security-guardian scan.")]
    except (OSError, ValueError) as exc:
        return [Finding("integrity.invalid", "Integrity", "unknown", "Cannot trust baseline",
                        str(exc), "Verify ownership, permissions and the baseline independently.")]
    try:
        current = snapshot(root)
    except (ValueError, OSError) as exc:
        return [Finding("integrity.unavailable", "Integrity", "unknown", "Scan unavailable",
                        str(exc), "Check access to system paths before repeating security-guardian scan.")]
    old, new = previous["entries"], current["entries"]
    gaps = {**previous["gaps"], **current["gaps"]}
    findings = []
    # Never convert a permission error into a claim that a file was removed.
    for kind, paths in (
        ("changed", [p for p in old.keys() & new.keys() if old[p] != new[p]]),
        ("added", [p for p in new.keys() - old.keys() if _covered(p, previous["gaps"])]),
        ("removed", [p for p in old.keys() - new.keys() if _covered(p, current["gaps"])]),
    ):
        if paths:
            paths.sort(key=lambda path: (not _sensitive(path), path))
            details = (_difference(p, old[p], new[p]) for p in paths) if kind == "changed" else paths
            findings.append(Finding(
                "integrity." + kind, "Integrity", "high" if _sensitive(paths[0]) else "review",
                f"{len(paths)} tracked path{'s' if len(paths) != 1 else ''} {kind}", _describe(details),
                "Compare content, permissions and ownership against trusted copies and package "
                "changes. Use security-guardian init --replace only after confirming all changes."))
    if gaps:
        findings.append(_coverage(gaps, len(current["entries"])))
    if not findings:
        findings.append(Finding("integrity.match", "Integrity", "ok", "Baseline matches",
                                f"{len(old)} tracked paths agree with the local reference.",
                                "Keep a separate trusted copy of the reference."))
    return findings
