"""Opt-in boot policy. Writing the drop-in never reloads the running kernel."""
import fcntl
import os
import stat
import uuid
from contextlib import contextmanager
from pathlib import Path

from . import guard
from .model import Finding

_NAME = "90-security-guardian.conf"
_PATH = "/etc/sysctl.d/" + _NAME
# Use the maximum for each supported key. Copying the weaker live profile
# would lower a level 2 policy loaded earlier, even if it isn't active yet.
_SETTINGS = tuple(f"{key} = {rule.maximum}" for key, rule in guard._RULES.items())
_CONTENT = ("# security-guardian boot profile v1. Local edits disable automatic removal.\n"
            + "\n".join(_SETTINGS) + "\n").encode("ascii")
_WARNING = ("Level 2 extends regular file and named pipe checks to group-writable sticky "
            "directories. Test shared file workflows. Later policies can override these values.")
_VERIFY = "No reload performed. Verify the live values after reboot with sudo ./security-guardian harden."


def _result(title, detail, advice, level="info"):
    return [Finding("kernel.persist", "Kernel", level, title, detail, advice)]


def _check_shadow(root):
    # An /etc file hides a lower-priority file of the same name in its
    # entirety, including unrelated directives. Never mask such a file.
    for prefix in ("run", "usr/local/lib", "usr/lib", "lib"):
        candidate = Path(root)
        try:
            for part in (*prefix.split("/"), "sysctl.d"):
                candidate /= part
                if stat.S_ISLNK(candidate.lstat().st_mode):
                    if (prefix == "lib" and part == "lib"
                            and os.readlink(candidate) in ("usr/lib", "/usr/lib")):
                        break  # merged /usr was checked above
                    raise ValueError(f"Cannot verify symlinked policy path {candidate}")
            else:
                (candidate / _NAME).lstat()
                raise ValueError(f"A competing /{prefix}/sysctl.d/{_NAME} exists")
        except FileNotFoundError:
            continue


@contextmanager
def _locked(root):
    if os.geteuid() != guard._ADMIN:
        raise PermissionError("Boot policy changes require root")
    with guard._directory(root, "etc", "sysctl.d") as parent:
        fcntl.flock(parent, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield parent


def _identity(info):
    return (info.st_dev, info.st_ino, info.st_ctime_ns, info.st_size)


def _check(parent):
    """Return a verified file identity, or None only when the path is absent."""
    try:
        info = os.stat(_NAME, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o444:
        raise ValueError(f"Unexpected type or permissions on {_PATH}")
    with guard._file(parent, _NAME) as fd:
        if (info.st_size != len(_CONTENT) or os.read(fd, len(_CONTENT) + 1) != _CONTENT
                or _identity(os.fstat(fd)) != _identity(info)):
            raise ValueError(f"{_PATH} differs from the expected security-guardian profile")
    return _identity(info)


def _inspect(root, planning):
    try:
        with guard._directory(root, "etc", "sysctl.d") as parent:
            present = _check(parent) is not None
            if not present and not planning:
                return []
            _check_shadow(root)
    except FileNotFoundError:
        if not planning:
            return []
        return _result("Boot profile directory missing", "/etc/sysctl.d is unavailable.",
                       "Verify the system's boot policy loader before installing.", "unknown")
    except (OSError, ValueError) as exc:
        return _result("Review the boot profile", str(exc),
                       "Inspect the policy and its permissions locally before making changes.",
                       "unknown" if isinstance(exc, PermissionError) else "review")
    if not present:
        return []
    try:
        differences = [key for key, rule in guard._RULES.items()
                       if guard._value(root, key) != rule.maximum]
    except (OSError, ValueError):
        return _result("Boot profile file verified", "Live kernel settings could not be compared.",
                       "Verify access and check sudo ./security-guardian harden.", "unknown")
    if differences:
        return _result("Boot profile differs from running settings",
                       "Profile intact. Live values differ for " + ", ".join(differences) + ".",
                       "This is expected before a reboot. If it persists afterwards, check "
                       "later rules and the system's boot-time loader.", "review")
    return _result("Boot profile and live settings match", _PATH + " matches the security-guardian profile.",
                   "Use sudo ./security-guardian persist --remove to remove the file.")


def status(root=Path("/")):
    """An optional profile is silent when absent."""
    return _inspect(root, False)


def preview(root=Path("/")):
    plan = Finding("kernel.persist.plan", "Kernel", "info", "Boot profile preview",
                   _PATH + "  /  " + ", ".join(_SETTINGS),
                   _WARNING + " Use sudo ./security-guardian persist --apply to install without reloading.")
    return [plan] + _inspect(root, True)


def install(root=Path("/")):
    """Publish a complete file with link(2), which never replaces another entry."""
    with _locked(root) as parent:
        _check_shadow(root)
        if _check(parent) is not None:
            return _result("Boot profile already installed", _PATH + " is unchanged.", _WARNING)
        for key in guard._RULES:
            guard._value(root, key)  # refuse unsupported kernels or unexpected values
        temp = ".security-guardian-" + uuid.uuid4().hex
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | guard._FLAGS,
                     0o600, dir_fd=parent)
        try:
            if os.write(fd, _CONTENT) != len(_CONTENT):
                raise OSError("Incomplete boot profile write")
            os.fchmod(fd, 0o444)
            os.fsync(fd)
            os.link(temp, _NAME, src_dir_fd=parent, dst_dir_fd=parent, follow_symlinks=False)
        finally:
            os.close(fd)
            os.unlink(temp, dir_fd=parent)
        os.fsync(parent)
        if _check(parent) is None:
            raise OSError("Boot profile disappeared during installation")
    return _result("Boot profile installed", _PATH + "  /  " + _WARNING, _VERIFY)


def remove(root=Path("/")):
    """Only unlink a matching, unchanged, single-link profile in the trusted directory."""
    with _locked(root) as parent:
        identity = _check(parent)
        if identity is None:
            return _result("Boot profile absent", _PATH + " does not exist.", "No action needed.")
        _check_shadow(root)
        if _identity(os.stat(_NAME, dir_fd=parent, follow_symlinks=False)) != identity:
            raise ValueError("The boot profile changed during removal. Review it before retrying")
        os.unlink(_NAME, dir_fd=parent)
        os.fsync(parent)
    return _result("Boot profile removed", _PATH + " was removed. Other startup policies remain.",
                   _VERIFY)
