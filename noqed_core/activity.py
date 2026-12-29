"""Optional Linux directory notifications between scheduled integrity checks."""
import os
import pwd
import select
import struct
import time
from pathlib import Path

from . import persistence
from .integrity import _SYSTEM, _describe, _directory
from .model import Finding

# Linux inotify_event has a 16-byte native-endian header and a padded name.
_HEADER = struct.Struct("=iIII")
_MODIFY, _ATTRIB, _CLOSE_WRITE = 0x02, 0x04, 0x08
_FROM, _TO, _CREATE, _DELETE = 0x40, 0x80, 0x100, 0x200
_DELETE_SELF, _MOVE_SELF = 0x400, 0x800
_UNMOUNT, _OVERFLOW, _IGNORED = 0x2000, 0x4000, 0x8000
_ONLYDIR = 0x01000000
_MASK = (_ONLYDIR | _MODIFY | _ATTRIB | _CLOSE_WRITE | _FROM | _TO |
         _CREATE | _DELETE | _DELETE_SELF | _MOVE_SELF)
_ETC = {p.split("/")[1] for p in _SYSTEM if p.startswith("etc/")} | persistence.ETC_NAMES
_SSH = {"authorized_keys", "authorized_keys2", "rc", "config"}
_DIRECTORIES = """
etc/sudoers.d etc/pam.d etc/polkit-1/rules.d etc/ssh/sshd_config.d
etc/cron.d etc/cron.hourly etc/cron.daily etc/cron.weekly etc/cron.monthly
etc/init.d etc/profile.d etc/xdg/autostart etc/systemd/system etc/systemd/user
etc/apt/apt.conf.d etc/apt/sources.list.d etc/apt/keyrings etc/ufw
etc/sysctl.d etc/modules-load.d etc/modprobe.d etc/udev/rules.d
etc/NetworkManager/dispatcher.d
""".split()
_STARTUP = (".config/autostart", ".config/systemd/user", ".local/share/systemd/user",
            ".config/environment.d")


def _inotify():
    # Lazily load libc so Python builds without ctypes can still run every scan.
    import ctypes

    libc = ctypes.CDLL(None, use_errno=True)
    init = libc.inotify_init1
    init.argtypes = [ctypes.c_int]
    init.restype = ctypes.c_int
    add = libc.inotify_add_watch
    add.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
    add.restype = ctypes.c_int
    fd = init(os.O_CLOEXEC | os.O_NONBLOCK)
    if fd < 0:
        raise OSError(ctypes.get_errno(), "inotify unavailable")
    return fd, add


def _targets():
    if os.geteuid() == 0:
        from .boot import _FOLDERS
        for folder in _FOLDERS:
            yield folder.lstrip("/"), folder, None
    yield "etc", "/etc", _ETC
    yield from persistence.watch_targets()
    yield "etc/ssh", "/etc/ssh", {"sshd_config", "sshd_config.d", "sshrc", "ssh_config"}
    for path in _DIRECTORIES:
        yield path, "/" + path, None
    home = Path(pwd.getpwuid(os.geteuid()).pw_dir)
    if home.anchor != "/" or ".." in home.parts or home == Path("/"):
        raise ValueError("Invalid account home")
    # Deliberately omit a watch on the home directory itself.
    home = home.relative_to("/")
    yield home / ".ssh", "~/.ssh", _SSH
    for path in _STARTUP:
        yield home / path, "~/" + path, None


def _events(buffer):
    cursor = 0
    while cursor < len(buffer):
        wd, mask, _, length = _HEADER.unpack_from(buffer, cursor)
        cursor += _HEADER.size
        end = cursor + length
        if end > len(buffer) or (length and buffer[end - 1] != 0):
            raise ValueError("Invalid notification length")
        name = os.fsdecode(buffer[cursor:end].split(b"\0", 1)[0])
        yield wd, mask, name
        cursor = end


def _description(path, mask):
    labels = []
    for flags, action in ((_CREATE | _TO, "added"), (_MODIFY, "written"),
                          (_ATTRIB, "metadata"), (_DELETE | _FROM | _DELETE_SELF, "removed"),
                          (_MOVE_SELF, "moved")):
        if mask & flags:
            labels.append(action)
    return f"{path} ({', '.join(labels) or 'closed for writing'})"


class Activity:
    """Wake only for selected changes. Never inspect contents or accept changes."""

    def __init__(self, root=Path("/")):
        self.root = Path(root)
        self._fd = -1
        self._watches = {}
        self._issues = set()
        self._loss = set()
        self._changes = {}
        self._shortened = False
        self._batch = 0

    def __enter__(self):
        self._start()
        return self

    def __exit__(self, *exc):
        self._close()

    def _close(self):
        if self._fd >= 0:
            os.close(self._fd)
            self._fd = -1
        self._watches.clear()

    def _start(self):
        self._close()
        try:
            self._fd, self._add = _inotify()
        except (ImportError, AttributeError, OSError):
            self._issues = {"inotify unavailable"}
            return
        self._attach()

    def _attach(self):
        # Refresh absent paths on each periodic pass. Pin every component with
        # O_NOFOLLOW before passing its procfs descriptor link to the kernel.
        watches = {}
        self._issues.clear()
        try:
            for relative, label, allowed in _targets():
                try:
                    with _directory(self.root / relative) as directory:
                        pinned = f"/proc/self/fd/{directory}".encode("ascii")
                        wd = self._add(self._fd, pinned, _MASK)
                    if wd < 0 or wd in watches:
                        self._issues.add(label)
                    else:
                        watches[wd] = (label, allowed)
                except FileNotFoundError:
                    if label == "/etc":
                        self._issues.add(label)
                except (OSError, ValueError):
                    self._issues.add(label)
        except (OSError, KeyError, ValueError):
            self._issues.add("account home unavailable")
        # An ancestor could have moved without a MOVE_SELF on its descendants.
        if any(watches.get(wd) != item for wd, item in self._watches.items()):
            self._loss.add("watch set changed")
        self._watches = watches

    def _record(self, wd, mask, name):
        if mask & _OVERFLOW:
            self._loss.add("kernel queue overflow")
            return
        if wd not in self._watches:
            self._loss.add("watch expired")
            return
        label, allowed = self._watches[wd]
        if mask & (_DELETE_SELF | _MOVE_SELF | _UNMOUNT | _IGNORED):
            self._loss.add("watch invalidated")
            del self._watches[wd]
        if not mask & _MASK or (name and allowed is not None and name not in allowed):
            return
        path = label + "/" + name if name else label
        if len(self._changes) < 32 or path in self._changes:
            self._changes[path] = self._changes.get(path, 0) | mask
        else:
            self._shortened = True

    def _pull(self):
        if self._fd < 0 or self._loss:
            return
        try:
            # A busy producer cannot postpone the next scheduled scan indefinitely.
            for _ in range(4):
                buffer = os.read(self._fd, 16384)
                if not buffer:
                    raise OSError("Event stream closed")
                for event in _events(buffer):
                    self._record(*event)
            self._loss.add("event read budget reached")
        except BlockingIOError:
            pass
        except (OSError, ValueError, struct.error):
            self._loss.add("event stream interrupted")

    def ready(self, timeout):
        """Wait up to timeout seconds, retaining relevant records until drain."""
        if self._changes or self._loss:
            return True
        if self._fd < 0:
            if timeout > 0:
                time.sleep(timeout)
            return False
        deadline = time.monotonic() + timeout
        try:
            poller = select.poll()
            poller.register(self._fd, select.POLLIN)
            while True:
                msec = max(0, int((deadline - time.monotonic()) * 1000))
                events = poller.poll(msec)
                if not events:
                    return False
                if events[0][1] & (select.POLLHUP | select.POLLERR | select.POLLNVAL):
                    self._loss.add("notification channel unavailable")
                    return True
                self._pull()
                if self._changes or self._loss:
                    return True
                if time.monotonic() >= deadline:
                    return False
        except (OSError, ValueError):
            self._loss.add("notification wait failed")
            return True

    def drain(self):
        """Deliver each batch once, with explicit notice of any coverage gaps."""
        self._pull()
        if self._fd >= 0:
            self._attach()
        if self._loss:
            self._start()
        gaps = self._issues | self._loss
        self._loss.clear()
        count = len(self._watches)
        rows = [Finding(
            "activity.coverage", "Integrity", "unknown" if gaps else "info",
            "Event coverage incomplete" if gaps else "Live directory notifications",
            f"Watching {count} selected director{'y' if count == 1 else 'ies'}. " +
            ("Coverage gaps include " + _describe(sorted(gaps)) if gaps else
             "Direct entries only. New directories join at refresh."),
            "Keep periodic scans enabled. Notifications may be coalesced or missed.")]
        if self._changes:
            self._batch += 1
            details = _describe(_description(p, m) for p, m in self._changes.items())
            rows.append(Finding(
                "activity.event", "Integrity", "review",
                f"Watched paths active (batch {self._batch})" + (" - sample" if self._shortened else ""),
                details, "Review recent edits, sign-ins and package activity. A change can be "
                "transient even when the saved baseline still matches."))
            if any(p == "/boot" or p.startswith("/boot/") for p in self._changes):
                rows.append(Finding(
                    "activity.boot", "Integrity", "review", "Boot directory activity",
                    "A watched startup directory changed. The event does not verify file content.",
                    "Compare with planned package work and run sudo ./noqed boot check."))
            self._changes.clear()
            self._shortened = False
        return rows
