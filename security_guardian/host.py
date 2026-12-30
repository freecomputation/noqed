"""Read-only checks for a local Trisquel installation, with no helper processes."""

import os
import pwd
import re
import stat
import time
from itertools import islice
from pathlib import Path
from typing import List

from .model import Finding


class _Unavailable(Exception):
    """A short, non-sensitive explanation for an incomplete observation."""


def _inside(root, relative):
    """Resolve intermediate kernel links (proc/self, sys/dev/block) within root."""
    path = root / relative
    if root != Path("/"):
        try:
            path.parent.resolve(strict=True).relative_to(root)
        except (ValueError, RuntimeError):
            raise _Unavailable("Path leaves the selected filesystem or loops.")
    return path


def _read(root, relative, limit=262144):
    path = _inside(root, relative)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY
    if not stat.S_ISREG(path.lstat().st_mode):
        raise _Unavailable("Expected a regular file.")
    with os.fdopen(os.open(path, flags), "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise _Unavailable("File type changed while reading.")
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise _Unavailable("Source exceeds the read limit.")
    return data.decode("utf-8", "replace")


def _names(root, relative, limit):
    path = _inside(root, relative)
    if not stat.S_ISDIR(path.lstat().st_mode):
        raise _Unavailable("Expected a directory.")
    with os.scandir(path) as entries:
        names = [e.name for e in islice(entries, limit + 1)]
    if len(names) > limit:
        raise _Unavailable("Too many entries to check in a single scan.")
    return names


def _cpu(root):
    directory = Path("sys/devices/system/cpu/vulnerabilities")
    names = _names(root, directory, 128)
    if not names:
        raise _Unavailable("The kernel exposed no CPU status entries.")
    residual = []
    unknown = 0
    for name in sorted(names):
        if not re.fullmatch(r"[a-z0-9_]{1,64}", name):
            unknown += 1
            continue
        try:
            status = _read(root, directory / name, 4096).strip().lower()
        except (OSError, _Unavailable):
            unknown += 1
            continue
        if "vulnerable" in status and "not vulnerable" not in status:
            residual.append(name)
        elif "unknown" in status or not (
            status == "not affected" or status.startswith("mitigation:")
        ):
            unknown += 1
    evidence = f"{len(names)} kernel entries, {unknown} inconclusive."
    if residual:
        return "review", evidence + " Vulnerable flags on " + ", ".join(residual[:8]) + "."
    return ("unknown" if unknown else "ok"), evidence + " No explicit vulnerable flag read."


def _apparmor(root):
    enabled = _read(root, "sys/module/apparmor/parameters/enabled", 64).strip()
    if enabled in ("N", "0"):
        return "review", "AppArmor is disabled in the running kernel."
    if enabled not in ("Y", "1"):
        raise _Unavailable("Unrecognized AppArmor module status.")
    try:
        lines = _read(root, "sys/kernel/security/apparmor/profiles").splitlines()
    except (OSError, _Unavailable):
        return "unknown", "AppArmor enabled. Cannot verify the loaded profiles."
    enforcing = sum(line.endswith(" (enforce)") for line in lines)
    complain = sum(line.endswith(" (complain)") for line in lines)
    other = len(lines) - enforcing - complain
    detail = f"{enforcing} enforcing, {complain} complain, {other} other profiles."
    if not enforcing:
        return ("unknown" if other else "review"), detail
    return ("info" if complain or other else "ok"), detail


def _uid0(root):
    zero = 0
    root_zero = False
    malformed = False
    for line in _read(root, "etc/passwd").splitlines():
        if not line or line.startswith("#"):
            continue
        fields = line.split(":")
        if len(fields) != 7 or not fields[0] or not re.fullmatch("[0-9]{1,10}", fields[2]):
            malformed = True
        elif int(fields[2]) == 0:
            zero += 1
            root_zero |= fields[0] == "root"
    if zero > 1 or (zero and not root_zero):
        return "high", f"{zero} local UID 0 entries. Expected only the root account."
    if malformed or not root_zero:
        raise _Unavailable("Malformed local account records or missing UID 0 root entry.")
    return "ok", "Only root has UID 0 in /etc/passwd."


def _root_mapped(root):
    # User namespaces can display every host-owned file as the overflow UID.
    try:
        lines = _read(root, "proc/self/uid_map", 16384).splitlines()
    except (OSError, _Unavailable):
        return True  # No namespace evidence to override ordinary ownership rules.
    return any(line.split()[:1] == ["0"] for line in lines)


def _modes(root):
    # Only stat the shadow databases. Their secrets are never opened.
    unsafe = []
    missing = []
    mapped = _root_mapped(root)
    for name in ("passwd", "group", "shadow", "gshadow", "sudoers"):
        try:
            meta = _inside(root, "etc/" + name).lstat()
        except OSError:
            missing.append(name)
            continue
        secret = name in ("shadow", "gshadow")
        if (not stat.S_ISREG(meta.st_mode) or (mapped and meta.st_uid != 0)
                or meta.st_mode & 0o022 or (secret and meta.st_mode & 0o004)):
            unsafe.append(name)
        elif not mapped:
            continue
        elif secret and meta.st_mode & 0o040 and meta.st_gid != 0:
            try:
                groups = _read(root, "etc/group").splitlines()
            except (OSError, _Unavailable):
                missing.append(name)
                continue
            owners = [parts[0] for parts in (line.split(":") for line in groups)
                      if len(parts) == 4 and parts[2] == str(meta.st_gid)]
            if owners != ["shadow"]:
                unsafe.append(name)
    detail = "Unavailable: " + ", ".join(missing) + "." if missing else ""
    if unsafe:
        return "high", ("Unexpected ownership, file type or permissions in /etc: "
                        + ", ".join(unsafe) + ". " + detail).strip()
    if not mapped:
        return "unknown", "Root ownership is hidden by this user namespace."
    if missing:
        return "unknown", detail
    return "ok", "Checked root ownership, write bits and shadow database read bits."


def _apt(root):
    # Release file mtimes can reflect the archive publication date. Even recent
    # metadata cannot establish which upgrades have actually been installed.
    directory = Path("var/lib/apt/lists")
    times = []
    for name in _names(root, directory, 2048):
        if name.endswith(("_InRelease", "_Release")):
            meta = _inside(root, directory / name).lstat()
            if stat.S_ISREG(meta.st_mode) and meta.st_size:
                times.append(meta.st_mtime)
    if not times:
        raise _Unavailable("No local APT Release metadata found.")
    age = time.time() - max(times)
    if age < -300:
        raise _Unavailable("APT metadata is in the future. Check the system clock.")
    days = max(0, int(age // 86400))
    return ("review" if days >= 7 else "info"), (
        f"Newest APT Release file is {days} days old. Installed updates not checked."
    )


def _reboot(root):
    marker = _inside(root, "run/reboot-required")
    marker.parent.stat()
    try:
        marker.lstat()
    except FileNotFoundError:
        return "info", "No /run/reboot-required marker observed."
    return "review", "A package has requested a restart via /run/reboot-required."


def _block(root, path, budget):
    """Require a dm-crypt marker on every visible branch of a stacked device."""
    budget[0] -= 1
    if budget[0] < 0:
        raise _Unavailable("Block device graph exceeds the inspection limit.")
    try:
        node = (root / path).resolve(strict=True)
        node.relative_to(root / "sys")
    except (ValueError, RuntimeError):
        raise _Unavailable("Unexpected kernel device link.")
    try:
        marker = _read(root, node / "dm/uuid", 4096).strip()
    except FileNotFoundError:
        marker = ""
    if marker.startswith(("CRYPT-LUKS1-", "CRYPT-LUKS2-", "CRYPT-PLAIN-")):
        return "crypt"
    # Partitions of ordinary disks often have no 'slaves' directory.
    if re.fullmatch(r"(sd[a-z]+[0-9]*|nvme\d+n\d+(p\d+)?|mmcblk\d+(p\d+)?)", node.name):
        return "disk"
    children = _names(root, node / "slaves", 16)
    if not children:
        return "unknown"
    coverage = {_block(root, node / "slaves" / name, budget) for name in children}
    return "disk" if "disk" in coverage else "unknown" if "unknown" in coverage else "crypt"


def _root_crypt(root):
    mounts = _read(root, "proc/self/mountinfo", 524288).splitlines()
    devices = [fields[2] for fields in (row.split() for row in mounts)
               if len(fields) >= 10 and fields[4] == "/" and "-" in fields[6:]]
    if len(devices) != 1 or not re.fullmatch(r"[1-9]\d*:\d+", devices[0]):
        raise _Unavailable("No unique block device identified for the root mount.")
    result = _block(root, Path("sys/dev/block") / devices[0], [24])
    if result == "disk":
        return "review", "A root storage path reaches disk without a recognized dm-crypt marker."
    if result == "crypt":
        return "ok", "Detected dm-crypt markers on all inspected root storage paths."
    raise _Unavailable("Unrecognized root storage layout.")


def _swap(root):
    lines = _read(root, "proc/swaps", 16384).splitlines()
    if not lines or lines[0].split() != ["Filename", "Type", "Size", "Used", "Priority"]:
        raise _Unavailable("Unrecognized active swap table.")
    if len(lines) == 1:
        return "ok", "No active swap entries."
    if len(lines) > 33:
        raise _Unavailable("More than 32 swap entries.")
    counts = {"crypt": 0, "disk": 0, "unknown": 0}
    budget = [32]
    for row in lines[1:]:
        fields = row.split()
        result = "unknown"
        # Swapfiles, aliases and zram writeback need independent verification.
        if (len(fields) == 5 and fields[1] == "partition"
                and re.fullmatch(r"/dev/[A-Za-z0-9_-]+", fields[0])):
            try:
                result = _block(root, Path("sys/class/block") / fields[0][5:], budget)
            except (OSError, _Unavailable):
                pass
        counts[result] += 1
    detail = ("Active swap: {crypt} with dm-crypt markers, {disk} disk paths without "
              "markers, {unknown} unverified.").format(**counts)
    if counts["disk"]:
        return "review", detail
    return ("unknown" if counts["unknown"] else "ok"), detail



def _user_access(root):
    """Inspect metadata only, without opening any SSH identity material."""
    uid = os.geteuid()
    try:
        home = Path(pwd.getpwuid(uid).pw_dir)
    except KeyError:
        raise _Unavailable("No local account home.")
    if home.anchor != "/" or home == Path("/") or ".." in home.parts:
        raise _Unavailable("Unrecognized account home.")
    directory = root / home.relative_to("/")
    unsafe, gaps = [], []
    for name in ("", ".ssh", ".ssh/authorized_keys", ".ssh/authorized_keys2",
                 ".ssh/config", ".ssh/rc", ".profile", ".bashrc", ".zshrc"):
        label = "~/" + name
        try:
            info = _inside(root, directory / name).lstat()
        except FileNotFoundError:
            if not name:
                raise _Unavailable("Local home missing.")
            continue
        except OSError:
            gaps.append(label)
            continue
        is_dir = name in ("", ".ssh")
        if stat.S_ISLNK(info.st_mode) or is_dir != stat.S_ISDIR(info.st_mode):
            gaps.append(label)
            if is_dir:
                break
        elif info.st_uid not in (0, uid) or info.st_mode & 0o022:
            unsafe.append(label)
        elif not is_dir and not stat.S_ISREG(info.st_mode):
            gaps.append(label)
    if unsafe:
        return "high", "Unexpected owner or group/other write access on " + ", ".join(unsafe) + "."
    if gaps:
        return "unknown", "Check home links, permissions and file types on " + ", ".join(gaps) + "."
    return "ok", "No unexpected owners or shared write bits found on the selected paths."


def _isolation(root):
    controls = {"kernel/dmesg_restrict": 1, "kernel/kptr_restrict": 2,
                "kernel/yama/ptrace_scope": 3, "kernel/unprivileged_bpf_disabled": 2}
    loose, missing = [], []
    for path, maximum in controls.items():
        label = path.rsplit("/", 1)[-1]
        try:
            raw = _read(root, "proc/sys/" + path, 64).strip()
        except (OSError, _Unavailable):
            missing.append(label)
            continue
        if len(raw) != 1 or raw not in "0123" or int(raw) > maximum:
            missing.append(label)
        elif raw == "0":
            loose.append(label)
    evidence = []
    if loose:
        evidence.append("Set to zero: " + ", ".join(loose) + ".")
    if missing:
        evidence.append("Unverified: " + ", ".join(missing) + ".")
    if evidence:
        return ("review" if loose else "unknown"), " ".join(evidence)
    return "ok", "Kernel log, pointer, ptrace and unprivileged BPF restrictions observed."


_CHECKS = (
    ("user-access", "Access", "Home and SSH startup permissions", _user_access,
     "Check ownership and mode bits of your home, shell startup and SSH config files. "
     "Investigate unexpected write access before trusting those files."),
    ("isolation", "Kernel", "Unprivileged kernel access", _isolation,
     "Review kernel log, pointer, Yama and BPF settings against local debugging needs. "
     "These are advisory only. Some kernel restrictions cannot be relaxed until reboot."),
    ("cpu", "System", "CPU mitigations", _cpu,
     "Review /sys/devices/system/cpu/vulnerabilities and supported kernel updates. "
     "Older CPUs may retain risks. Avoid running untrusted workloads."),
    ("apparmor", "System", "AppArmor profiles", _apparmor,
     "Check aa-status as administrator. Review which programs are actually confined "
     "before moving tested profiles into enforcement."),
    ("uid0", "Access", "Local superusers", _uid0,
     "Verify local identities and recent account changes from a trusted session. "
     "Also review accounts supplied through directory services."),
    ("file-modes", "Access", "Account and sudo policy files", _modes,
     "Compare ownership and permissions with trusted distribution defaults. "
     "Keep a privileged recovery session available while repairing access."),
    ("apt", "Updates", "APT metadata age", _apt,
     "Check the system clock and configured sources. Refresh with sudo apt update "
     "on a trusted network, then review apt list --upgradable."),
    ("reboot", "Updates", "Reboot requests", _reboot,
     "Check pending updates and /run/reboot-required.pkgs. Save work before a planned reboot."),
    ("root-crypt", "Storage", "Root disk encryption markers", _root_crypt,
     "Trace / and separate data volumes with lsblk -o NAME,TYPE,FSTYPE,MOUNTPOINT. "
     "Verify backups and recovery keys before storage changes."),
    ("swap", "Storage", "Active swap protection", _swap,
     "Inspect swapon --show and verify encryption of backing devices, swapfiles, "
     "zram writeback and hibernation storage."),
)


def scan(root=Path("/")) -> List[Finding]:
    """Collect host evidence without modifying settings or running external tools."""
    root = Path(root).resolve()
    results = []
    for code, group, title, probe, advice in _CHECKS:
        try:
            level, evidence = probe(root)
        except _Unavailable as error:
            level, evidence = "unknown", str(error)
        except PermissionError:
            level, evidence = "unknown", "Permission denied reading local evidence."
        except OSError:
            level, evidence = "unknown", "Local evidence unavailable or unreadable."
        results.append(Finding("host." + code, group, level, title, evidence, advice))
    return results
