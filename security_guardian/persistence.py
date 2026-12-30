"""Small, independent reference for login, activation and package launch points."""
import hashlib
import os
import pwd
import stat
from pathlib import Path

from . import integrity as files
from .host import _root_mapped
from .model import Finding

_MAX_NAMES = 3072
_MAX_RECORDS = 1536
_MAX_FILE = 512 * 1024
_MAX_TOTAL = 6 * 1024 * 1024

_SYSTEM_FILES = """
etc/X11/Xsession etc/X11/Xsession.options etc/X11/Xreset
etc/X11/xinit/xinitrc etc/X11/xinit/xserverrc
etc/lightdm/lightdm.conf etc/lightdm/Xsession etc/sddm.conf
etc/gdm3/Xsession etc/gdm3/Init/Default etc/gdm3/PreSession/Default
etc/gdm3/PostLogin/Default etc/gdm3/PostSession/Default
etc/shells etc/bash.bash_logout etc/zshenv etc/zsh/zshenv etc/zsh/zprofile
etc/zsh/zshrc etc/zsh/zlogin etc/zsh/zlogout etc/fish/config.fish
etc/sudo.conf etc/sudo_logsrvd.conf etc/cron.allow etc/cron.deny etc/at.allow
etc/at.deny etc/default/cron etc/default/anacron etc/default/atd
etc/default/ssh etc/inittab etc/dbus-1/system.conf etc/dbus-1/session.conf
etc/systemd/system.conf etc/systemd/user.conf etc/dpkg/dpkg.cfg
etc/initramfs-tools/initramfs.conf etc/initramfs-tools/update-initramfs.conf
""".split()
_USER_FILES = """
.xsession .Xsession .xsessionrc .xserverrc .pam_environment
.bash_logout .kshrc .mkshrc .zshenv .zprofile .zlogin .zlogout
.config/fish/config.fish .config/xfce4/xinitrc .config/openbox/autostart
.config/openbox/environment .config/lxsession/LXDE/autostart
GNUstep/Library/WindowMaker/autostart GNUstep/Library/WindowMaker/exitscript
""".split()

# Suffixes keep ordinary desktop state out of the inventory. Empty suffix
# selects direct launch scripts, which often have no extension.
_UNITS = (".service", ".timer", ".socket", ".path", ".target", ".mount",
          ".automount", ".slice", ".scope", ".conf")
_SYSTEM_DIRS = {
    **dict.fromkeys("""
        etc/X11/Xsession.d etc/X11/Xreset.d etc/X11/xinit/xinitrc.d
        etc/kernel/preinst.d etc/kernel/postinst.d etc/kernel/prerm.d
        etc/kernel/postrm.d etc/kernel/header_postinst.d etc/grub.d
        etc/dpkg/dpkg.cfg.d etc/initramfs-tools/hooks etc/initramfs-tools/conf.d
        etc/network/if-pre-up.d etc/network/if-up.d etc/network/if-down.d
        etc/network/if-post-down.d etc/dhcp/dhclient-enter-hooks.d
        etc/dhcp/dhclient-exit-hooks.d etc/systemd/system-environment-generators
        etc/systemd/user-environment-generators usr/local/lib/systemd/system-generators
        usr/local/lib/systemd/user-generators
    """.split(), ""),
    **dict.fromkeys(("etc/rc" + level + ".d" for level in "0123456S"), ""),
    **dict.fromkeys("""
        etc/init etc/lightdm/lightdm.conf.d usr/share/lightdm/lightdm.conf.d
        etc/sddm.conf.d etc/dbus-1/session.d etc/dbus-1/system.d
        etc/systemd/user.conf.d
    """.split(), ".conf"),
    **dict.fromkeys("""
        usr/share/dbus-1/services usr/share/dbus-1/system-services
        usr/local/share/dbus-1/services usr/local/share/dbus-1/system-services
    """.split(), ".service"),
    "etc/fish/conf.d": ".fish",
    "usr/share/xsessions": ".desktop",
    "usr/share/wayland-sessions": ".desktop",
    "usr/lib/systemd/user": _UNITS,
    "etc/systemd/system.control": _UNITS,
    "etc/systemd/user.control": _UNITS,
}
_USER_DIRS = {
    ".config/fish/conf.d": ".fish",
    ".config/plasma-workspace/env": ".sh",
    ".config/plasma-workspace/shutdown": ".sh",
    ".config/autostart-scripts": "",
    ".config/systemd/user-generators": "",
    ".config/systemd/user-environment-generators": "",
    ".config/systemd/user.control": _UNITS,
    ".local/share/dbus-1/services": ".service",
    ".local/share/xsessions": ".desktop",
    ".local/share/wayland-sessions": ".desktop",
}

# The main reference already hashes these. Only inspect current access bits.
_SYSTEM_MODES = """
etc/sudoers etc/crontab etc/anacrontab etc/rc.local etc/bash.bashrc etc/profile etc/apt/apt.conf
""".split()
_USER_MODES = ".profile .bashrc .bash_login .bash_profile .zshrc .xprofile .xinitrc".split()
_MODE_DIRS = {
    **dict.fromkeys("""
        etc/cron.d etc/cron.hourly etc/cron.daily etc/cron.weekly etc/cron.monthly
        etc/sudoers.d etc/profile.d
    """.split(), ""),
    "etc/apt/apt.conf.d": "",
    "etc/xdg/autostart": ".desktop",
    "etc/systemd/system": _UNITS,
    "etc/systemd/user": _UNITS,
}
_USER_MODE_DIRS = {".config/autostart": ".desktop", ".config/systemd/user": _UNITS,
                   ".local/share/systemd/user": _UNITS}
ETC_NAMES = {p.split("/")[1] for p in (*_SYSTEM_FILES, *_SYSTEM_DIRS) if p.startswith("etc/")}


def _home():
    path = Path(pwd.getpwuid(os.geteuid()).pw_dir)
    if path.anchor != "/" or ".." in path.parts or path == Path("/") or len(os.fsencode(path)) > 512:
        raise ValueError("Invalid account home")
    return path.relative_to("/")


def watch_targets():
    """Extra inotify targets only. Leave the parent /etc watch to Activity."""
    for path in _SYSTEM_DIRS:
        yield path, "/" + path, None
    for folder in ("etc/X11", "etc/X11/xinit", "etc/lightdm", "etc/zsh", "etc/default",
                   "etc/dbus-1", "etc/dpkg", "etc/systemd", "etc/initramfs-tools"):
        allowed = {p.rpartition("/")[2] for p in _SYSTEM_FILES if p.rpartition("/")[0] == folder}
        yield folder, "/" + folder, allowed
    try:
        home = _home()
    except (ValueError, OSError, KeyError):
        return  # Keep subsequent system watches available if the account is missing.
    for path in _USER_DIRS:
        yield home / path, "~/" + path, None
    for path, allowed in ((".config/fish", {"config.fish"}), (".config/xfce4", {"xinitrc"}),
                          (".config/openbox", {"autostart", "environment"}),
                          ("GNUstep/Library/WindowMaker", {"autostart", "exitscript"})):
        yield home / path, "~/" + path, allowed


def _targets(home):
    for path in _SYSTEM_FILES:
        yield path, "/" + path, None, True
    for path, suffix in _SYSTEM_DIRS.items():
        yield path, "/" + path, suffix, True
    for path in _SYSTEM_MODES:
        yield path, "/" + path, None, False
    for path, suffix in _MODE_DIRS.items():
        yield path, "/" + path, suffix, False
    if home is not None:
        for path in _USER_FILES:
            yield str(home / path), "/~/" + path, None, True
        for path, suffix in _USER_DIRS.items():
            yield str(home / path), "/~/" + path, suffix, True
        for path in _USER_MODES:
            yield str(home / path), "/~/" + path, None, False
        for path, suffix in _USER_MODE_DIRS.items():
            yield str(home / path), "/~/" + path, suffix, False


def _children(name, suffix):
    """Allow one level of unit overrides and enablement links."""
    if suffix == _UNITS:
        if name.endswith(".d"):
            return ".conf"
        if name.endswith((".requires", ".wants", ".upholds")):
            return _UNITS
    return None


def _snapshot(root):
    root = Path(root).absolute()
    uid = os.geteuid()
    entries, gaps, unsafe = {}, {}, set()
    total = names = records = 0
    system_uid = 0 if root == Path("/") else uid
    mapped = root != Path("/") or _root_mapped(root)
    if not mapped:
        gaps["ownership"] = "root ownership hidden in this user namespace"
    try:
        home = _home()
    except (KeyError, OSError, ValueError):
        home = None
        gaps["/~"] = "account home unavailable"

    def check_access(path, meta):
        owners = (system_uid, uid) if path == "/~" or path.startswith("/~/") else (system_uid,)
        if meta.st_mode & 0o022 or (mapped and meta.st_uid not in owners):
            unsafe.add(path)

    def visit(parent, name, path, suffix, record, depth=0):
        nonlocal names, records, total
        records += 1
        if records > _MAX_RECORDS:
            raise files._Full("path limit reached")
        before = None
        try:
            before = os.stat(name, dir_fd=parent, follow_symlinks=False)
            mode = before.st_mode
            digest = ""
            if not stat.S_ISLNK(mode):
                check_access(path, before)
            if stat.S_ISLNK(mode):
                if not record:
                    return
                digest = hashlib.sha256(os.fsencode(os.readlink(name, dir_fd=parent))).hexdigest()
                if not depth or suffix is not None:
                    gaps[path] = "link target outside coverage"
            elif suffix is not None:
                if not stat.S_ISDIR(mode):
                    raise ValueError("expected a launch directory")
                if path in unsafe:
                    raise ValueError("untrusted launch directory")
                child = os.open(name, os.O_RDONLY | files._DIR, dir_fd=parent)
                try:
                    if files._identity(os.fstat(child)) != files._identity(before):
                        raise ValueError("directory changed before inspection")
                    with os.scandir(child) as items:
                        for item in items:
                            names += 1
                            if names > _MAX_NAMES:
                                raise files._Full("directory entry limit reached")
                            entry = item.name
                            if ((not suffix and entry.startswith(".")) or
                                    entry.endswith(("~", ".dpkg-new", ".dpkg-old"))):
                                continue
                            sub = _children(entry, suffix) if depth == 0 else None
                            if sub is not None or entry.endswith(suffix):
                                visit(child, entry, path + "/" + entry, sub, record, depth + 1)
                finally:
                    os.close(child)
            elif not stat.S_ISREG(mode):
                raise ValueError("unexpected file type")
            elif record:
                if before.st_size > _MAX_FILE:
                    raise ValueError("file exceeds limit")
                total += before.st_size
                if total > _MAX_TOTAL:
                    raise files._Full("hashing budget reached")
                digest = files._digest(parent, name, before)
            if record:
                after = os.stat(name, dir_fd=parent, follow_symlinks=False)
                if files._identity(before) != files._identity(after):
                    raise ValueError("path changed during inspection")
                entries[path] = [mode, before.st_uid, before.st_gid, digest]
        except FileNotFoundError:
            if depth or before is not None:
                gaps[path] = "path disappeared during inspection"
        except OSError as error:
            gaps[path] = error.strerror or "read failed"
        except ValueError as error:
            gaps[path] = str(error)

    with files._directory(root) as base:
        # Pin the root's metadata even on minimal systems with no optional hooks.
        meta = os.fstat(base)
        entries["/"] = [meta.st_mode, meta.st_uid, meta.st_gid, ""]
        parents = set()
        for relative, label, suffix, record in _targets(home):
            parts = relative.split("/")
            parent = os.dup(base)
            try:
                for part in parts[:-1]:
                    child = os.open(part, os.O_PATH | files._DIR, dir_fd=parent)
                    os.close(parent)
                    parent = child
                parent_label = label.rpartition("/")[0]
                if parent_label not in parents:
                    # A writable containing directory permits replacement even
                    # when the launch file itself has restrictive permissions.
                    check_access(parent_label, os.fstat(parent))
                    parents.add(parent_label)
                visit(parent, parts[-1], label, suffix, record)
            except FileNotFoundError:
                pass  # Optional paths are expected to be absent.
            except OSError as error:
                gaps[label] = error.strerror or "parent unavailable"
            except files._Full as error:
                gaps["/"] = str(error)
                break
            finally:
                os.close(parent)
    return {"schema": files._SCHEMA, "uid": uid, "entries": entries, "gaps": gaps}, unsafe


def _display(path):
    return path[1:] if path.startswith("/~") else path


def _warnings(gaps, unsafe):
    rows = []
    if unsafe:
        rows.append(Finding(
            "persistence.permissions", "Integrity", "high", "Unsafe launch point permissions",
            files._describe(_display(path) for path in sorted(unsafe)),
            "Investigate unexpected owners or group and other write access. Verify intended "
            "ownership against trusted package and account records."))
    if gaps:
        rows.append(Finding(
            "persistence.coverage", "Integrity", "unknown", "Incomplete launch point coverage",
            files._describe(f"{_display(path)} ({gaps[path]})" for path in sorted(gaps)),
            "Check unavailable paths, links and access permissions. Gaps in the saved reference "
            "persist until a reviewed replacement."))
    return rows


def _load(state):
    with files._directory(state, private=True):
        with files._directory(Path(state) / "persistence", private=True) as directory:
            data = files._load(directory)
    entries = data["entries"]
    if "/" not in entries or not stat.S_ISDIR(entries["/"][0]):
        raise ValueError("Invalid launch point reference")
    allowed = {path: suffix for _, path, suffix, record in _targets(Path("~")) if record}
    for path in entries:
        if path == "/" or path in allowed:
            continue
        parent, _, name = path.rpartition("/")
        suffix = allowed.get(parent)
        if suffix is not None and (name.endswith(suffix) or _children(name, suffix) is not None):
            continue
        base, _, folder = parent.rpartition("/")
        nested = _children(folder, allowed.get(base))
        if nested is None or not name.endswith(nested):
            raise ValueError("Reference contains unexpected launch point paths")
    return data


def create(state: Path, *, replace=False, root=Path("/")):
    """Write a dedicated private reference without changing older inventories."""
    data, unsafe = _snapshot(root)
    if "/" in data["gaps"]:
        raise ValueError("Launch point limit reached. The reference was not saved.")
    with files._directory(state, private=True, create=True):
        with files._directory(Path(state) / "persistence", private=True, create=True) as directory:
            try:
                files._publish(directory, data, replace)
            except FileExistsError:
                raise ValueError("Reference exists. Review security-guardian persistence check before "
                                 "security-guardian persistence init --replace.") from None
    rows = _warnings(data["gaps"], unsafe)
    rows.append(Finding("persistence.saved", "Integrity", "info", "Launch point reference saved",
                        f"Recorded {len(data['entries']) - 1} launch paths for UID {data['uid']}.",
                        "Review coverage and run security-guardian persistence check as the same user."))
    return rows


def check(state: Path, *, root=Path("/")):
    """Report current unsafe access even before a reference has been saved."""
    try:
        current, unsafe = _snapshot(root)
    except (OSError, ValueError):
        return _warnings({"/": "launch point inventory unavailable"}, set())
    try:
        previous = _load(state)
    except FileNotFoundError:
        return _warnings(current["gaps"], unsafe) + [Finding(
            "persistence.missing", "Integrity", "unknown", "No launch point reference",
            "This account has no reference for the additional launch paths.",
            "Review the machine and run security-guardian persistence init from a trusted installation.")]
    except (OSError, ValueError) as error:
        return _warnings(current["gaps"], unsafe) + [Finding(
            "persistence.invalid", "Integrity", "unknown", "Cannot trust launch point reference",
            str(error), "Verify ownership, permissions and the saved inventory independently.")]

    old, new = previous["entries"], current["entries"]
    rows = _warnings({**previous["gaps"], **current["gaps"]}, unsafe)
    for kind, level, paths in (
        ("changed", "high", [p for p in old.keys() & new.keys() if old[p] != new[p]]),
        ("added", "high", [p for p in new.keys() - old.keys() if files._covered(p, previous["gaps"])]),
        ("removed", "review", [p for p in old.keys() - new.keys() if files._covered(p, current["gaps"])]),
    ):
        if paths:
            names = (files._difference(_display(p), old[p], new[p]) if kind == "changed"
                     else _display(p) for p in sorted(paths))
            rows.append(Finding(
                "persistence." + kind, "Integrity", level, f"Launch paths {kind} ({len(paths)})",
                files._describe(names),
                "Compare with approved service, desktop and package changes. A launch path "
                "alone cannot show that anything ran. Verify before accepting a new reference."))
    if not rows:
        rows.append(Finding("persistence.match", "Integrity", "ok", "Launch point reference matches",
                            f"Compared {len(old) - 1} selected launch paths and checked access bits.",
                            "Keep an independent copy of the reference."))
    return rows
