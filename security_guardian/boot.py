"""On-demand comparison of local Linux and BIOS GRUB startup artifacts."""
import hashlib
import os
import stat
from pathlib import Path
from typing import List

from . import integrity as files
from .model import Finding

_MAX_NAMES = 4096
_MAX_RECORDS = 1024
_MAX_FILE = 256 * 1024 * 1024
_MAX_TOTAL = 1024 * 1024 * 1024
_KERNELS = ("vmlinuz", "vmlinux", "bzImage")
_RAMDISKS = ("initrd", "initramfs")
_TOP = _KERNELS + _RAMDISKS + ("System.map", "config")
_GRUB = ("/boot/grub", "/boot/grub2")
_BIOS = tuple(folder + "/i386-pc" for folder in _GRUB)
_FOLDERS = ("/boot",) + _GRUB + _BIOS
_ENV = {folder + "/grubenv" for folder in _GRUB}


def _selected(path):
    if path in _FOLDERS:
        return True
    parent, _, name = path.rpartition("/")
    if parent == "/boot":
        return (name in ("grub.cfg", "libreboot_grub.cfg") or
                any(name == p or name.startswith((p + "-", p + ".")) for p in _TOP))
    if parent in _GRUB:
        return name.endswith(".cfg") or name in ("grubenv", "device.map", "menu.lst", "core.img")
    return parent in _BIOS and name.endswith((".img", ".mod", ".lst"))


def _snapshot(root):
    entries, gaps, links = {}, {}, {}
    unsafe = []
    names = selected = total = 0
    owner = 0 if Path(root).absolute() == Path("/") else os.geteuid()

    def visit(parent, name, path):
        nonlocal names, selected, total
        selected += 1
        if selected > _MAX_RECORDS:
            raise files._Full("record limit reached")
        try:
            before = os.stat(name, dir_fd=parent, follow_symlinks=False)
            mode = before.st_mode
            digest = ""
            if stat.S_ISLNK(mode):
                target = os.readlink(name, dir_fd=parent)
                digest = hashlib.sha256(os.fsencode(target)).hexdigest()
                links[path] = target
            elif path in _FOLDERS:
                if not stat.S_ISDIR(mode):
                    raise ValueError("expected a directory")
                if before.st_uid != owner or mode & 0o022:
                    unsafe.append(path)
                    raise ValueError("untrusted directory ownership or permissions")
                child = os.open(name, os.O_RDONLY | files._DIR, dir_fd=parent)
                try:
                    if files._identity(os.fstat(child)) != files._identity(before):
                        raise ValueError("directory changed before reading")
                    with os.scandir(child) as items:
                        for item in items:
                            names += 1
                            if names > _MAX_NAMES:
                                raise files._Full("directory entry limit reached")
                            candidate = path + "/" + item.name
                            if _selected(candidate):
                                visit(child, item.name, candidate)
                finally:
                    os.close(child)
            elif stat.S_ISREG(mode):
                if before.st_uid != owner or mode & 0o022:
                    unsafe.append(path)
                if before.st_size > _MAX_FILE:
                    raise ValueError("file exceeds hashing limit")
                total += before.st_size
                if total > _MAX_TOTAL:
                    raise files._Full("total hashing limit reached")
                digest = files._digest(parent, name, before)
            else:
                raise ValueError("unexpected file type")
            after = os.stat(name, dir_fd=parent, follow_symlinks=False)
            if files._identity(after) != files._identity(before):
                raise ValueError("path changed during inventory")
            entries[path] = [mode, before.st_uid, before.st_gid, digest]
        except OSError as error:
            gaps[path] = error.strerror or "path unavailable"
        except ValueError as error:
            gaps[path] = str(error)

    try:
        with files._directory(root) as base:
            visit(base, "boot", "/boot")
    except files._Full as error:
        gaps["/"] = str(error)
    except (OSError, ValueError):
        gaps["/"] = "cannot open the selected root"

    # Compare link text without opening the destination. Common image aliases
    # refer directly to a regular file already hashed under its own name.
    regular = {p for p, item in entries.items() if stat.S_ISREG(item[0])}
    for path, target in links.items():
        if not target.startswith("/"):
            if target.startswith("./"):
                target = target[2:]
            target = path.rpartition("/")[0] + "/" + target
        if path in _FOLDERS or target not in regular:
            gaps[path] = "link destination not independently covered"
    if regular:
        kernels = tuple("/boot/" + n for n in _KERNELS)
        ramdisks = tuple("/boot/" + n for n in _RAMDISKS)
        if not any(p.startswith(kernels) for p in regular):
            gaps["kernel"] = "no readable kernel image"
        if not any(p.startswith(ramdisks) for p in regular):
            gaps["initramfs"] = "no readable initial RAM disk"
        if not any(p.endswith(("/grub.cfg", "/libreboot_grub.cfg", "/menu.lst")) for p in regular):
            gaps["GRUB"] = "no recognized startup configuration"
    else:
        gaps["inventory"] = "no readable startup files in scope"
    data = {"schema": files._SCHEMA, "uid": os.geteuid(), "entries": entries, "gaps": gaps}
    return data, unsafe


def _coverage(gaps, unavailable=False):
    return Finding(
        "boot.unavailable" if unavailable else "boot.coverage", "Integrity", "unknown",
        "Boot reference not saved" if unavailable else "Incomplete boot file coverage",
        files._describe(f"{path} ({gaps[path]})" for path in sorted(gaps)),
        "Confirm the intended boot volume is mounted, readable and stable. "
        "Check custom boot paths independently.")


def _warnings(unsafe):
    if not unsafe:
        return []
    return [Finding("boot.permissions", "Integrity", "high", "Unexpected boot file permissions",
                    files._describe(sorted(unsafe)),
                    "Verify ownership and group or other write access from a trusted system.")]


def create(state: Path, *, replace=False, root=Path("/")) -> List[Finding]:
    """Save a private, independent reference. Unsupported layouts never block setup."""
    data, unsafe = _snapshot(root)
    gaps, entries = data["gaps"], data["entries"]
    rows = _warnings(unsafe)
    if "/" in gaps or "/boot" in gaps or "inventory" in gaps:
        return rows + [_coverage(gaps, unavailable=True)]
    with files._directory(state, private=True, create=True):
        with files._directory(Path(state) / "boot", private=True, create=True) as directory:
            try:
                files._publish(directory, data, replace)
            except FileExistsError:
                raise ValueError("Boot reference exists. Review security-guardian boot check before "
                                 "security-guardian boot init --replace.") from None
    count = sum(stat.S_ISREG(item[0]) for item in entries.values())
    rows.append(Finding("boot.saved", "Integrity", "info", "Boot reference saved",
                        f"Hashed {count} regular startup file{'s' if count != 1 else ''}.",
                        "Keep an independent trusted copy. Run security-guardian boot check after updates."))
    if gaps:
        rows.append(_coverage(gaps))
    return rows


def _load(state):
    with files._directory(state, private=True):
        with files._directory(Path(state) / "boot", private=True) as directory:
            data = files._load(directory)
    entries = data["entries"]
    if (len(entries) > _MAX_RECORDS or "/boot" not in entries or
            not stat.S_ISDIR(entries["/boot"][0]) or
            not any(stat.S_ISREG(item[0]) for item in entries.values())):
        raise ValueError("Invalid boot reference")
    for path, item in entries.items():
        if not _selected(path) or (
                not stat.S_ISLNK(item[0]) and stat.S_ISDIR(item[0]) != (path in _FOLDERS)):
            raise ValueError("Reference contains unexpected startup paths")
    return data


def check(state: Path, *, root=Path("/")) -> List[Finding]:
    """Compare selected files without learning changes or invoking a boot utility."""
    try:
        previous = _load(state)
    except FileNotFoundError:
        return [Finding("boot.missing", "Integrity", "unknown", "No boot reference",
                        "This account has no saved startup file inventory.",
                        "On a trusted system with the right volume mounted, run security-guardian boot init.")]
    except (OSError, ValueError) as error:
        return [Finding("boot.invalid", "Integrity", "unknown", "Cannot trust boot reference",
                        str(error), "Verify the saved reference and its owner independently.")]
    current, unsafe = _snapshot(root)
    old, new = previous["entries"], current["entries"]
    gaps = {**previous["gaps"], **current["gaps"]}
    rows = _warnings(unsafe)
    changed = {p for p in old.keys() & new.keys() if old[p] != new[p]}
    for code, title, level, paths in (
        ("changed", "Boot paths changed", "high", changed - _ENV),
        ("environment", "GRUB environment changed", "review", changed & _ENV),
        ("added", "Boot paths added", "review",
         [p for p in new.keys() - old.keys() if files._covered(p, previous["gaps"])]),
        ("removed", "Boot paths missing", "high",
         [p for p in old.keys() - new.keys() if files._covered(p, current["gaps"])]),
    ):
        if paths:
            details = (files._difference(p, old[p], new[p]) if p in changed else p
                       for p in sorted(paths))
            rows.append(Finding(
                "boot." + code, "Integrity", level, f"{title} ({len(paths)})", files._describe(details),
                "Check the mounted volume and compare with trusted updates before accepting "
                "changes. GRUB can update its environment during normal boot."))
    if gaps:
        rows.append(_coverage(gaps))
    if not rows:
        rows.append(Finding("boot.match", "Integrity", "ok", "Boot inventory matches",
                            f"{len(old)} selected file, directory and link records agree.",
                            "Verify firmware and boot media separately."))
    return rows
