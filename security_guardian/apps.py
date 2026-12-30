"""Read a bounded sample of application confinement indicators without command lines."""
import os
import re
from collections import Counter
from pathlib import Path

from . import host
from .model import Finding

# Linux task names are mutable and typically limited to 15 characters. They
# select candidates, never establish the identity or provenance of a program.
_NAMES = {
    "Browsers": {"abrowser", "firefox", "firefox-esr", "icecat", "chromium", "chrome",
                 "epiphany", "falkon", "web content", "isolated web co"},
    "Mail": {"icedove", "thunderbird", "evolution", "claws-mail"},
    "Documents": {"soffice.bin", "evince", "atril", "okular", "xreader", "mupdf", "abiword"},
    "Media": {"vlc", "mpv", "totem", "celluloid", "ffmpeg"},
}
_GROUP = {name: group for group, names in _NAMES.items() for name in names}
_MAX_PIDS = 1024
_MAX_MATCHES = 128


def _profile(root, pid):
    for suffix in ("attr/apparmor/current", "attr/current"):
        try:
            value = host._read(root, f"proc/{pid}/{suffix}", 4096).strip().rstrip("\0")
        except (OSError, host._Unavailable):
            continue
        if value.endswith((" (enforce)", " (kill)")):
            return "enforcing"
        if value.endswith(" (complain)"):
            return "complain"
        if value == "unconfined" or value.endswith(" (unconfined)"):
            return "unconfined"
    return "unknown"


def scan(root=Path("/")):
    root = Path(root)
    counts = {group: Counter() for group in _NAMES}
    visited = matched = skipped = 0
    limited = False
    try:
        with os.scandir(root / "proc") as entries:
            for entry in entries:
                pid = entry.name
                if not re.fullmatch(r"[1-9][0-9]{0,9}", pid) or not entry.is_dir(follow_symlinks=False):
                    continue
                visited += 1
                if visited > _MAX_PIDS:
                    limited = True
                    break
                try:
                    name = host._read(root, f"proc/{pid}/comm", 128).rstrip("\n").lower()
                    group = _GROUP.get(name)
                    if not group:
                        continue
                    if matched >= _MAX_MATCHES:
                        limited = True
                        break
                    profile = _profile(root, pid)
                    status = host._read(root, f"proc/{pid}/status", 32768)
                    if host._read(root, f"proc/{pid}/comm", 128).rstrip("\n").lower() != name:
                        skipped += 1
                        continue
                except (FileNotFoundError, ProcessLookupError):
                    continue
                except (OSError, host._Unavailable):
                    skipped += 1
                    continue
                matched += 1
                fields = dict(line.split(":", 1) for line in status.splitlines()
                              if line.startswith(("Seccomp:", "NoNewPrivs:")))
                mode = fields.get("Seccomp", "").strip()
                c = counts[group]
                c["total"] += 1
                c[profile] += 1
                c["filter"] += int(mode == "2")
                c["nnp"] += int(fields.get("NoNewPrivs", "").strip() == "1")
                c["review"] += int(profile == "complain" or
                                  (profile == "unconfined" and mode == "0"))
    except OSError:
        limited = True

    rows = []
    for group, c in counts.items():
        if not c["total"]:
            continue
        level = "review" if c["review"] else "info"
        rows.append(Finding("apps." + group.lower(), "System", level, group + " confinement indicators",
                            f"{c['total']} name matches. AppArmor enforcing {c['enforcing']}, "
                            f"complain {c['complain']}, unconfined {c['unconfined']}, "
                            f"unconfirmed {c['unknown']}. Seccomp filters {c['filter']}. "
                            f"NoNewPrivs {c['nnp']}.",
                            "Check the program's own sandbox and distribution profiles. A name match "
                            "or filter flag cannot establish effective confinement."))
    if not matched or limited or skipped:
        rows.append(Finding("apps.visibility", "System", "unknown" if limited or skipped else "info",
                            "Application sample incomplete" if limited or skipped else "Desktop app sample",
                            f"{matched} selected names found. {skipped} entries unavailable. "
                            + ("Scan incomplete." if limited else "Only known process names are considered."),
                            "Run ./security-guardian apps while the application is open. Some processes may be hidden."))
    return rows
