"""On-demand comparison against the host's local Debian package records."""
import re
import stat
from collections import Counter
from pathlib import Path
from typing import List

from .local import run
from .model import Finding

_DPKG = "/usr/bin/dpkg"
_STATUS = Path("/var/lib/dpkg/status")
_LIMIT = 512 * 1024
# dpkg's rpm format uses nine status columns, then a conffile flag and a path.
# Unsupported positions are '?' and successful checks use '.'.
_RECORD = re.compile(r"(missing  |[?.][?.M][?.5][?.]{6}) ([ c]) (/[^\x00-\x1f\x7f]+)")
_CODE_DIRS = (
    "/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/libexec/",
    "/lib/", "/lib32/", "/lib64/", "/usr/lib/", "/usr/lib32/", "/usr/lib64/",
    "/boot/", "/usr/local/bin/", "/usr/local/sbin/",
)
_REVIEW = ("Review dpkg --verify-format=rpm --verify privately. "
           "Compare unexpected files with trusted installation media before changing them.")
_AUDIT = ("Check dpkg --audit locally after package operations finish. "
          "Review the package records before attempting repair.")


def _finding(code, level, title, evidence, advice):
    return Finding("dpkg." + code, "Updates", level, title, evidence, advice)


def _classify(line):
    """Classify a record without opening, logging or displaying its path."""
    match = _RECORD.fullmatch(line)
    if not match:
        return "unknown"
    flags, attribute, path = match.groups()
    if any(part in ("", ".", "..") for part in path.split("/")[1:]):
        return "unknown"
    if flags.startswith("missing"):
        # A failed stat can mean denied access. The optional parenthesized
        # diagnostic is ambiguous with filenames, so count either as a gap.
        if " (" in path and path.endswith(")"):
            return "unknown"
        change = "missing"
    elif flags[1] == "M" or flags[2] == "5":
        change = "changed"
    else:
        return "unknown"
    if attribute == "c":
        return "config." + change
    return ("code." if path.startswith(_CODE_DIRS) else "other.") + change


def _differences(output):
    if not output:
        return [_finding("verify", "info", "Package file comparison",
                         "dpkg printed no file differences.", _REVIEW)]
    counts = Counter(_classify(line) for line in output.splitlines())
    results = []
    for key, level, title in (
        ("code", "high", "Boot, program or library paths"),
        ("config", "review", "Package configuration files"),
        ("other", "review", "Other package files"),
    ):
        changed = counts[key + ".changed"]
        missing = counts[key + ".missing"]
        if changed or missing:
            noun = "change" if changed == 1 else "changes"
            detail = f"{changed} content or file type {noun}, {missing} reported missing."
            if key == "config":
                detail += " Intentional local edits are common."
            results.append(_finding(key, level, title, detail, _REVIEW))
    if counts["unknown"]:
        noun = "record" if counts["unknown"] == 1 else "records"
        results.append(_finding(
            "unverified", "unknown", "Incomplete file comparison",
            f"{counts['unknown']} unreadable, ambiguous or unrecognized {noun}.",
            "Check local read permissions and dpkg diagnostics. " + _REVIEW))
    return results


def _failure(code, title, error, advice):
    if isinstance(error, TimeoutError):
        detail = "The local check reached its time limit."
    elif isinstance(error, FileNotFoundError):
        detail = "The dpkg executable is unavailable."
    else:
        detail = "The local command failed or produced excessive or undecodable output."
    return _finding(code, "unknown", title, detail, advice)


def verify() -> List[Finding]:
    """Run both local checks independently. Only aggregate results leave this module."""
    try:
        meta = _STATUS.lstat()
        if not stat.S_ISREG(meta.st_mode) or not meta.st_size:
            raise OSError
    except OSError:
        return [_finding("database", "unknown", "Package records unavailable",
                         "The standard dpkg status file is missing, empty or inaccessible.",
                         "Check local access to /var/lib/dpkg/status on a Debian-based system.")]

    # An exit status of zero can still accompany reported differences.
    try:
        audit = run([_DPKG, "--audit"], timeout=30, limit=_LIMIT)
        rows = [_finding("audit", "review" if audit else "info", "Package database audit",
                         "dpkg reported package state or metadata issues." if audit else
                         "dpkg printed no audit findings.", _AUDIT)]
    except (OSError, ValueError) as error:
        rows = [_failure("audit", "Package database audit", error, _AUDIT)]
    try:
        output = run([_DPKG, "--verify-format=rpm", "--verify"], timeout=900, limit=_LIMIT)
        rows.extend(_differences(output))
    except (OSError, ValueError) as error:
        rows.append(_failure("verify", "Package file comparison", error, _REVIEW))
    rows.append(_finding(
        "scope", "info", "Local evidence only",
        "dpkg checks recorded files where metadata and access allow. "
        "Its local records can change. Authenticity and full coverage remain unverified.",
        "For suspected compromise, preserve evidence and use a trusted external environment."))
    return rows
