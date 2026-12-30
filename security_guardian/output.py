"""Consistent private terminal output, pipe-friendly text and versioned JSON."""
import json
import os
import sys
import textwrap
from dataclasses import asdict
from shutil import get_terminal_size

from .engine import LEVELS, changes

COLORS = dict(high=91, review=93, unknown=95, ok=92, info=96)


def safe(value):
    # One printable ASCII cell per character in curses, including hostile filenames.
    return "".join(c if " " <= c <= "~" else "?" for c in str(value))


def colorize(value, color):
    if sys.stdout.isatty() and "NO_COLOR" not in os.environ and os.getenv("TERM") != "dumb":
        return f"\033[1;{color}m{value}\033[0m"
    return value


def display(report, machine_json=False, brief=False):
    if machine_json:
        data = report.json()
        if brief:
            data["findings"] = [r for r in data["findings"] if r["level"] not in ("ok", "info")]
        print(json.dumps(data, ensure_ascii=True, sort_keys=True))
        return
    counts = report.counts
    width = max(32, min(100, get_terminal_size().columns))
    print(colorize("security-guardian", 96), " / ", report.scope.upper(), " / ", report.timestamp)
    print("   ".join(colorize(f"{counts[k]} {k.upper()}", COLORS[k]) for k in LEVELS))
    for row in report.findings:
        if brief and row.level in ("ok", "info"):
            continue
        label = colorize(row.level.upper().ljust(7), COLORS[row.level])
        print(f"\n{label}  {safe(row.title)}  [{safe(row.code)}]")
        for key, value in (("Seen", row.evidence), ("Next", row.advice)):
            if value:
                print(textwrap.fill(safe(value), width, initial_indent=f"  {key}   ",
                                    subsequent_indent="         "))


def emit(previous, current, machine_json, brief, summary=False):
    for kind, row in changes(previous, current):
        if brief and row.level in ("ok", "info"):
            if not previous or not any(r.code == row.code and r.level not in ("ok", "info")
                                       for r in previous.findings):
                continue
        fields = asdict(row)
        if summary:
            fields.pop("evidence")
            fields.pop("advice")
        if machine_json:
            print(json.dumps({"schema": 1, "at": current.timestamp, "scope": current.scope,
                              "event": kind, "finding": fields}, ensure_ascii=True), flush=True)
        else:
            print(current.timestamp, kind, row.level.upper(), row.code, safe(row.title),
                  "" if summary else "- " + safe(row.evidence), flush=True)
