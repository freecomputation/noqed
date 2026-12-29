"""Command dispatch. The monitor never calls a state-changing operation."""
import argparse
import os
import sys
import time

from . import __version__, guard, integrity, output, shield
from .engine import Monitor, report, state_path


class Parser(argparse.ArgumentParser):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, allow_abbrev=False, **kwargs)


def seconds(value):
    value = int(value)
    if not 10 <= value <= 3600:
        raise argparse.ArgumentTypeError("Choose an interval from 10 to 3600 seconds")
    return value


def parser():
    app = Parser(prog="noqed", description="Noqed | Local Linux defense console",
                 epilog="With no command, open the console on a terminal or print one scan in a pipe.")
    app.add_argument("--version", action="version", version="Noqed " + __version__)
    commands = app.add_subparsers(dest="command", metavar="command")
    for name, help_text in (
        ("dashboard", "open the live, read-only console"),
        ("scan", "inspect this host once"),
        ("init", "save a private baseline on a known-good host"),
        ("watch", "stream observations, then changes only"),
        ("harden", "preview or apply the runtime kernel profile"),
        ("undo", "preview or restore this boot's saved kernel values"),
        ("shield", "preview a temporary inbound TCP/UDP filter"),
    ):
        cmd = commands.add_parser(name, help=help_text, description=help_text.capitalize())
        if name in ("watch", "dashboard"):
            cmd.add_argument("--interval", type=seconds, default=60, metavar="SECONDS",
                             help="time between checks (10-3600, default 60)")
        if name in ("scan", "watch"):
            cmd.add_argument("--brief", action="store_true", help="show only items needing attention")
        if name == "watch":
            cmd.add_argument("--summary", action="store_true",
                             help="omit evidence and advice from event logs")
        if name in ("scan", "init", "watch", "harden", "undo"):
            cmd.add_argument("--json", action="store_true", help="machine-readable output")
        if name == "init":
            cmd.add_argument("--replace", action="store_true",
                             help="replace the reference after verifying all changes")
        if name == "scan":
            cmd.add_argument("--strict", action="store_true",
                             help="exit 1 on high, review or unknown findings")
        if name in ("harden", "undo"):
            cmd.add_argument("--apply", action="store_true", help="write verified changes (root only)")
        if name == "shield":
            mode = cmd.add_mutually_exclusive_group()
            mode.add_argument("--apply", action="store_true", help="enable for 15 minutes (local root)")
            mode.add_argument("--release", action="store_true", help="remove the dedicated table (root)")
    return app


def interactive():
    return sys.stdin.isatty() and sys.stdout.isatty() and os.getenv("TERM") not in (None, "", "dumb")


def execute(args):
    command = args.command or ("dashboard" if interactive() else "scan")
    if command == "dashboard":
        if not interactive():
            raise ValueError("A live terminal is required. Try noqed scan")
        try:
            import curses
            from .console import run
        except ImportError:
            raise ValueError("Python curses unavailable. Use noqed scan or noqed watch") from None
        try:
            curses.wrapper(run, getattr(args, "interval", 60))
        except curses.error as error:
            raise ValueError(f"Terminal setup failed ({error}). Try noqed scan") from error
        return 0
    if command == "watch":
        from .activity import Activity
        with Activity() as activity:
            monitor = Monitor(activity)
            previous = None
            while True:
                current = monitor.collect()
                output.emit(previous, current, args.json, args.brief, args.summary)
                previous = current
                # Bound refreshes when package installs or rapid writes flood the queue.
                time.sleep(3)
                if activity.ready(args.interval - 3):
                    time.sleep(0.2)
    start = time.monotonic()
    if command == "scan":
        result = Monitor().collect()
    else:
        if command == "init":
            rows = integrity.create(state_path(), replace=args.replace)
        elif command == "harden":
            rows = guard.apply() if args.apply else guard.scan()
        elif command == "undo":
            rows = guard.undo() if args.apply else guard.preview_undo()
        elif command == "shield":
            rows = (shield.change(release=args.release) if args.apply or args.release
                    else shield.preview())
        else:
            raise ValueError("Unknown command")
        result = report(rows, start)
    output.display(result, getattr(args, "json", False), getattr(args, "brief", False))
    if command == "scan" and getattr(args, "strict", False):
        return int(any(result.counts[k] for k in ("high", "review", "unknown")))
    return 0


def main(argv=None):
    if sys.platform != "linux" or sys.version_info < (3, 8):
        print("Noqed requires Linux and Python 3.8 or later.", file=sys.stderr)
        return 2
    try:
        return execute(parser().parse_args(argv))
    except KeyboardInterrupt:
        return 130
    except BrokenPipeError:
        return 0
    except (ValueError, OSError, EOFError) as error:
        print("noqed: " + output.safe(str(error) or "cancelled"), file=sys.stderr)
        return 2
