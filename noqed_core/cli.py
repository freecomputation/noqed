"""Command dispatch. The monitor never calls a state-changing operation."""
import argparse
import os
import sys
import time

from . import __version__, guard, integrity, output, persist, shield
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
        ("setup", "preview or activate automatic defense at boot"),
        ("status", "check the installation, watchdog and schedules"),
        ("update", "install an updated local build and preserve the last version"),
        ("rollback", "restore the previous installed application"),
        ("disable", "stop automatic defense and release managed policy"),
        ("dashboard", "open the live, read-only console"),
        ("scan", "inspect this host once"),
        ("plan", "prioritize the next steps for this machine"),
        ("verify", "compare installed dpkg files on demand (disk intensive)"),
        ("privilege", "manage a separate reference for privileged executables"),
        ("boot", "compare local kernel, initramfs and GRUB startup files"),
        ("init", "save a private baseline on a known-good host"),
        ("watch", "stream observations, then changes only"),
        ("harden", "preview or apply the runtime kernel profile"),
        ("undo", "preview or restore this boot's saved kernel values"),
        ("persist", "preview the optional kernel boot profile"),
        ("shield", "preview a temporary inbound TCP/UDP filter"),
    ):
        cmd = commands.add_parser(name, help=help_text, description=help_text.capitalize())
        if name in ("watch", "dashboard"):
            cmd.add_argument("--interval", type=seconds, default=60, metavar="SECONDS",
                             help="time between checks (10-3600, default 60)")
        if name in ("scan", "watch"):
            cmd.add_argument("--brief", action="store_true", help="show only items needing attention")
        if name == "watch":
            cmd.add_argument("--notify", action="store_true", help="alert this user's desktop on high findings")
            cmd.add_argument("--summary", action="store_true",
                             help="omit evidence and advice from event logs")
        if name not in ("dashboard", "shield", "privilege", "boot"):
            cmd.add_argument("--json", action="store_true", help="machine-readable output")
        if name == "init":
            cmd.add_argument("--replace", action="store_true",
                             help="replace the reference after verifying all changes")
        if name in ("scan", "verify"):
            cmd.add_argument("--strict", action="store_true",
                             help="exit 1 on high, review or unknown findings")
        if name in ("setup", "update", "disable", "rollback"):
            cmd.add_argument("--apply", action="store_true", help="perform the action (root)")
        if name == "setup":
            cmd.add_argument("--firewall", action="store_true",
                             help="guard new incoming TCP and UDP connections across reboots")
        if name in ("harden", "undo"):
            cmd.add_argument("--apply", action="store_true", help="write verified changes (root only)")
        if name in ("privilege", "boot"):
            sub = cmd.add_subparsers(dest="operation", required=True)
            save = sub.add_parser("init", help="save file metadata and hashes")
            save.add_argument("--replace", action="store_true", help="replace after independent review")
            check = sub.add_parser("check", help="compare with this account's reference")
            check.add_argument("--strict", action="store_true", help="exit 1 on unresolved findings")
            for action in (save, check):
                action.add_argument("--json", action="store_true")
        if name == "persist":
            mode = cmd.add_mutually_exclusive_group()
            mode.add_argument("--apply", action="store_true", help="install the boot profile (root)")
            mode.add_argument("--remove", action="store_true", help="remove an intact profile (root)")
        if name == "shield":
            mode = cmd.add_mutually_exclusive_group()
            mode.add_argument("--apply", action="store_true", help="enable for 15 minutes (local root)")
            mode.add_argument("--release", action="store_true", help="remove the dedicated table (root)")
    # Separate systemd entry points. Never invoked by an interactive default.
    agent = commands.add_parser("agent")
    agent.add_argument("--firewall", action="store_true")
    commands.add_parser("prepare-home")
    scheduled = commands.add_parser("maintenance")
    scheduled.add_argument("task", choices=("privilege", "packages"))
    return app


def interactive():
    return sys.stdin.isatty() and sys.stdout.isatty() and os.getenv("TERM") not in (None, "", "dumb")


def execute(args):
    command = args.command or ("dashboard" if interactive() else "scan")
    if command == "agent":
        from .daemon import serve
        return serve(firewall=args.firewall)
    if command == "prepare-home":
        from .deploy import prepare_reference
        if os.geteuid() == 0:
            raise ValueError("Home enrollment needs an unprivileged account")
        prepare_reference()
        return 0
    if command == "maintenance":
        from . import boot, packages, privilege
        start = time.monotonic()
        if args.task == "packages":
            rows = packages.verify()
        else:
            # Both daily inventories share the installed low-priority AC timer.
            state = state_path()
            rows = privilege.check(state) + boot.check(state)
        result = report(rows, start)
        output.emit(None, result, False, False, True)
        if result.counts["high"]:
            return 1
        return 3 if result.counts["review"] or result.counts["unknown"] else 0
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
        from .alerts import Desktop
        desktop = Desktop() if args.notify else None
        with Activity() as activity:
            monitor = Monitor(activity)
            previous = None
            while True:
                current = monitor.collect()
                output.emit(previous, current, args.json, args.brief, args.summary)
                if desktop:
                    desktop.update(previous, current)
                previous = current
                # Bound refreshes when package installs or rapid writes flood the queue.
                time.sleep(3)
                if activity.ready(args.interval - 3):
                    time.sleep(0.2)
    start = time.monotonic()
    if command == "scan":
        result = Monitor().collect()
    else:
        if command in ("setup", "status", "disable", "update", "rollback"):
            from . import deploy
            if command == "status":
                rows = deploy.status()
            elif not args.apply:
                rows = deploy.preview(command, getattr(args, "firewall", False))
            elif command == "setup":
                rows = deploy.setup(args.firewall)
            elif command == "disable":
                rows = deploy.disable()
            else:
                rows = deploy.update(rollback=command == "rollback")
        elif command == "plan":
            from .triage import prioritize
            rows = prioritize(Monitor().collect().findings)
        elif command == "verify":
            from .packages import verify
            if not args.json and sys.stderr.isatty():
                print("Checking local packages. This may take up to 16 minutes.", file=sys.stderr)
            rows = verify()
        elif command in ("privilege", "boot"):
            from . import boot, privilege
            inventory = boot if command == "boot" else privilege
            if args.operation == "init":
                rows = inventory.create(state_path(), replace=args.replace)
            else:
                rows = inventory.check(state_path())
        elif command == "persist":
            if args.apply:
                rows = persist.install()
            elif args.remove:
                rows = persist.remove()
            else:
                rows = persist.preview()
        elif command == "init":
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
    if command in ("setup", "status", "disable", "update", "rollback"):
        return int(bool(result.counts["high"] or
                        (command == "status" and (result.counts["unknown"] or result.counts["review"]))))
    if getattr(args, "strict", False):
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
