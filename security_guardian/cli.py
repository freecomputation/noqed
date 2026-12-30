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
    app = Parser(prog="security-guardian", description="security-guardian | Local Linux defense console",
                 epilog="With no command, open the console on a terminal or print one scan in a pipe.")
    app.add_argument("--version", action="version", version="security-guardian " + __version__)
    commands = app.add_subparsers(dest="command", metavar="command")
    for name, help_text in (
        ("setup", "preview or activate automatic defense at boot"),
        ("enroll", "preview enrollment of missing startup and USB references"),
        ("apps", "check desktop application confinement indicators"),
        ("confine", "preview or launch a noninteractive command in isolation"),
        ("usb-guard", "preview a 15-minute hold on new USB connections"),
        ("persistence", "check selected system and desktop startup paths"),
        ("devices", "compare authorized USB device functions"),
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
        if name not in ("dashboard", "shield", "privilege", "boot", "persistence", "devices", "confine"):
            cmd.add_argument("--json", action="store_true", help="machine-readable output")
        if name == "init":
            cmd.add_argument("--replace", action="store_true",
                             help="replace the reference after verifying all changes")
        if name in ("scan", "verify"):
            cmd.add_argument("--strict", action="store_true",
                             help="exit 1 on high, review or unknown findings")
        if name in ("setup", "enroll", "update", "disable", "rollback"):
            cmd.add_argument("--apply", action="store_true", help="perform the action (root)")
        if name == "setup":
            cmd.add_argument("--firewall", action="store_true",
                             help="guard new incoming TCP and UDP connections across reboots")
        if name in ("harden", "undo"):
            cmd.add_argument("--apply", action="store_true", help="write verified changes (root only)")
        if name in ("privilege", "boot", "persistence", "devices"):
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
        if name == "confine":
            cmd.add_argument("--apply", action="store_true", help="launch the confined program")
            cmd.add_argument("--network", action="store_true", help="permit IP networking")
            cmd.add_argument("--input", metavar="FILE", help="copy one regular file into /input")
            cmd.add_argument("program", nargs=argparse.REMAINDER, help="-- /usr/bin/program [arguments]")
        if name == "usb-guard":
            mode = cmd.add_mutually_exclusive_group()
            mode.add_argument("--apply", action="store_true", help="block new USB admissions temporarily")
            mode.add_argument("--release", action="store_true", help="release the hold early")
        if name == "shield":
            mode = cmd.add_mutually_exclusive_group()
            mode.add_argument("--apply", action="store_true", help="enable for 15 minutes (local root)")
            mode.add_argument("--release", action="store_true", help="remove the dedicated table (root)")
    # Separate systemd entry points. Never invoked by an interactive default.
    agent = commands.add_parser("agent")
    agent.add_argument("--firewall", action="store_true")
    commands.add_parser("prepare-home")
    commands.add_parser("prepare-extra")
    commands.add_parser("usb-expire").add_argument("token")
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
    if command in ("prepare-home", "prepare-extra"):
        from .deploy import prepare_reference, prepare_extra
        if os.geteuid() == 0:
            raise ValueError("Home enrollment needs an unprivileged account")
        if command == "prepare-home":
            prepare_reference()
        prepare_extra()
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
            raise ValueError("A live terminal is required. Try security-guardian scan")
        try:
            import curses
            from .console import run
        except ImportError:
            raise ValueError("Python curses unavailable. Use security-guardian scan or security-guardian watch") from None
        try:
            curses.wrapper(run, getattr(args, "interval", 60))
        except curses.error as error:
            raise ValueError(f"Terminal setup failed ({error}). Try security-guardian scan") from error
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
    if command == "confine":
        from . import confine
        if len(args.program) < 2 or args.program[0] != "--":
            raise ValueError("Expected -- followed by an absolute program path and arguments")
        operation = confine.launch if args.apply else confine.preview
        response = operation(args.program[1:], network=args.network, input_file=args.input)
        if args.apply:
            return response
        result = report(response, start)
    elif command == "scan":
        result = Monitor().collect()
    else:
        if command == "apps":
            from . import apps, confine
            rows = confine.scan() + apps.scan()
        elif command in ("usb-guard", "usb-expire"):
            from . import usb_guard
            if command == "usb-expire":
                rows = usb_guard.release(args.token)
            elif args.release:
                rows = usb_guard.release()
            else:
                rows = usb_guard.apply() if args.apply else usb_guard.preview()
        elif command in ("setup", "enroll", "status", "disable", "update", "rollback"):
            from . import deploy
            if command == "status":
                rows = deploy.status()
            elif not args.apply:
                rows = deploy.preview(command, getattr(args, "firewall", False))
            elif command == "setup":
                rows = deploy.setup(args.firewall)
            elif command == "enroll":
                rows = deploy.enroll()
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
        elif command in ("privilege", "boot", "persistence", "devices"):
            from . import boot, peripherals, persistence, privilege
            inventory = {"boot": boot, "privilege": privilege, "persistence": persistence,
                         "devices": peripherals}[command]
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
    if command in ("setup", "status", "disable", "update", "rollback", "enroll", "usb-guard", "usb-expire"):
        return int(bool(result.counts["high"] or
                        (command == "status" and (result.counts["unknown"] or result.counts["review"]))))
    if getattr(args, "strict", False):
        return int(any(result.counts[k] for k in ("high", "review", "unknown")))
    return 0


def main(argv=None):
    if sys.platform != "linux" or sys.version_info < (3, 8):
        print("security-guardian requires Linux and Python 3.8 or later.", file=sys.stderr)
        return 2
    try:
        return execute(parser().parse_args(argv))
    except KeyboardInterrupt:
        return 130
    except BrokenPipeError:
        return 0
    except (ValueError, OSError, EOFError) as error:
        print("security-guardian: " + output.safe(str(error) or "cancelled"), file=sys.stderr)
        return 2
