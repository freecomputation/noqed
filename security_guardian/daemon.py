"""System service. All supervision, monitoring and repair use the same main loop."""
import os
import signal
import socket
import time
from contextlib import ExitStack, suppress

from . import output
from .activity import Activity
from .engine import LEVELS, Monitor, report
from .model import Finding

_PERIOD = 60.0
_COOLDOWN = 3.0
_MAX_WAIT = 2.0  # Bound SIGTERM latency even when poll() restarts after a signal.


def _address(value):
    raw = os.fsencode(value)
    if not 1 < len(raw) <= 107 or any(c < 32 or c == 127 for c in raw):
        raise ValueError("The agent needs a local systemd notification socket")
    if raw.startswith(b"@"):
        return b"\0" + raw[1:]  # Linux abstract UNIX address
    if not raw.startswith(b"/") or any(p in (b"", b".", b"..") for p in raw.split(b"/")[1:]):
        raise ValueError("Expected an absolute UNIX notification socket path")
    return raw


def _heartbeat():
    pid = os.getenv("WATCHDOG_PID")
    if pid is not None and pid != str(os.getpid()):
        return float("inf")  # Watchdog settings inherited from a different service.
    usec = os.getenv("WATCHDOG_USEC", "120000000")
    if not usec.isascii() or not usec.isdecimal() or len(usec) > 20 or int(usec) == 0:
        raise ValueError("Invalid systemd watchdog interval")
    return min(30.0, int(usec) / 3000000)


def _send(channel, message):
    payload = message.encode("ascii")
    if channel.send(payload) != len(payload):
        raise OSError("Incomplete systemd notification")


def _kernel():
    from . import enforce
    return enforce.reconcile()


def _firewall():
    from . import firewall
    return firewall.reconcile()


def _failed(name, group):
    return Finding("agent." + name, group, "high", name.capitalize() + " pass failed",
                   "This pass failed. Previous observations may be stale.",
                   "Check the service and review the machine locally.")


def _collect(name, group, probe, previous):
    """Keep the last observations on failure. Lost visibility is not recovery."""
    try:
        rows = list(probe())
        if ((name == "monitor" and not rows) or
                not all(isinstance(row, Finding) and row.level in LEVELS for row in rows)):
            raise ValueError("Invalid collector result")
        return rows, True
    except Exception:
        # Independent collectors must survive one another's unexpected errors.
        # Exception text can contain system data and does not belong in the journal.
        failure = _failed(name, group)
        return [r for r in previous if r.code != failure.code] + [failure], False


def _status(current, ready, logged):
    counts = current.counts
    # No host strings enter this newline-delimited supervision protocol.
    issues = {r.code for r in current.findings if r.level in ("high", "unknown")}
    reasons = []
    if "agent.kernel" in issues or any(k.startswith("enforce.") for k in issues):
        reasons.append("Kernel controls unconfirmed")
    if issues.intersection(("agent.firewall", "firewall.input")):
        reasons.append("Firewall unconfirmed")
    if "agent.monitor" in issues:
        reasons.append("Monitor failed")
    if "agent.activity" in issues:
        reasons.append("Directory events unavailable")
    if not logged:
        reasons.append("Journal output failed")
    state = "Monitoring"
    if not ready:
        state = "Starting with incomplete monitoring"
    elif counts["high"] or counts["unknown"] or reasons:
        state = "Degraded"
    return (f"STATUS={state} | {counts['high']} high, {counts['review']} review, "
            f"{counts['unknown']} unknown" + "".join(" | " + r for r in reasons))


def _suspend_offset(now):
    # Linux BOOTTIME includes suspend. The monotonic clock used for watchdog
    # deadlines and cooldowns excludes it. Neither follows wall-clock edits.
    try:
        return time.clock_gettime(time.CLOCK_BOOTTIME) - now
    except (AttributeError, OSError, ValueError):
        return None


def _run(channel, stopping, activity, firewall, heartbeat):
    monitor = Monitor(activity, check_service=False, installed=True)
    offset = None
    kernel, rules, observations = [], [], []
    previous = None
    ready = False
    repair_at = scan_at = events_after = 0.0
    ping_at = float("inf")
    while not stopping():
        now = time.monotonic()
        measured = _suspend_offset(now)
        if measured is not None:
            if offset is not None and measured - offset >= 1.0:
                # Reconcile promptly when a laptop moves networks during sleep.
                repair_at = now
            offset = measured
        if now >= repair_at:
            kernel, _ = _collect("kernel", "Kernel", _kernel, kernel)
            if firewall and not stopping():
                rules, _ = _collect("firewall", "Network", _firewall, rules)
            # Event-driven scans never delay this independent policy deadline.
            repair_at = now + _PERIOD
            scan_at = now
        if now >= scan_at and not stopping():
            observations, succeeded = _collect(
                "monitor", "System", lambda: monitor.collect().findings, observations)
            rows = kernel + rules + observations
            if activity is None:
                rows.append(_failed("activity", "Integrity"))
            current = report(rows, now)
            logged = True
            try:
                output.emit(previous, current, machine_json=False, brief=True, summary=True)
                previous = current
            except OSError:
                logged = False
            if stopping():
                break
            prefix = ""
            end = time.monotonic()
            if succeeded and not ready:
                ready = True
                prefix = "READY=1\n"
                ping_at = end + heartbeat
            _send(channel, prefix + _status(current, ready, logged))
            events_after = end + _COOLDOWN
            scan_at = repair_at if succeeded else min(repair_at, end + 5.0)

        now = time.monotonic()
        if now >= ping_at:
            # A stuck pass must stop pings so the service manager can intervene.
            _send(channel, "WATCHDOG=1")
            ping_at = now + heartbeat
        wait = min(_MAX_WAIT, repair_at - now, scan_at - now, ping_at - now)
        if wait <= 0 or stopping():
            continue
        if activity is None or now < events_after or wait < 0.002:
            time.sleep(min(wait, events_after - now) if now < events_after else wait)
            continue
        try:
            if activity.ready(wait):
                scan_at = min(scan_at, time.monotonic() + 0.2)
                events_after = scan_at
        except Exception:
            # Continue periodic checks if the event source becomes unusable.
            activity = monitor.activity = None
            scan_at = 0.0


def serve(*, firewall=False):
    """Run as the main process of the system unit. Stopping preserves policy."""
    if os.geteuid() != 0:
        raise ValueError("The system agent requires root")
    address = _address(os.getenv("NOTIFY_SOCKET", ""))
    heartbeat = _heartbeat()
    stopped = False

    def terminate(signum, frame):
        nonlocal stopped
        stopped = True

    original = signal.signal(signal.SIGTERM, terminate)
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as channel, ExitStack() as stack:
            channel.settimeout(1.0)
            channel.connect(address)
            _send(channel, "STATUS=Starting security-guardian")
            try:
                activity = stack.enter_context(Activity())
            except Exception:
                activity = None
            _run(channel, lambda: stopped, activity, firewall, heartbeat)
            with suppress(OSError):
                _send(channel, "STOPPING=1\nSTATUS=Stopping security-guardian")
    finally:
        signal.signal(signal.SIGTERM, original)
    return 0
