"""Session state, cross-checks and stable machine-readable observations."""
import os
import pwd
import time
from collections import Counter
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import List

from . import apps, confine, guard, host, integrity, peripherals, persist, persistence, platform_info, sensors
from .model import Finding

LEVELS = ("high", "review", "unknown", "ok", "info")
DRIFT = {prefix + "." + change for prefix in ("integrity", "persistence")
         for change in ("added", "removed", "changed")}
EXPOSURE_WINDOW = 300


def state_path():
    uid = os.geteuid()
    if uid == 0:
        return Path("/var/lib/security-guardian")
    try:
        home = Path(pwd.getpwuid(uid).pw_dir)
    except KeyError:
        raise ValueError("Cannot locate this user's home directory") from None
    if not home.is_absolute() or home == Path("/"):
        raise ValueError("A home directory is required for a user baseline")
    return home / ".local/state/security-guardian"


def _line(path):
    try:
        with open(path, "rb") as stream:
            return stream.readline(160).decode("utf-8", "replace").strip()
    except OSError:
        return ""


def machine():
    return platform_info.machine()


def power():
    for bat in ("BAT0", "BAT1"):
        prefix = "/sys/class/power_supply/" + bat
        value = _line(prefix + "/capacity")
        if value.isascii() and value.isdigit() and 0 <= int(value) <= 100:
            status = _line(prefix + "/status")
            return "BAT " + value + "%" + (" +" if status == "Charging" else "")
    return ""


@dataclass
class Report:
    timestamp: str
    duration_ms: int
    scope: str
    findings: List[Finding]

    @property
    def counts(self):
        return Counter(row.level for row in self.findings)

    def json(self):
        return {"schema": 1, **asdict(self), "counts": dict(self.counts)}


def report(rows, start):
    return Report(datetime.now(timezone.utc).isoformat(timespec="seconds"),
                  round((time.monotonic() - start) * 1000),
                  "root" if os.geteuid() == 0 else "user",
                  sorted(rows, key=lambda f: LEVELS.index(f.level)))


def _elapsed():
    """Include laptop suspend time when aging observations on Linux."""
    try:
        return time.clock_gettime(time.CLOCK_BOOTTIME)
    except (AttributeError, OSError, ValueError):
        return time.monotonic()


def correlate(rows, recent_exposure=False):
    """Require corroboration, while leaving the individual evidence visible."""
    alerts = {r.code for r in rows if r.level in ("high", "review")}
    signals = []
    if recent_exposure and any(r.level == "high" and r.code in DRIFT for r in rows):
        signals.append(Finding("signal.exposure", "Network", "high",
                        "New TCP listener and sensitive file changes",
                        "A non-loopback TCP listener and high-priority file changes were first "
                        "observed in the last five minutes. They may be unrelated.",
                        "Check socket owners and changed files against recent installations. "
                        "For unexpected activity, disconnect from untrusted networks and "
                        "preserve local evidence before changing the system."))
    higher_risk = any(r.level == "high" and r.code in DRIFT | {"auth.window"} for r in rows)
    if "auth.window" in alerts and alerts & DRIFT and higher_risk:
        signals.append(Finding("signal.access", "Access", "high", "Sign-in activity and file changes",
                        "Recent sign-in activity coincides with drift from the saved baseline. "
                        "This does not establish that the events are related.",
                        "Validate the sessions and file changes separately. Keep the original "
                        "baseline until both have been explained."))
    return signals


class Monitor:
    """One instance per interactive or scheduled monitoring session."""

    def __init__(self, activity=None, *, check_service=True, installed=False):
        self.installed = installed
        self.check_service = check_service
        self.reference = {}
        self.activity = activity
        self._observed_at = None
        self._first_seen = {}

    def _recent_exposure(self, rows, tables):
        """Time each new observation once. Gaps and first samples only establish context."""
        now = _elapsed()
        if self._observed_at is None or not 0 <= now - self._observed_at <= EXPOSURE_WINDOW:
            self._first_seen.clear()
        self._observed_at = now
        # An incomplete socket table is absent here. Its first complete sample
        # after a gap must not turn an old listener into a new incident.
        current = {name: tables[name] - self.reference[name]
                   for name in ("tcp", "tcp6") if name in tables}
        if not any(r.code in ("integrity.missing", "integrity.invalid",
                              "integrity.unavailable", "probe.integrity", "persistence.invalid",
                              "probe.persistence") for r in rows):
            # High drift is grouped by kind. A change to the displayed list of
            # ordinary files within an existing high finding must not reset its age.
            current["drift"] = {r.code for r in rows if r.level == "high" and r.code in DRIFT}
        seen = {}
        recent = set()
        for source, items in current.items():
            previous = self._first_seen.get(source)
            seen[source] = {item: previous.get(item, now) if previous is not None else None
                            for item in items}
            if any(t is not None and now - t < EXPOSURE_WINDOW for t in seen[source].values()):
                recent.add(source)
        self._first_seen = seen  # Retain only currently visible items, bounded by the sensor.
        return "drift" in recent and bool(recent & {"tcp", "tcp6"})

    def collect(self):
        start = time.monotonic()
        rows = []
        if self.activity is not None:
            rows.extend(self.activity.drain())
        # Once enrolled, loss of the manifest must itself remain visible.
        if self.check_service and not self.installed:
            self.installed = Path("/usr/local/lib/security-guardian/install.json").is_file()
        if self.installed:
            from .deploy import installation, supervision
            rows.extend(installation())
            if self.check_service:
                rows.extend(supervision())
        if os.geteuid() == 0:
            from . import usb_guard
            rows.extend(usb_guard.status())
        rows.extend(platform_info.scan())
        for group, code, probe in (
            ("System", "system", host.scan), ("Kernel", "kernel", guard.scan),
            ("System", "apps", apps.scan), ("System", "confine", confine.scan),
            ("Integrity", "persistence", lambda: persistence.check(state_path())),
            ("System", "devices", lambda: peripherals.check(state_path())),
            ("Integrity", "integrity", lambda: integrity.check(state_path())),
            ("Network", "network", sensors.firewall), ("Access", "access", sensors.auth),
        ):
            try:
                rows.extend(probe())
            except (ValueError, OSError) as error:
                rows.append(Finding("probe." + code, group, "unknown",
                                    group + " check failed", str(error),
                                    "Verify local access and rerun security-guardian scan."))
        rows.extend(persist.status())
        tables = {}
        network, _ = sensors.network(tables=tables)
        rows.extend(network)
        new = set()
        for name, sockets in tables.items():
            # Learn each table only on its first complete observation.
            new.update(sockets - self.reference.setdefault(name, sockets))
        if new:
            rows.append(Finding("net.new", "Network", "review",
                                f"{len(new)} new binding{'s' if len(new) != 1 else ''} this session", sensors.summarize(new),
                                "Inspect sudo ss -lntup. Compare service starts with planned "
                                "changes. UDP ports can change during ordinary use."))
        rows.extend(correlate(rows, self._recent_exposure(rows, tables)))
        return report(rows, start)


def changes(previous, current):
    before = {r.code: r for r in previous.findings} if previous else {}
    now = {r.code: r for r in current.findings}
    for r in current.findings:
        if r != before.get(r.code):
            yield "changed" if r.code in before else "observed", r
    for r in before.values():
        if r.code not in now:
            yield "no-longer-reported", r
