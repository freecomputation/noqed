"""Optional, rate-limited local desktop notification. No host evidence in the message."""
import os
import subprocess
import sys
import time

from .engine import changes


class Desktop:
    def __init__(self):
        if os.geteuid() == 0:
            raise ValueError("Desktop notifications are for a regular user session only")
        self.earliest = 0
        self.pending = False
        self.warned = False

    def update(self, previous, current):
        now = time.monotonic()
        if not current.counts["high"]:
            self.pending = False
            return
        if any(row.level == "high" and event != "no-longer-reported"
               for event, row in changes(previous, current)):
            self.pending = True
        if not self.pending or now < self.earliest:
            return
        self.earliest = now + 300
        uid = os.geteuid()
        try:
            subprocess.run(
                ["/usr/bin/notify-send", "--app-name=security-guardian", "--urgency=critical",
                 "security-guardian needs your attention", "Review high-priority findings in the local console."],
                cwd="/", stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, check=True, timeout=3,
                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C",
                     "XDG_RUNTIME_DIR": f"/run/user/{uid}",
                     "DBUS_SESSION_BUS_ADDRESS": f"unix:path=/run/user/{uid}/bus"})
        except (OSError, subprocess.SubprocessError):
            if not self.warned:
                print("security-guardian: desktop alerts unavailable. Monitoring continues.", file=sys.stderr)
            self.warned = True
            return
        self.pending = self.warned = False
