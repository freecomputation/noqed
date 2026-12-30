# Inside the system agent

The system unit `security-guardian.service` runs the installed copy of security-guardian as root. Its
`agent` command is a systemd entry point. Use the installer to configure the
service. To see the current state and recent changes, run

```sh
systemctl status security-guardian.service --no-pager
journalctl -b -u security-guardian.service --no-pager -n 60
```

**Check the status line even when the unit is active.** It counts high,
review and unknown findings. A degraded status indicates a high finding,
incomplete coverage or an agent error. The line specifically calls out
unconfirmed kernel or firewall controls. A service can be ready while a
protection still needs attention.

## Startup and operation

The agent connects to systemd's local notification socket before attempting a
repair. The initial pass checks the kernel policy and, if configured, the
[workstation firewall](firewall.md). It then collects a host report and signals
readiness. A failed report delays readiness and retries after five seconds.
A failed repair produces a finding while the other work continues.

The root monitor checks the root account's files. Use the separate account
monitor for the desktop user's startup files. A missing or incomplete reference
remains visible. The agent never automatically approves differences.

The policy deadline recurs every 60 seconds. Where Linux exposes
[the suspend-aware boot clock](https://man7.org/linux/man-pages/man3/clock_gettime.3.html),
the agent compares it with the monotonic clock. A gap of at least one second
advances the next policy check to the first loop pass after resume. An idle
loop waits at most two seconds at a time. security-guardian cannot run while suspended
or guarantee that it resumes before the network comes up.

Both running monitors check the installed application, previous copy and
unit files against the locally recorded digests and expected definitions.
The desktop monitor also checks loaded system unit paths, overrides and
pending service manager reloads. Local metadata can be rewritten by a
privileged attacker. A software upgrade can briefly interrupt verification.

Directory activity can trigger
additional observations between deadlines, with a three-second cooldown. If
events are unavailable, periodic checks continue. Long-running work can delay
a deadline. Boot file and privileged executable checks share a daily timer. Package
verification runs weekly. Both jobs stay outside this loop.

## Supervision and recovery

The main loop signals the 120-second systemd watchdog every 30 seconds under
normal conditions. If work stalls, these notifications stop. Systemd handles
timeouts and restarts subject to its service start limits. A watchdog checks
responsiveness. It cannot verify that all findings have been resolved.

The journal receives changes and recovery summaries without evidence or advice.
Open security-guardian locally for details. `no-longer-reported` means only that an earlier
finding disappeared. A failed collector can leave old observations in place
until its next successful pass. Review persistent failures, denied access and
unexpected changes against trusted configuration.

On a normal stop, the agent finishes any operation in progress and exits without
reversing policy. Stopping the unit ends active repair. It leaves the current
kernel values and firewall table in place. Use the explicit removal procedure
to release managed settings.

For protocol details, see [sd_notify(3)](https://man7.org/linux/man-pages/man3/sd_notify.3.html)
and [systemd.service(5)](https://man7.org/linux/man-pages/man5/systemd.service.5.html).
