# Continuous kernel protection

The coordinator checks the running kernel at activation, on service startup
and about once per minute. This is periodic repair. A changed value can
remain in effect between passes. Installing the optional inbound firewall
is a separate decision.

## What changes

| Kernel setting | Coordinator policy |
| --- | --- |
| `kernel.randomize_va_space` | Raise to 2 for address randomization, including the heap, in newly started programs. |
| `fs.protected_hardlinks`, `fs.protected_symlinks` | Raise to 1 to restrict cross-user link handling. |
| `fs.protected_regular`, `fs.protected_fifos` | Raise 0 to 1 for create-mode opens in world-writable sticky directories. Keep 2 where configured. |
| `kernel.dmesg_restrict` | Raise to 1. Reading the kernel log buffer can then require `CAP_SYSLOG`. |
| `kernel.kptr_restrict` | Raise 0 to 1 to limit kernel pointer output via `%pK`. Keep 2 where configured. |
| `net.ipv4.tcp_syncookies` | Raise 0 to 1 for fallback when a TCP SYN backlog overflows. Preserve an existing 2. |
| `net.ipv4.conf.all.accept_source_route` | Set to 0. Linux also requires this global gate to accept source-routed IPv4 packets on an interface. |
| `net.ipv4.conf.*.accept_redirects`, `net.ipv4.conf.*.send_redirects` | Set both to 0 for `all`, `default` and individually identified interfaces. |

The coordinator reads Yama's `kernel.yama.ptrace_scope` and flags 0 for
review. It leaves debugger permissions unchanged. Raising this control to
1 can break attachment to an existing process outside the debugger's
descendants, and changing it requires `CAP_SYS_PTRACE`. The profile leaves
IP forwarding, IPv6 router advertisements, DNS, BPF and user namespaces alone.

The networking settings assume a desktop with ordinary gateway routes.
Review before enabling on a router, a network using ICMP redirects for
path selection, or a lab deliberately testing source routing. The
coordinator checks its own network namespace. On Linux, setting only
`all` can leave redirects enabled on individual interfaces. New interfaces
inherit defaults and are checked again on the next pass. The kernel may
propagate a changed default to devices that still inherit that value.
Unusual interface names or more than 32 interfaces can leave device checks
incomplete. security-guardian reports the coverage gap.

## Operation and failure handling

A missing control or unsupported value is **unknown**. An unsuccessful
repair is **high**. Other controls continue independently. Repeated drift
can indicate a competing configuration manager. Coordinate policies
instead of relying on the two writers to take turns.

The kernel can require `CAP_SYS_ADMIN` to change the log and pointer
controls. The installer makes an initial pass as root. The regular
coordinator has a narrower capability set and reports a repair failure
if it lacks permission. For repeated failures after reboot, review
the system's startup settings. Keep the service's limited privileges.

security-guardian holds a lock on the root-only directory `/run/security-guardian-enforce`. The
record in `undo.json` contains the current boot ID, control names, previous
values, targets and verification state. Device entries include their
interface index. security-guardian records each attempted repair before writing and
confirms it only after reading back the target. An unsafe or malformed
journal blocks the kernel pass. An interrupted, unverified write grants
no permission to reverse the change.

## Disable or update

Service restarts preserve the current boot's record. Preview deactivation
with `./security-guardian disable`, then run `sudo ./security-guardian disable --apply` if you want
to stop active protection and restore eligible settings. Restoration can
lower protection.

* security-guardian restores a verified change only when the current value still matches
  its target. If a later pass observes a weaker value and corrects it again,
  the value just before that correction becomes the new restore point.
* A stronger setting supersedes the earlier change. Removed interfaces and
  replacements with another index do not inherit a restoration record.
  security-guardian does not invent per-device restore points for inherited defaults.
* An independent write of the exact same target is indistinguishable. Linux
  exposes separate reads and writes, so avoid concurrent policy edits. If a
  restoration fails, inspect the live control and retry deactivation in the
  same boot. Failed entries remain available for retry.
* A reboot starts a new kernel session. The independent [one-shot and
  boot profiles](kernel.md) have separate lifecycles. Deactivation leaves
  their records and files in place. Running one-shot undo during active
  enforcement can trigger another correction.

## Kernel references

* [Filesystem controls](https://docs.kernel.org/admin-guide/sysctl/fs.html)
* [Address randomization, log access and pointer output](https://docs.kernel.org/admin-guide/sysctl/kernel.html)
* [Linux log and pointer write permissions](https://sources.debian.org/src/linux/6.1.4-1/kernel/printk/sysctl.c/)
* [IPv4 networking controls](https://docs.kernel.org/networking/ip-sysctl.html)
* [Yama tracing policy](https://docs.kernel.org/admin-guide/LSM/Yama.html)
