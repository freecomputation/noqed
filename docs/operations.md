# security-guardian operator guide

For protection at boot, use [automatic defense](service.md). The instructions here also cover read-only use and the separate login-only alternative.

## Start with the current account

Run `./security-guardian plan` for priorities or `./security-guardian scan --brief` for individual findings. Open `./security-guardian`, press **f** to focus on uncertain or actionable findings, then press **Enter** for the evidence. The dashboard and `watch` take a sample every 60 seconds by default. The interval accepts 10 through 3600 seconds. Directory events can trigger earlier checks, with a three-second minimum pause between automatic scans. On battery, try `./security-guardian dashboard --interval 120`.

A regular account can monitor its own startup files and visible system settings. Kernel restrictions and filesystem permissions affect coverage. Root checks use root's home directory. To monitor your personal shell startup and SSH settings, keep a user monitor even when you run occasional administrator scans.

### Establish a reference

1. Verify current configuration, trusted logins and package sources independently. Resolve surprising evidence first.
2. Run `./security-guardian init`. It creates a mode 0700 directory and a mode 0600 baseline. It refuses an existing reference by default.
3. Run `./security-guardian scan`. Review the **Integrity** group, including paths that could not be read.
4. After a planned change, verify every difference. Only then use `./security-guardian init --replace`. Keep the previous reference in trusted storage if you need history.

The reference lives at `~/.local/state/security-guardian/baseline.json` for the account recorded in the local account database or `/var/lib/security-guardian/baseline.json` for root. The state path rejects symlink components, untrusted ownership and unsafe directory permissions. If your home uses a symlink, inspect the layout before using a different account. security-guardian deliberately refuses to follow links through the state path.

An unreadable baseline or a file that changed while being examined produces a coverage warning. Permission loss alone does not count as a deleted file. A persistent coverage gap can come from the saved reference itself.

### Install an optional login monitor

If you already enabled the system installation with a desktop account, skip this section. For login-only monitoring, as your normal user, run the following commands. Installation replaces an existing copy at the same two paths.

```sh
make install-user
systemctl --user daemon-reload
systemctl --user enable --now security-guardian.service
journalctl --user -u security-guardian.service -f
```

This installs a self-contained Python application at `~/.local/bin/security-guardian` and a user unit at `~/.config/systemd/user/security-guardian.service`. The unit follows the user manager's lifetime, runs at low CPU and I/O priority and requests a 96 MiB memory limit. The system's cgroup configuration determines whether the limit is enforced. It samples every 90 seconds, responds to watched directory events and sends changes to the user journal with evidence and advice omitted. It never applies a policy. A separate dashboard has its own session history.

The service enables `watch --notify`. If `/usr/bin/notify-send` and the current user's desktop bus are available, a new or changed high finding triggers a generic alert. Alerts are limited to one per five minutes. The message contains no filenames, account information or addresses. A missing notification service leaves journal monitoring running. For terminal-only use, run `./security-guardian watch --brief` directly. Notification support is restricted to unprivileged sessions.

To update, review the new source, repeat `make install-user`, reload the manager and restart the service. To stop monitoring use `systemctl --user disable --now security-guardian.service`. Removing the executable and unit leaves the baseline in place. Do not use a user-writable installation for unattended root execution.

## Read the evidence

- **A new binding** means a local address, protocol, port and UID combination appeared after the first complete observation of that socket table. DHCP and discovery can cause changes. Check `sudo ss -lntup` locally. Listening does not prove outside reachability. A short-lived socket may disappear between samples.
- **A file differs** when its digest, link destination, ownership or mode has changed. Check recent installations, actual file contents and independent copies. A package upgrade can affect many files. If a listed set is shortened, inspect the relevant directories before accepting a new reference.
- **Several signals together** can warrant prompt review. An active new TCP listener and a newly high-priority file change raise a combined alert when both were first observed in the last five minutes. Initial findings, incomplete socket samples and ordinary UDP activity do not qualify. The monitor tracks file changes by category (added, removed, changed). Additional paths in an already high category do not restart the clock. Recent authentication messages plus drift raise one when either signal is already high. These events can be unrelated. If compromise is plausible, disconnect from untrusted networks, preserve evidence and investigate from a known-good machine.
- **Authentication** uses the newest 401 matching root-originated records from selected SSH, PAM, login and desktop services over 15 minutes. Eight failure messages or a root SSH acceptance message trigger a high finding. Messages are heuristics, can be duplicated or absent and do not establish a session's identity. The sample never includes raw messages in output.
- **Laptop checks** read the running kernel's CPU status and AppArmor profile counts. Review any unresolved mitigation warnings on older processors. An active AppArmor profile does not prove every application is confined. The storage checks look for dm-crypt markers along visible device paths. Swapfiles, zram, remote storage and complex stacks can require manual verification. Inspect separate home and removable volumes, hibernation configuration and recovery keys.
- **Updates** use the newest local APT Release file timestamp and the reboot marker. Publication dates and the machine clock can skew the result. A recent file does not prove updates are installed. Verify all configured sources and pending updates through the distribution's package tools.

## Protective actions

Only run privileged operations from a trusted, reviewed copy of security-guardian. The dashboard has no write controls.

### Kernel profile

Preview with `./security-guardian harden`. The [five kernel settings](kernel.md) have an explicit `--apply` step and a separate preview and undo flow. The optional `./security-guardian persist` preview shows the stricter profile for subsequent boots. Installing or removing it does not reload live settings. These standalone commands leave the log, pointer, ptrace and BPF settings alone. [Automatic protection](enforcement.md) also covers log and pointer exposure.

### Temporary inbound shield

Use this only at the machine's local console. New SSH connections, LAN sharing, service discovery and other incoming requests may fail. Check recovery access and existing policy first. A remote shell may lose the SSH environment indicators during elevation.

1. Preview with `./security-guardian shield`. Inspect the small fixed ruleset in [shield.py](../security_guardian/shield.py).
2. To activate, run `sudo ./security-guardian shield --apply` and type `LOCAL` at the prompt. security-guardian checks the batch with nftables, submits the same batch, and inspects the resulting table and timed set. If verification fails after submission, the filter may already be active.
3. Inspect current set elements, expiry and counters using `sudo nft list table inet security_guardian_guard`.
4. Release early or clean up after expiry with `sudo ./security-guardian shield --release`. Check the table again. Release requires the expected table structure and rule tags. If these differ, inspect the table manually. Avoid concurrent firewall edits.

The input hook permits loopback, connections tracked as established or related, DHCP client port pairs and TCP acknowledgments without SYN. That last exception allows established TCP sessions that predate connection tracking to continue. Its final rule drops remaining inbound TCP and UDP while the corresponding protocol elements are in the set. Existing UDP traffic without tracked state can be interrupted. It leaves outbound traffic, forwarding, ICMP and other protocols to existing controls. It cannot stop an established session or block all routes off the laptop.

The kernel expires the two elements after 15 minutes even if the launcher exits. The inactive table structure stays until release or normal reboot. Release it before activating again. security-guardian does not flush the machine's ruleset or write persistent firewall configuration. Do not export the temporary table into startup rules. Other firewall managers can replace or override runtime policy.

## Reporting and resource limits

`scan --json` emits schema 1 with UTC timestamp, collection duration in milliseconds, scope, counts and findings. Each finding has a stable code, group, level, title, evidence and advice. `--brief` filters the list while counts still cover the complete sample. A successful scan exits 0. With `--strict`, any high, review or unknown finding returns 1. Usage and operational errors return 2. Interrupting with Ctrl-C returns 130.

`watch --json` emits one object per change with an event type, UTC timestamp, scope and finding. Events are `observed`, `changed` or `no-longer-reported`. Losing visibility can remove a finding, so the last event type does not confirm recovery. `--summary` omits evidence and advice. Normal reports can contain local filenames, UIDs and IP addresses. Use private permissions for saved reports.

- The [integrity scope](../security_guardian/integrity.py) covers selected configuration and startup paths. Limits are 4,096 entries, 2 MiB per regular file, 16 MiB of file data and eight directory levels. Links are fingerprinted without following the target. ACLs, extended attributes and arbitrary executables fall outside the comparison.
- [Directory events](../security_guardian/activity.py) cover direct entries in selected existing directories, including SSH and autostart paths. The root monitor also observes [boot directories](boot.md) for activity. security-guardian avoids watching the entire home directory. New directories join on refresh. Queue overflow or a lost watch produces an unknown finding. Events can coalesce and the dashboard retains at most 80 recent changes in memory.
- Socket reads stop at 16,384 rows per table. Routine system queries have a three-second budget per helper and a 512 KiB combined output limit. The [on-demand package checks](packages.md) have longer deadlines. [Privileged executable comparisons](privilege.md) use a separate reference. security-guardian uses fixed local commands and performs no DNS lookups or network probes.

## Validation

```sh
make check
./contrib/check-shield.sh
```

The first command runs the standard-library suite, builds `build/security-guardian` and smoke-tests both launchers. The ordinary tests use isolated files for kernel changes and simulate nftables commands. The second command is separate. It requires a non-root account, nftables and permitted unprivileged user and network namespaces. It connects two disposable namespaces with a virtual cable and tests TCP and UDP delivery for both firewall modes on IPv4 and IPv6 before activation, during filtering and after release. It also checks loopback, a pre-existing TCP session and kernel expiry with a shortened five-second test lease. It requires iproute2, IPv6 and virtual Ethernet support. It refuses root and exits 77 when nftables is absent.

For pushes to the main branch, the Ubuntu 24.04 job also builds a disposable Ubuntu guest and boots it twice using QEMU. The guest has no network adapter or host directory mounts. This exercises the installer, account monitor, startup after a reboot, watchdog, interface policy repair, isolated commands, virtual USB keyboard authorization, desktop launch detection, maintenance, update, rollback and release. The test starts the USB release service early to verify recovery. The fixture uses a virtual processor, a generated filesystem and direct kernel boot. It does not boot Libreboot or verify an X200's physical devices.

On the target ThinkPad, verify keyboard navigation, suspend/resume, power reporting and idle usage. Compare network and storage findings with the native tools. Confirm file-event handling using a disposable test account. Check the privileged preview before considering any change. Validate the shield in an isolated environment before using it on a working laptop.

## Reference material

- [Linux kernel controls](https://docs.kernel.org/admin-guide/sysctl/kernel.html), [filesystem safeguards](https://docs.kernel.org/admin-guide/sysctl/fs.html) and [Yama](https://docs.kernel.org/admin-guide/LSM/Yama.html)
- [Kernel CPU vulnerability reporting](https://docs.kernel.org/admin-guide/hw-vuln/mds.html) and [AppArmor profiles](https://documentation.ubuntu.com/security/security-features/privilege-restriction/apparmor/)
- [Linux inotify behavior and limits](https://man7.org/linux/man-pages/man7/inotify.7.html) and [proc network tables](https://docs.kernel.org/networking/proc_net_tcp.html)
- [nftables commands](https://netfilter.org/projects/nftables/manpage.html), [set timeouts](https://wiki.nftables.org/wiki-nftables/index.php/Element_timeouts) and [journalctl](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html)
