# Automatic defense on a Trisquel workstation

The system service runs independently of the terminal and starts on subsequent boots. The design assumes a local administrator and a single primary desktop account. security-guardian has no remote control service, online account or automatic code download.

## Before first activation

1. Start with a supported, updated installation, a tested offline backup and local console access. Verify existing accounts, package sources and boot settings before trusting a snapshot. See the [X200 checklist](x200.md).
2. Use a reviewed checkout that other users cannot modify. The installer runs with administrative privileges. Check the revision, working tree and any untracked Python files. Run `make check` as your normal account. The installed services run a root-owned application, independently of your checkout.
3. Run `./security-guardian plan` and `./security-guardian setup --firewall`. These are previews. Resolve suspicious activity before enrollment. Missing references are expected on a first run.
4. Choose your network policy **before** installation. The [workstation filter](firewall.md) requires a working `/usr/sbin/nft`. If needed, install `nftables` from the distribution repositories. Review existing firewall managers for conflicts. If you require incoming SSH, printing, discovery, file sharing or peer connections, keep a suitable, separately managed firewall and omit `--firewall`.

The installer requires systemd as the running system manager and the standard system Python 3. The desktop setup uses `setpriv` from util-linux. A notification-capable desktop can use `notify-send` from libnotify-bin. Stop any older login-only copy with `systemctl --user disable --now security-guardian.service` to avoid running two account monitors.

## Activate once

For a client laptop that normally initiates its connections, use the following from your usual account **at the laptop**. Type `LOCAL` when prompted. Do not activate the filter over a remote connection.

```sh
sudo ./security-guardian setup --apply --firewall
./security-guardian status
./security-guardian
```

For an existing independently managed firewall, use `sudo ./security-guardian setup --apply` instead. Both choices include the kernel and IPv4 settings described in [continuous protection](enforcement.md). The separate `init` command only saves a file reference. There is no need to run it before first setup.

The installer records the invoking sudo user's numeric ID. Starting from a direct root login omits the desktop monitor. Keep that user ID assigned to the original account. The firewall choice and user selection stay fixed for this installation. Repeating setup with the same options can reactivate a disabled installation. Setup is distinct from a software update.

Fresh setup also records [startup locations](persistence.md) and [USB functions](peripherals.md) for root and the enrolled account where visible. Inspect trusted devices before setup. A normal login, Wi-Fi connection or USB attachment needs no confirmation. Only the separate temporary USB hold limits new attachments. Never use it while depending on a USB keyboard or USB networking for recovery.

## What runs

| Component | Purpose |
| --- | --- |
| `security-guardian.service` | Check kernel policy and the selected filter on startup and roughly every minute. Restore supported settings and recreate a missing managed table. Report conflicts. Monitor files, bindings, login activity and host status. |
| `security-guardian-home.service` | Observe the enrolled user's files as that user, normally every 90 seconds. Surface coordinator failures and request generic, rate-limited desktop alerts for high findings when possible. |
| `security-guardian-privilege.timer` | Schedule a daily comparison of [boot files](boot.md) and [privileged executables](privilege.md) against the root reference. |
| `security-guardian-packages.timer` | Schedule a weekly [package audit](packages.md) against local dpkg records. |

The two maintenance jobs run at low priority with a randomized delay of up to 30 minutes. They require AC power at launch. A job skipped on battery may wait until the next scheduled run. For laptops rarely plugged in at these times, use `sudo ./security-guardian boot check`, `sudo ./security-guardian privilege check` and `sudo ./security-guardian verify` on AC power.

The [agent](daemon.md) uses a watchdog and automatic restart. A dead service, unsupported control or changed firewall can leave a coverage gap. This is a periodic defense layer. It cannot ensure coverage before startup, during sleep or between checks. The service never approves changed files, resets passwords, terminates applications or patches the OS.

## Verify and maintain

After setup and after a reboot, check the status and review the service journal. For the firewall option, also inspect `sudo nft list table inet security_guardian_input`. Test Wi-Fi reconnect, DNS, ordinary browsing, your VPN, suspend and resume on the actual laptop.

```sh
./security-guardian status
sudo journalctl -b -u security-guardian.service -u security-guardian-home.service -n 50
systemctl list-timers 'security-guardian-*'
```

An active service can report **Degraded**. Read its status and inspect the detailed findings using `./security-guardian plan` and `sudo ./security-guardian scan --brief`. Desktop alerts depend on a working session bus. An absent alert is no evidence of safety. Confirm maintenance jobs ran successfully by inspecting the journals for `security-guardian-privilege.service` and `security-guardian-packages.service`.

Setup creates missing file references for root and the enrolled user, plus root inventories of privileged executables and visible boot files. It preserves existing references. Installation and trusted upgrades can themselves change monitored paths. Investigate every difference before [replacing a reference](operations.md#establish-a-reference). Keep copies offline. Continue installing security updates through the distribution and reboot when required.

A maintenance service that finds outstanding items can appear as failed in systemd. Exit status 3 means a completed review with ordinary findings or coverage gaps. security-guardian displays this as review. Exit status 1 indicates a high finding. Other failures, including timeouts and termination by a signal, require prompt investigation. Read the journal to distinguish a failed check from unexpected file changes.

## Update the application

Use this procedure only with an existing `security-guardian.service` installation and matching state layout. Previous layouts require a separately reviewed migration. Keep their original installation and references intact.

Fetch as a normal user, inspect the changes and run tests. For a clean checkout tracking the intended branch, one workflow is

```sh
git fetch origin
git diff HEAD..origin/main
git merge --ff-only origin/main
git status --short
make check
./security-guardian update
```

After reviewing the revision and test results, activate the local build.

```sh
sudo ./security-guardian update --apply
./security-guardian status
```

Release any temporary USB hold before switching versions. Review missing inventories independently before enrollment.

Update checks installed file digests and unit definitions, retains one previous application and restarts active monitors. If a startup check fails it attempts to restore the prior copy. For a manual return to the saved version, use `sudo ./security-guardian rollback --apply` and check status again. security-guardian does not authenticate a new release for you. A digest recorded locally cannot establish who supplied the code. A change to unit definitions or the installation format requires a reviewed migration.

## Disable and recover

At the local console, preview with `./security-guardian disable`. Run `sudo ./security-guardian disable --apply` to stop and disable monitoring and schedules, release the verified workstation table and restore eligible same-boot settings. Verify the resulting firewall and kernel values. An altered rule table, changed value, missing record or restarted machine can prevent restoration. The separate temporary shield and optional `persist` profile have their own removal procedures. Stopping the process alone can leave restrictions in place.

Installation files stay under `/usr/local/lib/security-guardian/` and `/etc/systemd/system/`. Private state stays under `/var/lib/security-guardian/` and `~/.local/state/security-guardian/`. The same-boot repair record lives under `/run/security-guardian-enforce/`. Unexpected installation files, overrides or interrupted multi-file updates may require manual inspection. Retain logs and references and compare files with an independent, trusted copy before recovery. Avoid forcing an overwrite or flushing the whole firewall.
