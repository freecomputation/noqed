# Automatic defense on a Trisquel workstation

The system service runs independently of the terminal and starts on subsequent boots. The design assumes a local administrator and a single primary desktop account. Noqed has no remote control service, online account or automatic code download.

## Before first activation

1. Start with a supported, updated installation, a tested offline backup and local console access. Verify existing accounts, package sources and boot settings before trusting a snapshot. See the [X200 checklist](x200.md).
2. Use a reviewed checkout that other users cannot modify. The installer runs with administrative privileges. Check the revision, working tree and any untracked Python files. Run `make check` as your normal account. The installed services run a root-owned application, independently of your checkout.
3. Run `./noqed plan` and `./noqed setup --firewall`. These are previews. Resolve suspicious activity before enrollment. Missing references are expected on a first run.
4. Choose your network policy **before** installation. The [workstation filter](firewall.md) requires a working `/usr/sbin/nft`. If needed, install `nftables` from the distribution repositories. Review existing firewall managers for conflicts. If you require incoming SSH, printing, discovery, file sharing or peer connections, keep a suitable, separately managed firewall and omit `--firewall`.

The installer requires systemd as the running system manager and the standard system Python 3. The desktop setup uses `setpriv` from util-linux. A notification-capable desktop can use `notify-send` from libnotify-bin. Stop any older login-only copy with `systemctl --user disable --now noqed.service` to avoid running two account monitors.

## Activate once

For a client laptop that normally initiates its connections, use the following from your usual account **at the laptop**. Type `LOCAL` when prompted. Do not activate the filter over a remote connection.

```sh
sudo ./noqed setup --apply --firewall
./noqed status
./noqed
```

For an existing independently managed firewall, use `sudo ./noqed setup --apply` instead. Both choices include the kernel and IPv4 settings described in [continuous protection](enforcement.md). The separate `init` command only saves a file reference. There is no need to run it before first setup.

The installer records the invoking sudo user's numeric ID. Starting from a direct root login omits the desktop monitor. Keep that user ID assigned to the original account. The firewall choice and user selection stay fixed for this installation. Repeating setup with the same options can reactivate a disabled installation. Setup is distinct from a software update.

Fresh setup also records [startup locations](persistence.md) and [USB functions](peripherals.md) for root and the enrolled account where visible. Inspect trusted devices before setup. A normal login, Wi-Fi connection or USB attachment needs no confirmation. Only the separate temporary USB hold limits new attachments. Never use it while depending on a USB keyboard or USB networking for recovery.

## What runs

| Component | Purpose |
| --- | --- |
| `noqed.service` | Check kernel policy and the selected filter on startup and roughly every minute. Restore supported settings and recreate a missing managed table. Report conflicts. Monitor files, bindings, login activity and host status. |
| `noqed-home.service` | Observe the enrolled user's files as that user, normally every 90 seconds. Surface coordinator failures and request generic, rate-limited desktop alerts for high findings when possible. |
| `noqed-privilege.timer` | Schedule a daily comparison of [boot files](boot.md) and [privileged executables](privilege.md) against the root reference. |
| `noqed-packages.timer` | Schedule a weekly [package audit](packages.md) against local dpkg records. |

The two maintenance jobs run at low priority with a randomized delay of up to 30 minutes. They require AC power at launch. A job skipped on battery may wait until the next scheduled run. For laptops rarely plugged in at these times, use `sudo ./noqed boot check`, `sudo ./noqed privilege check` and `sudo ./noqed verify` on AC power.

The [agent](daemon.md) uses a watchdog and automatic restart. A dead service, unsupported control or changed firewall can leave a coverage gap. This is a periodic defense layer. It cannot ensure coverage before startup, during sleep or between checks. The service never approves changed files, resets passwords, terminates applications or patches the OS.

## Verify and maintain

After setup and after a reboot, check the status and review the service journal. For the firewall option, also inspect `sudo nft list table inet noqed_input`. Test Wi-Fi reconnect, DNS, ordinary browsing, your VPN, suspend and resume on the actual laptop.

```sh
./noqed status
sudo journalctl -b -u noqed.service -u noqed-home.service -n 50
systemctl list-timers 'noqed-*'
```

An active service can report **Degraded**. Read its status and inspect the detailed findings using `./noqed plan` and `sudo ./noqed scan --brief`. Desktop alerts depend on a working session bus. An absent alert is no evidence of safety. Confirm maintenance jobs ran successfully by inspecting the journals for `noqed-privilege.service` and `noqed-packages.service`.

Setup creates missing file references for root and the enrolled user, plus root inventories of privileged executables and visible boot files. It preserves existing references. Installation and trusted upgrades can themselves change monitored paths. Investigate every difference before [replacing a reference](operations.md#establish-a-reference). Keep copies offline. Continue installing security updates through the distribution and reboot when required.

A maintenance service that finds outstanding items can appear as failed in systemd. Exit status 3 means a completed review with ordinary findings or coverage gaps. Noqed displays this as review. Exit status 1 indicates a high finding. Other failures, including timeouts and termination by a signal, require prompt investigation. Read the journal to distinguish a failed check from unexpected file changes.

## Update the application

Fetch as a normal user, inspect the changes and run tests. For a clean checkout tracking the intended branch, one workflow is

```sh
git fetch origin
git diff HEAD..origin/main
git merge --ff-only origin/main
git status --short
make check
./noqed update
```

After reviewing the revision and test results, activate the local build.

```sh
sudo ./noqed update --apply
./noqed status
```

When upgrading from 0.4 or earlier, review `./noqed persistence check`, `./noqed devices check` and the corresponding root checks. Verify launch points and connected equipment independently. Then use `sudo ./noqed enroll --apply` from the matching checkout. This creates missing 0.5 inventories for root and the installed desktop account. It never replaces existing references. Release any temporary USB hold before switching versions.

When upgrading from 0.3, the new daily boot check needs a first reference. Confirm the intended boot volume is mounted and its contents match independent trusted records before using `sudo ./noqed boot init`. Updating the application alone never approves the current boot files.

Update checks installed file digests and unit definitions, retains one previous application and restarts active monitors. If a startup check fails it attempts to restore the prior copy. For a manual return to the saved version, use `sudo ./noqed rollback --apply` and check status again. Noqed does not authenticate a new release for you. A digest recorded locally cannot establish who supplied the code. A change to unit definitions or the installation format requires a reviewed migration.

## Disable and recover

At the local console, preview with `./noqed disable`. Run `sudo ./noqed disable --apply` to stop and disable monitoring and schedules, release the verified workstation table and restore eligible same-boot settings. Verify the resulting firewall and kernel values. An altered rule table, changed value, missing record or restarted machine can prevent restoration. The separate temporary shield and optional `persist` profile have their own removal procedures. Stopping the process alone can leave restrictions in place.

Installation files stay under `/usr/local/lib/noqed/` and `/etc/systemd/system/`. Private state stays under `/var/lib/noqed/` and `~/.local/state/noqed/`. The same-boot repair record lives under `/run/noqed-enforce/`. Unexpected installation files, overrides or interrupted multi-file updates may require manual inspection. Retain logs and references and compare files with an independent, trusted copy before recovery. Avoid forcing an overwrite or flushing the whole firewall.
