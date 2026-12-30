# Startup and persistence checks

security-guardian tracks selected files that can run programs at login, start services,
change command execution or run during system maintenance. The **Integrity**
group reports changes alongside the original file checks. A new launch point
does not establish that a program ran or that a change was malicious.

## Establish the reference

A fresh installation creates missing startup references for the system and
the selected desktop account. Existing references stay intact. Follow the
[service guide](service.md) to enroll missing inventories after review.

For a standalone account, inspect the machine independently, then run

```sh
./security-guardian persistence init
./security-guardian persistence check
```

Use the same account for both commands. A root scan checks root's own startup
paths. It does not inspect every user's home. For automation,
`./security-guardian persistence check --json --strict` returns 1 for high, review or
unknown findings.

## Investigate a change

- **High** indicates added or changed launch paths, unexpected ownership or
  group or other write access. Check the surrounding directory as well as the
  file itself. A writable directory can allow replacement of a protected file.
  Review group membership before changing permissions.
- **Review** marks removed paths. Confirm that packages or desktop components
  were intentionally removed.
- **Unknown** indicates a missing or unreadable reference, inaccessible path,
  unsupported file type, interrupted read or exceeded budget. A previous
  coverage gap remains visible until a reviewed replacement.
- **OK** means the selected records match and the current permission checks
  raised no issue. The check cannot rule out activity outside its scope.

After an intentional change, compare every affected file and link with
independent trusted sources and recent changes to packages or local policy.
Avoid running an unexpected script to inspect it. Keep a separate copy of the
old reference if you need history. Only then run
`./security-guardian persistence init --replace` to accept the current inventory.

## Scope

| Area | Examples |
| --- | --- |
| Desktop login | X11 session files, Xsession scripts, selected LightDM and GDM hooks, session entries and selected Openbox, Xfce, LXDE and Window Maker startup files |
| Shell startup | Additional Bash, Zsh, Korn shell and Fish login or logout files and Fish configuration fragments |
| Service activation | D-Bus session and system activation entries, user systemd units and overrides, selected generators, SysV startup links and service defaults |
| Scheduled and administrative work | Cron and at access files, sudo plugin configuration, selected network hooks, dpkg configuration and kernel, initramfs and GRUB hooks |
| Access checks | Write bits and ownership on selected launch paths and their containing directories, including existing cron, sudo, APT, shell, desktop autostart and systemd locations |

The [path lists](../security_guardian/persistence.py) define exact coverage. Existing
configuration checks continue to fingerprint paths such as `~/.bashrc`,
`~/.config/autostart`, `/etc/cron.d` and `/etc/sudoers.d`. This inventory adds
permission checks there without reading those file contents again.

security-guardian uses the account database's home directory and conventional subpaths.
It omits custom XDG roots, shell history, documents, application databases,
X session logs and ordinary desktop preferences. It checks selected direct
entries and one additional level of systemd drop-ins or dependency links.
It fingerprints link text without following targets. Check the destination of
a link separately if its contents are outside the selected paths.

The monitor requests directory notifications for selected existing launch
locations. It never watches the entire home directory. Individual files in
the home directory, such as `~/.xsessionrc`, receive periodic checks.
Notifications can coalesce or miss a transient change.

## Resource and trust limits

Each pass permits up to 3,072 directory entries, 1,536 path inspections,
512 KiB per file and 6 MiB of hashed file data. Exceeding a global budget
prevents saving a truncated reference. A skipped individual file can produce a
reference with a coverage warning. ACLs, custom interpreter behavior, process
memory and the destinations of arbitrary command lines fall outside this check.

The account's reference is `~/.local/state/security-guardian/persistence/baseline.json`
or `/var/lib/security-guardian/persistence/baseline.json` for root. The file uses mode
0600 in a private 0700 directory. It contains paths, numeric ownership,
permissions, SHA-256 digests and coverage gaps. The owner can replace this
reference. Keep trusted records separately.
