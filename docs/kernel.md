# Kernel protection

Noqed checks five settings on the running Linux system. The profile suits a
single-user laptop that also runs development tools. The two kernel profiles
leave firewall rules, remote access, debuggers and kernel modules alone.

## Review and apply for this boot

Run `./noqed harden` to see the current values and minimums. Some kernels limit
who can read these settings. If a check is unavailable, review the source and
run `sudo ./noqed harden` from a trusted checkout for a privileged preview.
Only run code as root from a location other users cannot modify.

| Setting | Minimum | What changes |
| --- | --- | --- |
| `kernel.randomize_va_space` | 2 | Include the heap in address randomization for newly launched programs on supported systems. |
| `fs.protected_hardlinks` | 1 | Restrict hard links to another user's files when the caller lacks read and write access. |
| `fs.protected_symlinks` | 1 | Limit following another user's symbolic links in world-writable sticky directories such as `/tmp`. |
| `fs.protected_regular` | 1 | Restrict opening another user's existing regular file with `O_CREAT` in those directories. |
| `fs.protected_fifos` | 1 | Apply similar restrictions when the existing object is a named pipe. |

The last two checks preserve level 2, which extends coverage to group-writable
sticky directories. Linux applies ownership exceptions, including for objects
owned by the directory owner. Test workflows that share files in temporary
directories. Very old programs can rely on fixed heap placement.

Run **`sudo ./noqed harden --apply`** to raise settings below the minimum.
Noqed first checks the entire profile and opens the required controls. It
stops if a value is missing, outside its known range or inaccessible. After
each write, it reads the value back. If everything already meets the profile,
Noqed leaves the settings and any existing rollback record untouched.

## Undo and recovery for this boot

Run **`sudo ./noqed undo`** to inspect the saved changes. Restoring earlier
values can reduce protection. If necessary, run **`sudo ./noqed undo --apply`**
during the same boot and verify the result with `sudo ./noqed harden`.

* Before each write Noqed atomically updates a private record at
  `/run/noqed-kernel/undo.json`. It contains the Linux boot ID and previous
  values for the steps reached so far. Undo rejects another boot's record.
* A failed write triggers an attempt to restore prior values. After an
  interruption, preview undo again. It skips settings already restored.
  If a previous transaction left a record and the preview reports no changes,
  `sudo ./noqed undo --apply` finishes verification and clears that record.
* Noqed serializes its own operations. Linux exposes individual controls, so
  other tools can still change them between a read and a write. Avoid running
  another policy manager concurrently. If a recorded value differs from both
  the old value and Noqed's target, undo stops for review. An independent
  change to exactly the same value as Noqed's target is indistinguishable.
* If recovery stops, inspect the saved record and current policy before
  retrying. A normal reboot reapplies the machine's existing startup policy.
  It may differ from the values saved during the previous session.

## Opt in to protection at startup

Run `./noqed persist` for a read-only preview of the five assignments.
The boot profile requests the highest documented value for each setting.
**Both `fs.protected_regular` and `fs.protected_fifos` use level 2.** This
keeps a level 2 policy loaded earlier from being reduced to level 1.
The additional ownership restrictions in group-writable sticky directories
can affect software that shares temporary files across users.

| Command | Effect |
| --- | --- |
| `sudo ./noqed persist --apply` | Install `/etc/sysctl.d/90-noqed.conf` for the system's boot-time loader. |
| `sudo ./noqed harden` | After reboot, compare live values against the five assignments shown by `./noqed persist`. A live check can meet the runtime minimum of 1 while still falling short of the boot target of 2. |
| `sudo ./noqed persist --remove` | Remove the unchanged drop-in. Existing startup policies govern subsequent boots. |

Installation and removal leave the running kernel unchanged. They do not
reload other policies, install a privileged service or edit `/etc/sysctl.conf`.
Runtime `undo` manages only changes made by `harden --apply`.

Noqed checks that the kernel exposes all five controls before installation.
It requires a trusted, existing `/etc/sysctl.d` and refuses to shadow a file
of the same name in the standard runtime and vendor directories. It publishes
a complete, root-owned file with mode `0444` without replacing a destination.
Removal requires the matching contents, owner, permissions and a single
hard link. If an administrator edits the file, review and manage it manually.
Noqed locks the directory for its own changes. Avoid simultaneous edits by
other tools.

The console verifies the file separately from live values. A later rule,
another service or a missing loader can change the result. For ordering and
filename precedence, see the [systemd sysctl.d manual](https://www.freedesktop.org/software/systemd/man/latest/sysctl.d.html)
and the [procps sysctl manual](https://man7.org/linux/man-pages/man8/sysctl.8.html).

For the exact kernel behavior, see the Linux documentation for
[process address randomization](https://docs.kernel.org/admin-guide/sysctl/kernel.html#randomize-va-space),
[boot identity](https://docs.kernel.org/admin-guide/sysctl/kernel.html#random)
and [filesystem protections](https://docs.kernel.org/admin-guide/sysctl/fs.html#protected-fifos).
