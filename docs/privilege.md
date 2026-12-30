# Privileged executable inventory

Run this optional check after package upgrades or when investigating an unexpected change. It reads metadata for each executable in selected directories and hashes only files with special privilege markings. On an X200 with a mechanical disk, run it separately from routine dashboard refreshes.

## Establish a trusted reference

1. Use an account with access to the files you need to verify. Inspect package sources and installed programs independently first.
2. Run `./security-guardian privilege init`. Review the paths, ownership, modes and coverage warnings. The reference records existing conditions, including any previous compromise.
3. Run `./security-guardian privilege check` as the same account. This command leaves the reference untouched. For automation, `./security-guardian privilege check --json --strict` returns 1 for high, review or unknown findings.
4. Verify any differences against independent, trusted copies and expected package changes. Save the old reference offline if needed. Only after review, run `./security-guardian privilege init --replace` to accept the entire current inventory.

The private reference lives at `~/.local/state/security-guardian/privilege/baseline.json` for a regular user or `/var/lib/security-guardian/privilege/baseline.json` for root. It is independent of the normal configuration baseline. An account that controls the reference can replace it. Its checksum only helps detect damage.

## Read a result

| Observation | Interpretation |
| --- | --- |
| High, added | A previously unrecorded executable has a set-user-ID bit, set-group-ID bit or visible file capability attribute. |
| High, changed | A marked executable changed in content, permission bits, ownership or visible capability data. |
| Review, removed | An entry vanished from the inventory. The program may have been removed, lost all execute bits or lost its privilege markings. |
| Unknown | A reference, directory, file or attribute could not be checked reliably. A gap in the original reference persists until a reviewed replacement. |
| OK | The marked executable records in scope match the saved reference. |

A legitimate package upgrade can produce several findings. If a list is shortened, review the relevant directories before replacing anything. Never run an unfamiliar executable to test a finding.

## Coverage and limits

security-guardian looks at direct entries in these directories only.

| Scope | Paths |
| --- | --- |
| Commands | `/usr/bin`, `/usr/sbin`, `/bin`, `/sbin`, `/usr/local/bin`, `/usr/local/sbin` |
| Helpers | `/usr/libexec`, `/usr/lib/dbus-1.0`, `/usr/lib/openssh`, `/usr/lib/polkit-1`, `/usr/lib/xorg`, `/usr/lib/eject` |

Each directory component must be root-owned and deny group and other write access. security-guardian skips known aliases for merged `/usr` layouts. It never follows a directory link into a new location, recurses through subdirectories or scans home directories. It skips symbolic links, special files and regular files with no execute bit.

security-guardian fingerprints the visible `security.capability` attribute and marked file contents separately with SHA-256. It records owner and group IDs and the file mode. The check never executes the programs it inspects. A marking alone cannot establish the privileges a program receives. Mount flags, process restrictions and namespaces matter. Linux can return `ENODATA` for an absent or hidden attribute. security-guardian records this as no visible attribute. Other lookup failures produce a coverage warning.

An inventory is bounded to 16,384 directory entries, 1,024 marked files and 128 gaps during enumeration. Content hashing is limited to 16 MiB per file and 64 MiB total. A scan that exceeds its enumeration budget cannot replace a reference. Coverage warnings may accompany a saved reference for individual inaccessible or oversized files. Checks are point-in-time observations and can miss transient changes.

For the Linux semantics, see [capabilities(7)](https://man7.org/linux/man-pages/man7/capabilities.7.html), [execve(2)](https://man7.org/linux/man-pages/man2/execve.2.html) and [getxattr(2)](https://man7.org/linux/man-pages/man2/getxattr.2.html).
