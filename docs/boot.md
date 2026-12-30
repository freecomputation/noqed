# Local boot file integrity

Use this inventory to spot changes to the Linux images and GRUB files on your
boot volume. **A match cannot establish firmware authenticity or verified
boot.** security-guardian reads the files visible to the running system. It cannot tell
which images actually started the machine or whether the running kernel is
trustworthy.

## Automatic coverage

The installer creates a root reference where possible. The daily
`security-guardian-privilege.timer` checks it on AC power. The root monitor reports
directory activity between checks without repeatedly hashing large files.
To review the system reference, use `sudo ./security-guardian boot check`.
An installation without a boot reference needs independent review before enrollment.

## Review and compare

Confirm that the intended boot volume is mounted. If you normally keep a
separate volume offline, mount it using your established procedure before
checking. Use the same account each time. Root can often read more of the
initial RAM disk and GRUB configuration. Use only a trusted copy of security-guardian
for administrative checks.

1. On a known-good installation, run `./security-guardian boot init` to establish a first
   reference. Skip initialization if setup already created that account's
   reference.
2. Run `./security-guardian boot check` after an update and before replacing a reference.
   Use `./security-guardian boot check --strict` to return 1 for high, review or unknown
   findings. The check leaves the reference intact.
3. Review every difference against your own update records and trusted
   packages. The initial RAM disk and GRUB configuration are often generated
   locally. Investigate unexpected changes from independent trusted media.
4. Save an offline copy if you need history. After verifying the entire
   inventory, run `./security-guardian boot init --replace` to accept it.

The private boot reference is separate from the ordinary configuration and
privileged executable references. It lives at
`~/.local/state/security-guardian/boot/baseline.json` for a regular account or
`/var/lib/security-guardian/boot/baseline.json` for root. It contains paths, modes,
numeric ownership, SHA-256 digests and coverage gaps. It contains no GRUB
configuration text or RAM disk contents. An account with control of this
reference can replace it. Keep independent records.

## Interpret the result

| Finding | What to review |
| --- | --- |
| High | A tracked path changed or disappeared, or ownership or write access was unexpected. Check the mounted volume first. |
| Review | New paths appeared or the GRUB environment changed. GRUB can update `grubenv` during normal operation. |
| Unknown | A reference is missing or untrusted, the layout is incomplete or some paths could not be checked. An inaccessible path alone does not count as a deletion. |
| OK | All compared records agree within the inventory's scope. |

A missing or empty `/boot` leaves any existing reference intact. First-time
setup can continue without a boot reference. A supported partial layout can
produce a saved reference with coverage warnings. Gaps in that reference
persist until a reviewed replacement. An installation using a firmware GRUB
payload or custom image names may need separate verification.

## Scope and limits

| Location | Selected files |
| --- | --- |
| `/boot` | `vmlinuz`, `vmlinux`, `bzImage`, `initrd`, `initramfs`, `System.map` and `config`, including names with dash or dot suffixes. Also `grub.cfg` and `libreboot_grub.cfg`. |
| `/boot/grub` and `/boot/grub2` | Direct `.cfg` files, `grubenv`, `device.map`, `menu.lst` and `core.img`. |
| Their `i386-pc` directories | BIOS GRUB images, modules and lists ending in `.img`, `.mod` or `.lst`. |

security-guardian checks directory ownership and modes. It skips untrusted directories,
never follows symbolic links and fingerprints link text separately. Direct
aliases to already hashed files in scope are recognized. It never executes a
boot utility, changes the boot volume or tries to mount a disk.

The inventory reads in 64 KiB chunks. Limits are 4,096 directory entries,
1,024 selected paths, 256 MiB per regular file and 1 GiB total. An oversized
file causes a coverage warning. Reaching a global limit prevents reference
replacement. Large disk reads stay outside the frequent monitoring loop.

The inventory excludes firmware flash, embedded payloads, raw boot sectors,
EFI partitions, files outside the selected paths and extended attributes.
A Libreboot or coreboot label in [platform information](platform.md) cannot
establish the contents of firmware flash.
