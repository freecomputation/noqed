# The X200 platform checks

security-guardian reads the installed system using Python and local kernel interfaces. The
three platform findings require no vendor utility, firmware package, UEFI,
Secure Boot or TPM. They work independently of the kernel controls and firewall.

## What is running

**Platform labels** can identify a Lenovo ThinkPad X200, X200s or X200 Tablet,
a recognized distribution such as Trisquel GNU/Linux, and the numeric release
of the running kernel. The console shows only recognized labels. It omits
serial numbers, machine IDs, arbitrary build suffixes and hostnames.

On a Libreboot machine, the firmware may report only a coreboot label or no
known label. security-guardian reports Libreboot only when it sees that name in the DMI
BIOS vendor or version. A coreboot label by itself leaves the firmware
distribution unresolved.

A kernel release containing a recognized `gnu` or `libre` tag can suggest
Linux-libre naming. A generic kernel label leaves the build's origin unresolved.
Verify the installed build against trusted distribution or project records.
Firmware and software can supply their own labels, so a match cannot establish
a verified boot chain.

## What was requested at boot

**Boot options and NX** flags selected requests for reduced kernel protections.
For example, `mitigations=off` warrants prompt investigation. Compare the
active bootloader entry with your intended configuration. Check the separate
CPU mitigations finding for what the running kernel reports. Support for
individual parameters can change between kernel releases, and duplicate options
may conflict.

The check recognizes exact options before the `--` argument separator. It
omits unrelated parameters, which can contain sensitive values. It also looks
for the x86 `nx` flag on every reported CPU flags line. Missing or inconsistent
flags leave NX support inconclusive. Seeing the flag cannot establish that
every mapping in every process has execute restrictions.

## Data media

**Removable media mount options** counts mounts in the current mount namespace
whose direct block device or parent disk reports `removable=1`. Review mounts
without `nosuid` or `nodev`. These options restrict privilege transitions from
executables and interpretation of device special files, respectively. They do
not make an unfamiliar filesystem safe. Use trusted media for backups and
recovery. Review mount settings before changing them, especially on a boot
volume.

Counts cover up to 2,048 mount records and 64 distinct direct block devices.
A disk attached by USB can report itself as fixed. Encrypted or stacked devices,
virtual filesystems and different mount namespaces can hide the underlying
disk. The check omits device names, volume labels and mount paths. It makes no
claim about external DMA isolation or peripheral trust.

## Technical references

- [Libreboot on the ThinkPad X200 family](https://libreboot.org/docs/install/x200.html)
- [GNU Linux-libre release labels](https://www.fsfla.org/ikiwiki/selibre/linux-libre/)
- [Distribution release metadata](https://www.freedesktop.org/software/systemd/man/latest/os-release.html)
- [Linux kernel parameters](https://docs.kernel.org/admin-guide/kernel-parameters.html) and [Linux 5.15 options](https://www.kernel.org/doc/html/v5.15/admin-guide/kernel-parameters.html)
- [Linux x86 CPU flags](https://docs.kernel.org/arch/x86/cpuinfo.html)
- [Mount records](https://man7.org/linux/man-pages/man5/proc_pid_mountinfo.5.html) and [mount options](https://man7.org/linux/man-pages/man8/mount.8.html)
