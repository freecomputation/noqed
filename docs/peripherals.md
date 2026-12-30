# USB monitoring and FireWire advisory

`./security-guardian devices check` compares the authorized USB functions visible to
Linux with a private reference for your account. It runs without root.
The dashboard and routine scans use the same check. **This inventory never
changes authorization, disables a device or reads input events.** A device
can act immediately on attachment or disappear between polls.

## Establish a reference

1. Inspect the connected equipment on a trusted machine. Include your
   normal keyboard, dock and other trusted accessories. Wait for Linux to
   finish configuring them.
2. Run `./security-guardian devices check`. If the installer already enrolled this
   account, review the result. Otherwise use `./security-guardian devices init`.
3. After a change, run `./security-guardian devices check` again. Confirm each new
   function independently before using `./security-guardian devices init --replace`.
   Replacement accepts the entire current inventory and drops absent
   devices from the reference.

The system service uses a separate root reference. Check it with
`sudo ./security-guardian devices check` from a trusted copy of security-guardian. Updating your
own reference leaves the service reference unchanged.

## Reading the results

| Observation | Meaning |
| --- | --- |
| New or changed USB functions | Review any extra device, second copy or unfamiliar combination of authorized interfaces. For example, a storage device may now also present an input interface. |
| More permissive defaults | More root hubs allow all new devices, permit at least internal devices or authorize new interfaces by default. A new controller can also cause this result. |
| No unfamiliar USB functions | Every observed profile fits the reference. Missing devices, port changes and interface order are ignored. |
| Incomplete inventory | Access, a changing USB tree, a missing attribute or a scan limit prevented comparison. Retry after the hardware settles. Existing references are preserved. |
| FireWire controller present | A PCI device reports class `0c00`. This alone cannot establish external port access, driver state or direct memory access (DMA) protection. |

HID counts human interface functions, including keyboards and mice. Network
indicators include selected CDC Ethernet, NCM, MBIM and RNDIS descriptors
or the presence of a network child beneath an interface. A loaded driver
can change this evidence. Composite counts devices with multiple authorized
interfaces. These indicators do not establish that a device sent input,
moved traffic or mounted a disk.

The [Linux USB authorization defaults](https://docs.kernel.org/usb/authorization.html)
for a root hub allow new devices (`1`), limit authorization to ports Linux
identifies as internal (`2`) or deny new devices by default (`0`). New
interfaces have a separate allow or deny default. Actual authorizations
may also depend on a device manager. Aggregate comparisons can miss
offsetting policy changes on different hubs.

On an X200, inspect the actual fitted hardware and firmware settings.
The FireWire advisory only appears on positive PCI evidence. Its absence
gives no assurance about DMA isolation or other expansion buses. Avoid
untrusted FireWire accessories and control physical access.

## Privacy and limits

The reference lives at `~/.local/state/security-guardian/peripherals/baseline.json`
or `/var/lib/security-guardian/peripherals/baseline.json` for root. It stores the
account ID, format version, numeric USB vendor and product IDs, device class,
authorized interface class, subclass and protocol, a network indicator and
root hub defaults. Reports show counts. The inventory skips serial numbers,
manufacturer and product strings, network names, MAC addresses and USB
contents. It stores no port paths.

A device can imitate descriptors. An account with write access can also
replace its local reference and checksum. Keep independent records when
you need stronger assurance.

The scanner reads selected sysfs attributes directly. It validates bus link
targets beneath `/sys/devices`, opens path components without following
further links and rechecks USB topology. Each bus scan accepts up to 256
entries including interfaces and root hubs. Attribute reads are capped at
32 bytes and saved references at 16 KiB. These checks cannot make a live
hardware scan atomic.

## Temporary USB protection

**Ordinary setup never blocks a device.** While monitoring, security-guardian listens
for Linux USB device and interface events. A notification can prompt an
earlier inventory check. Only counts are reported, and one attachment can
produce several notifications. Lost events or an unavailable listener leave
gaps. Events after attachment cannot prevent the first interaction.

For a short period in a public place, you can restrict new USB connections
on the current controllers. Use the built-in keyboard at the laptop with
trusted devices already connected. Check that you have a working method
of recovery independent of USB. Keep a USB network adapter, storage or
external keyboard connected if you rely on it. A reconnect, power event
or resume can cause it to be treated as a new device.

```sh
./security-guardian usb-guard
sudo ./security-guardian usb-guard --apply
```

Confirm by typing `LOCAL`. This requires the same reviewed build installed
by system setup. The guard schedules release after 15 minutes of awake time
using systemd before changing controller defaults. Restore early with
`sudo ./security-guardian usb-guard --release`. Reconnect trusted devices that arrived
while the hold was active. Rebooting clears the runtime settings. A desktop
logout or stopping the monitor does not cancel this independent timer.

security-guardian changes only `authorized_default` on the USB root hubs present at
activation. It never writes a connected device's `authorized` attribute.
It preserves pre-existing restrictions and records verified changes in
`/run/security-guardian-usb/lease.json`. The root monitor checks controller identity,
current defaults and the release timer. A replacement controller, changed
setting or unverified write can prevent automatic restoration. Inspect
`sudo ./security-guardian scan --brief`, retry release and use a reboot if necessary.
Release before a software update or rollback.

The guard does not cover newly added controllers, non-USB buses, devices
that were already authorized or separate managers that grant authorization.
It cannot protect against every device or firmware attack.

See [Linux USB authorization](https://docs.kernel.org/usb/authorization.html),
[Netlink notifications](https://man7.org/linux/man-pages/man7/netlink.7.html)
and [systemd timers](https://manpages.ubuntu.com/manpages/jammy/man5/systemd.timer.5.html).
