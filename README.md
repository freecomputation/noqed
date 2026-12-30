# security-guardian

**Local protection for Trisquel and [Trinity GNU/Linux](https://github.com/freecomputation/trinity)**

security-guardian coordinates kernel protections, an optional dual-stack input firewall and file, account and network monitoring. Set it up once to run under systemd across reboots. Open the terminal console when you want to inspect a change or check whether protection is working.

![security-guardian terminal preview showing a new binding and a changed configuration file, using simulated observations](docs/console.svg)

[Automatic defense](docs/service.md) · [X200 setup and recovery](docs/x200.md) · [Operator guide](docs/operations.md) · [Security boundaries](SECURITY.md)

## Try it without changing the system

Run as a regular user. security-guardian uses Python 3 and its standard library. Scanning requires no online account or external service.

```sh
git clone https://github.com/freecomputation/security-guardian.git
cd security-guardian
./security-guardian plan
./security-guardian
```

The checkout command, standalone build and system service all use
`security-guardian`. Run `make bundle` to create `build/security-guardian`.

**Already using an earlier installation?** Keep it running with its matching
build. The new names also apply to units, private state and firewall tables.
Setup cannot migrate an enrolled machine. Preserve its original records and
do not initialize replacements or run two monitors for the same account.

Use **Enter** to inspect a finding and **q** to quit. The dashboard and scans are read-only. A redirected launch prints one report.

## Turn on automatic protection

Start on a trusted, updated machine with a tested backup. Review the checkout and [setup guide](docs/service.md) before running anything as root. For a roaming laptop that initiates connections, preview the [workstation filter](docs/firewall.md) and [kernel controls](docs/enforcement.md).

```sh
make check
./security-guardian setup --firewall
```

**Use the laptop's own keyboard.** Filtering can interrupt inbound SSH, sharing, discovery and some VPN or peer connections. It permits ordinary outbound connections and tracked replies. If needed, install `nftables` from your distribution first. To keep an existing firewall in charge, omit `--firewall` in both setup commands.

```sh
sudo ./security-guardian setup --apply --firewall
./security-guardian status
```

Confirm the firewall decision by typing `LOCAL`. Check the status again after reboot. Review degraded or missing controls and test your normal network workflow. Installation creates missing file references for root and the invoking desktop account and separate root inventories of privileged executables and [boot files](docs/boot.md) where available. A first snapshot can include pre-existing compromise. Existing references are preserved.

The [coordinator](docs/daemon.md) checks the managed controls about once a minute and after detected system resume. It restores supported settings and recreates a missing managed firewall table. It reports unexpected rules for inspection. The desktop monitor watches your account and can request generic local alerts. Daily boot file and privileged executable checks and weekly package audits run on AC power. Continue to install Trisquel security updates and review alerts.

For monitoring alone, run `./security-guardian init` on a trusted system and use the [login monitor](docs/operations.md#install-an-optional-login-monitor). That mode makes no policy changes.

## Everyday use on the X200

| Layer | Runs automatically after setup | Optional action |
| --- | --- | --- |
| [Application confinement](docs/confine.md) | Sample AppArmor and seccomp indicators for selected desktop programs. | Use `./security-guardian confine` for one noninteractive command, offline by default. |
| [Peripheral security](docs/peripherals.md) | Review USB device functions, authorization changes and attachment events. | Use `./security-guardian usb-guard` to preview a temporary hold on new connections. |
| [Persistence](docs/persistence.md) | Compare selected startup scripts, service launchers, desktop activation files and package hooks with separate references. | Investigate changes with `./security-guardian persistence check` and `sudo ./security-guardian persistence check`. |

Normal desktop programs keep their regular access. security-guardian never automatically ejects peripherals, rewrites startup files or changes how the browser opens. The optional sandbox needs distribution packages `bubblewrap` and `libseccomp2`. Leave system security settings intact if a launch is refused.

## At the keyboard

| Key | Action |
| --- | --- |
| ↑ ↓ or **k j** | Move through findings or scroll details |
| **Enter** / **Esc** | Inspect evidence and next steps / return |
| **Tab** or **1–8** | Switch between all findings and individual groups |
| **f** | Focus on high, review and unknown findings |
| **l** | Open recent changes from this session |
| **r** / **Space** | Refresh now / pause or resume automatic scans |
| **?** / **q** | Show help / exit |

The console adapts to 80×24 terminals. At 104 columns, evidence opens alongside the list. Set `NO_COLOR=1` for monochrome mode. Boot firmware, TPM access and hardware acceleration are not prerequisites.

## What it watches

| Area | Observations |
| --- | --- |
| Integrity | Content, ownership, permissions and links across selected account, startup, SSH, package, systemd and firewall paths. Linux directory events wake the monitor between scans. |
| Network | IPv4 and IPv6 TCP listeners and unconnected UDP bindings in this namespace. A session tracks new bindings. Privileged checks inspect nftables or UFW policy. |
| Access | Local UID 0 entries, account databases, home and SSH permissions. A privileged scan counts selected sign-in messages from the system journal. |
| Kernel | Address randomization, shared-directory safeguards, kernel log and pointer exposure, Yama and unprivileged BPF restrictions. |
| Laptop | [X200, Trisquel, Libreboot and Linux-libre indicators](docs/platform.md), selected boot settings, NX, removable media, CPU mitigation status, AppArmor profiles, root and swap encryption indicators, local APT metadata age and restart requests. |

**High** calls for prompt investigation. **Review** needs local context. **Unknown** means coverage is missing or inconclusive. **OK** applies only to the specific check. **Info** provides context. security-guardian never assigns a system-wide safety score.

## Common commands

| Command | Effect |
| --- | --- |
| `./security-guardian status` | Check installed files, service status and schedules |
| `./security-guardian update` | Preview [updating from a reviewed checkout](docs/service.md#update-the-application) |
| `./security-guardian rollback` | Preview returning to the previous installed application |
| `./security-guardian disable` | Preview stopping automatic protection and releasing managed settings |
| `./security-guardian apps` | Inspect application confinement indicators |
| `./security-guardian confine -- /usr/bin/id` | Preview a disposable offline command session |
| `./security-guardian devices check` | Compare currently authorized USB functions |
| `./security-guardian usb-guard` | Preview a 15-minute restriction on new USB attachments |
| `./security-guardian persistence check` | Compare selected startup and activation paths |
| `./security-guardian plan` | Prioritize work using the current evidence |
| `./security-guardian scan --brief` | Print findings that need attention |
| `./security-guardian scan --json --strict` | Produce a machine-readable report and fail on unresolved findings |
| `./security-guardian dashboard --interval 90` | Schedule automatic scans 90 seconds apart |
| `./security-guardian watch --json` | Stream the first sample and subsequent changes, one JSON object per line |
| `./security-guardian verify` | Compare package records and installed files on demand |
| `sudo ./security-guardian boot check` | Compare the kernel, initramfs and GRUB files with the system reference |
| `./security-guardian privilege check` | Compare privileged executables with a separate reference |
| `./security-guardian harden` | Preview five reversible kernel protections |
| `./security-guardian persist` | Preview the optional startup profile |
| `./security-guardian shield` | Preview an optional 15-minute inbound TCP/UDP filter |
| `./security-guardian --help` | Show commands and usage |

### Updating a matching installation

Use the [reviewed update procedure](docs/service.md#update-the-application) for installations with the same unit names and data layout. Keep the original build for any earlier installation.

### Deeper checks on AC power

Use [package verification](docs/packages.md) to audit local dpkg records and installed files. For a separate [privileged executable inventory](docs/privilege.md), run `./security-guardian privilege init` on a trusted system, then `./security-guardian privilege check` after upgrades. Both checks stay out of the dashboard's routine scan.

security-guardian never requests elevation on its own. Root provides additional visibility into protected files, authentication logs and firewall rules. Use only reviewed code stored where untrusted accounts cannot edit it. [The operator guide](docs/operations.md) explains installation, user-session monitoring, reporting and safe response. [Kernel controls](docs/kernel.md) lists the exact settings and rollback procedure.

## Compatibility and verification

security-guardian targets Linux with Python 3.8 or newer and standard-library curses. The console works without nftables, UFW, systemd or inotify, with reduced coverage. Automatic defense needs systemd. Both firewall modes require `/usr/sbin/nft`, a compatible kernel and a local administrator. Use `make check` for the tests and standalone bundle. See [validation](docs/operations.md#validation) for an isolated firewall test and an X200 acceptance checklist.

This is a development preview. It cannot guarantee detection or restore trust in a compromised kernel. Keep reliable backups, current system packages and a permanent firewall policy. See [security boundaries](SECURITY.md).

[GNU Affero General Public License v3](LICENSE)

## Trinity projects

[trinity](https://github.com/freecomputation/trinity) · [workstation-installer](https://github.com/freecomputation/workstation-installer) · [desktop-terminal](https://github.com/freecomputation/desktop-terminal) · [system-kernel](https://github.com/freecomputation/system-kernel) · [system-coordinator](https://github.com/freecomputation/system-coordinator) · **security-guardian**
