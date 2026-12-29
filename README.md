# Noqed

**A local Linux defense console for the ThinkPad X200 running Trisquel GNU/Linux.**

Noqed watches files, network bindings and access records together. If a new service starts while a tracked configuration file differs from your baseline, Noqed puts both observations at the top of the console. You can inspect the evidence, check the machine's defenses and decide whether to intervene.

![Noqed terminal preview showing a new binding and a changed configuration file, using simulated observations](docs/console.svg)

[X200 setup and recovery](docs/x200.md) · [Operator guide](docs/operations.md) · [Security boundaries](SECURITY.md)

## Run from a checkout

Use a normal account on the machine you want to monitor. The launcher uses the system Python 3 interpreter. No package installation, account enrollment or external service is required.

```sh
git clone https://github.com/freecomputation/noqed.git
cd noqed
./noqed
```

For a prioritized list, run `./noqed plan`. Use **Enter** to inspect a finding and **q** to quit. The dashboard and scans are read-only. A redirected launch prints a single report. If your checkout lost its executable bit, run `python3 -I noqed`.

After reviewing the machine and confirming it is in a trusted state, save the first file reference and reopen the console.

```sh
./noqed init
./noqed
```

Use the same account for both commands. Noqed keeps separate user and root references. A first snapshot records what exists, including any pre-existing compromise. Inspect coverage gaps before relying on it.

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
| Laptop | CPU mitigation status, AppArmor profiles, root and swap encryption indicators, local APT metadata age and restart requests. |

**High** calls for prompt investigation. **Review** needs local context. **Unknown** means coverage is missing or inconclusive. **OK** applies only to the specific check. **Info** provides context. Noqed never assigns a system-wide safety score.

## Common commands

| Command | Effect |
| --- | --- |
| `./noqed plan` | Prioritize work using the current evidence |
| `./noqed scan --brief` | Print findings that need attention |
| `./noqed scan --json --strict` | Produce a machine-readable report and fail on unresolved findings |
| `./noqed dashboard --interval 90` | Schedule automatic scans 90 seconds apart |
| `./noqed watch --json` | Stream the first sample and subsequent changes, one JSON object per line |
| `./noqed verify` | Compare package records and installed files on demand |
| `./noqed privilege check` | Compare privileged executables with a separate reference |
| `./noqed harden` | Preview five reversible kernel protections |
| `./noqed persist` | Preview the optional startup profile |
| `./noqed shield` | Preview an optional 15-minute inbound TCP/UDP filter |
| `./noqed --help` | Show commands and usage |

### Deeper checks on AC power

Use [package verification](docs/packages.md) to audit local dpkg records and installed files. For a separate [privileged executable inventory](docs/privilege.md), run `./noqed privilege init` on a trusted system, then `./noqed privilege check` after upgrades. Both checks stay out of the dashboard's routine scan.

The optional user service runs at low priority and can display generic high-priority alerts. Noqed never requests elevation on its own. Root provides additional visibility into protected files, authentication logs and firewall rules. Use only reviewed code stored where untrusted accounts cannot edit it. [The operator guide](docs/operations.md) explains installation, user-session monitoring, reporting and safe response. [Kernel controls](docs/kernel.md) lists the exact settings and rollback procedure.

## Compatibility and verification

Noqed targets Linux with Python 3.8 or newer and standard-library curses. The console works without nftables, UFW, systemd or inotify, with reduced coverage. The optional shield requires `/usr/sbin/nft`, a compatible kernel and a local administrator. Use `make check` for the tests and standalone bundle. See [validation](docs/operations.md#validation) for an isolated firewall test and an X200 acceptance checklist.

This is an early release. It cannot guarantee detection or restore trust in a compromised kernel. Keep reliable backups, current system packages and a permanent firewall policy. See [security boundaries](SECURITY.md).

[GNU Affero General Public License v3](LICENSE)
