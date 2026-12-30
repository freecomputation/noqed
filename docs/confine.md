# Run one command in isolation

Use `confine` for a short, noninteractive task such as inspecting one document with a trusted system tool. The command runs as your regular account. It leaves other applications, desktop settings, security profiles and services unchanged.

## Try it offline

From a reviewed checkout, preview the command, then launch it explicitly.

```sh
./security-guardian confine -- /usr/bin/id
./security-guardian confine --apply -- /usr/bin/id
```

For a file, select it on the host with `--input`. Refer to the private copy as `/input` in the program's arguments. For example, count bytes in a download.

```sh
./security-guardian confine --input "$HOME/Downloads/report.pdf" -- /usr/bin/wc -c /input
./security-guardian confine --input "$HOME/Downloads/report.pdf" --apply -- /usr/bin/wc -c /input
```

Preview checks the syntax and local prerequisites without reading the selected file or starting a helper. A successful preview does not guarantee the kernel will allow a launch. Run `./security-guardian apps` to review the local indicators.

## Requirements

- A native 64-bit x86 Linux userland and an ordinary local account. Do not use sudo.
- Distribution packages `bubblewrap` and `libseccomp2`. The profile targets the Bubblewrap 0.6.1 interface in Ubuntu Jammy or newer. Setuid Bubblewrap is refused.
- Python 3.8 or later with ctypes and memfd support. The Linux kernel and local policy must allow unprivileged user, mount, PID, IPC, UTS, cgroup and network namespaces and seccomp filtering.

If the launcher fails, check the distribution packages, the error message and the system journal. Keep existing AppArmor, kernel and namespace restrictions in place. security-guardian never retries a failed launch outside the sandbox.

## What the command can access

| Resource | Behavior |
| --- | --- |
| Program | Supply an absolute path directly under `/usr/bin` or `/bin`. Its resolved executable must be a regular root-owned system file with no group or other write access, set-ID bits or file capabilities. The launcher passes arguments literally. |
| System files | Read-only views of `/usr/bin`, `/bin`, `/usr/lib`, `/lib` and `/lib64`. Those trees must contain only material you are prepared to expose. The sandbox also sees a private PID namespace through read-only procfs and a minimal device tree. |
| Working files | A disposable `/home/user` and `/tmp`. No host home, working directory, user configuration, X11 socket, Wayland socket, SSH agent or session bus is mounted. |
| Input | One optional regular file up to 32 MiB. The launcher rejects symlinks in all components and `..` traversal. It copies from a pinned descriptor to memory and checks for changes. Bubblewrap mounts the copy read-only at `/input`. The original path and descriptor stay outside. |
| Terminal | Standard input is closed to interaction. A new session isolates the controlling terminal. security-guardian captures stdout and stderr, then escapes every byte except printable ASCII and line feeds. Treat all displayed text as untrusted. Binary output does not survive unchanged. |
| Network | The default profile creates a private network namespace and denies `socket()`. No host network or abstract Unix sockets are available. |
| Processes | Bubblewrap sets no-new-privileges and drops capabilities. A native libseccomp filter blocks process creation apart from ordinary threads, nested namespaces, keyring operations, io_uring and selected kernel interfaces. Programs that need helpers or an alternate ABI may fail. |

The environment contains a fixed path, locale, terminal type, working directory, temporary directory and home. Do not put secrets in arguments. Your own shell performs expansions and redirections before security-guardian starts. Avoid executing command substitutions from untrusted text, piping output into a shell or running downloaded code.

## Explicit network access

Adding `--network` before `--` shares the host network namespace. The filter then permits IPv4 and IPv6 sockets and continues to deny Unix sockets, including abstract ones. The resolver configuration and system CA bundle become readable at `/etc/resolv.conf` and `/etc/ssl/certs/ca-certificates.crt`. Both files must be available.

**Network access includes local services, the LAN, listening ports and sending the selected input elsewhere.** The host's firewall still applies. Use this option only when you understand the program's network behavior and can disclose the data.

## Limits

The command has 120 seconds and a combined stdout and stderr budget of 1 MiB. Exceeding either stops the helper and discards captured output. A normal completion returns the program's exit status through Bubblewrap. A nonzero result may also indicate a sandbox setup failure.

This profile shares the host kernel. It does not provide a complete syscall allowlist, a total memory or CPU quota, or protection from kernel flaws. Procfs can reveal system details. Temporary memory can enter swap. Keep the kernel, tools and libraries updated. Use a separate disposable virtual machine for workloads that warrant a separate kernel.

## References

- [Bubblewrap options on Ubuntu Jammy](https://manpages.ubuntu.com/manpages/jammy/man1/bwrap.1.html)
- [Bubblewrap security model](https://github.com/containers/bubblewrap/blob/main/README.md)
- [Linux network namespaces and abstract sockets](https://man7.org/linux/man-pages/man7/network_namespaces.7.html)
- [libseccomp rule construction](https://man7.org/linux/man-pages/man3/seccomp_rule_add.3.html) and [filter export](https://man7.org/linux/man-pages/man3/seccomp_export_bpf.3.html)

## Desktop application indicators

`./security-guardian apps` samples process names associated with browsers, mail,
document viewers, office suites and media programs. It reports aggregate
AppArmor modes, seccomp filter counts and no-new-privileges indicators.
Complain mode or an unconfined process reporting seccomp mode zero warrants
review. The same observations appear in the System group.

Names are hints. A process can change its name, task visibility varies by
account and a program can isolate different components in different ways.
A filter flag says nothing about the strength of the policy. The scan does
not read process arguments or display profile strings, filenames or URLs.
It stops at 1,024 processes or 128 matches. Opening an application normally
does not put it inside the optional CLI sandbox.

See [process status](https://man7.org/linux/man-pages/man5/proc_pid_status.5.html)
and [AppArmor modes](https://manpages.ubuntu.com/manpages/noble/man2/aa_getcon.2.html).
