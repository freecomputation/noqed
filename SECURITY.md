# Security boundaries

security-guardian supports a local operator who already has access to a Linux workstation. It does not accept remote commands, expose a management port, install a kernel module or transmit reports to a service. It uses the current account's permissions. It has no internal elevation mechanism.

The dashboard, scans and watch mode only inspect the machine. Initialization writes a private reference. Optional desktop alerts use a fixed local message. The standalone boot profile requires explicit installation and never reloads live configuration. Automatic defense requires an explicit administrator setup. It repairs [selected kernel controls](docs/enforcement.md) and, when chosen, [workstation input rules](docs/firewall.md) on subsequent boots and periodic checks. The temporary shield needs nftables privileges and local confirmation to activate. security-guardian never automatically disconnects a host, kills a process, edits a login policy or accepts observed changes as trusted.

## Threat model

The target is a locally administered laptop on potentially hostile networks. The goal is to reduce reachable services, resist common unsafe configuration changes and draw attention to suspicious combinations of events. Monitoring covers selected files, bindings and records. A malicious browser extension, compromised dependency, physical access, hostile firmware or exploitation of an unpatched vulnerability can bypass these layers. security-guardian cannot attest to the boot chain or rule out a sophisticated targeted intrusion.

Protect important data independently with encryption, offline backups, current security patches and strong account protection. Keep highly sensitive work separate from web browsing and untrusted applications. See the [X200 guide](docs/x200.md) for practical checks.

## Desktop boundaries

The [application launcher](docs/confine.md) isolates one explicitly selected noninteractive command. It does not wrap the graphical session. Sharing a kernel leaves exposure to kernel flaws. Network access must be requested explicitly and can expose local services or transmit input data. The [USB inventory](docs/peripherals.md) cannot authenticate devices. Its separate hold affects new admissions only. A [startup inventory](docs/persistence.md) can reveal changes after code has already run. Verify changes independently and preserve evidence before accepting any new reference.

## What to trust

- A trustworthy starting system and reviewed program files are essential. Protect the checkout, the interpreter, helpers and their parent directories. Never schedule a privileged job that runs from a user-writable checkout.
- The baseline contains paths, metadata and SHA-256 digests. Its checksum can detect accidental corruption. Anyone able to write as the owner can replace the reference and checksum. Keep an independent offline copy when stronger assurance is required.
- Processes, log records and configuration can change during a scan. A compromised administrator or kernel can hide evidence or disable monitoring. There is no tamper-proof event store or guarantee of complete coverage.
- A reported policy does not verify actual packet reachability. The temporary shield and the optional workstation profile limit incoming TCP and UDP. They leave outbound traffic and other protocols to existing controls. Existing connections can continue. A restart, failure or competing firewall manager can leave gaps.
- A compromised desktop account can change its own reference or suppress notifications. The separate root service and root reference depend on the host kernel, system manager and root-owned files. Keep independent records when that trust is insufficient. Review local updates before granting them administrative privileges.
- Reports can reveal local paths, login activity counts, addresses and account IDs. Redact sensitive details before sharing. Avoid posting a full baseline, private credentials, system logs or unredacted output in a public issue.

For a suspected compromise, preserve the original reference and relevant logs, contain the affected host and seek independent verification before making repairs. For a defect in security-guardian, use private GitHub vulnerability reporting if available or contact the repository owner privately with a minimal, sanitized reproduction.
