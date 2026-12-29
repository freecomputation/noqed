# Security boundaries

Noqed supports a local operator who already has access to a Linux workstation. It does not accept remote commands, expose a management port, install a kernel module or transmit reports to a service. It uses the current account's permissions. It has no internal elevation mechanism.

The dashboard, scans and watch mode only inspect the machine. Initialization writes a private reference. Optional desktop alerts use a fixed local message. The boot profile requires explicit installation and never reloads live configuration. Kernel changes require a separate administrator action. The temporary shield needs nftables privileges and local confirmation to activate. Noqed never automatically disconnects a host, kills a process, edits a login policy or accepts observed changes as trusted.

## What to trust

- A trustworthy starting system and reviewed program files are essential. Protect the checkout, the interpreter, helpers and their parent directories. Never schedule a privileged job that runs from a user-writable checkout.
- The baseline contains paths, metadata and SHA-256 digests. Its checksum can detect accidental corruption. Anyone able to write as the owner can replace the reference and checksum. Keep an independent offline copy when stronger assurance is required.
- Processes, log records and configuration can change during a scan. A compromised administrator or kernel can hide evidence or disable monitoring. There is no tamper-proof event store or guarantee of complete coverage.
- A reported policy does not verify actual packet reachability. The temporary shield complements a maintained, persistent firewall. It has no outbound isolation, and existing connections can continue.
- Reports can reveal local paths, login activity counts, addresses and account IDs. Redact sensitive details before sharing. Avoid posting a full baseline, private credentials, system logs or unredacted output in a public issue.

For a suspected compromise, preserve the original reference and relevant logs, contain the affected host and seek independent verification before making repairs. For a defect in Noqed, use private GitHub vulnerability reporting if available or contact the repository owner privately with a minimal, sanitized reproduction.
