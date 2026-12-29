"""Turn observations into a short, read-only work list. No automatic repair."""
from .model import Finding


def prioritize(rows):
    urgent = {f.code: f for f in rows if f.level == "high"}
    queue = {f.code: f for f in rows if f.level in ("unknown", "review")}
    actions = []

    def add(code, group, title, advice, matches):
        if matches:
            level = next(l for l in ("high", "review", "unknown")
                         if any(f.level == l for f in matches))
            actions.append(Finding("plan." + code, group, level, title,
                                   " / ".join(f.title for f in matches), advice))

    def take(*names):
        return [queue.pop(k) for k in list(queue) if k in names]

    add("urgent", "Access", "Investigate high findings first",
        "Open ./noqed and inspect each HIGH finding. Preserve the current reference "
        "and logs. If access looks unauthorized, isolate the laptop from untrusted "
        "networks and investigate from a known-good system before making changes.",
        list(urgent.values()))
    add("drift", "Integrity", "Account for configuration changes",
        "Compare changed files with planned work and known-good copies. "
        "Run ./noqed verify on AC power. Keep the original baseline during investigation.",
        take("integrity.changed", "integrity.added", "integrity.removed", "integrity.invalid"))
    add("access", "Access", "Check sign-ins and account policy",
        "Inspect local users, SSH configuration, home permissions and recent sign-ins. "
        "Review the Access group before modifying any login policy.",
        take("auth.window", "auth.partial", "host.uid0", "host.file-modes", "host.user-access"))
    add("exposure", "Network", "Check services and inbound filtering",
        "Review sudo ss -lntup and the active firewall. Verify your permanent inbound "
        "policy from the local console. ./noqed shield previews temporary protection.",
        take("net.binds", "net.filter", "net.partial"))
    add("updates", "Updates", "Check package sources and updates",
        "Verify the clock, configured repositories and recent package activity. "
        "Use Trisquel's update tools and schedule a restart if required.",
        take("host.apt", "host.reboot"))
    add("storage", "Storage", "Verify protection against laptop loss",
        "Trace the backing storage of /, home and swap. Verify recovery media and "
        "a restore from an independent backup before changing storage.",
        take("host.root-crypt", "host.swap"))
    add("kernel", "Kernel", "Check the running kernel and confinement",
        "Review CPU mitigations, AppArmor and the Kernel group. Preview ./noqed harden "
        "and ./noqed persist separately. Unsupported controls need manual verification.",
        take("host.cpu", "host.apparmor", "host.isolation",
             *(k for k in queue if k.startswith("kernel."))))
    if "integrity.missing" in queue and not urgent:
        add("reference", "Integrity", "Establish a trusted reference",
            "After reviewing the system, run ./noqed init. For a separate inventory of "
            "privileged executables, also run ./noqed privilege init. Keep offline copies.",
            take("integrity.missing"))
    add("coverage", "System", "Resolve remaining coverage gaps",
        "Review the affected groups locally. A trusted administrator scan may expose more "
        "evidence. Keep user and root references separate.", list(queue.values()))
    if not actions:
        actions.append(Finding("plan.maintenance", "System", "info", "Schedule deeper verification",
                               "No outstanding items in this sample.",
                               "Confirm backups, run ./noqed verify and compare privileged "
                               "executables with ./noqed privilege check on AC power."))
    return actions
