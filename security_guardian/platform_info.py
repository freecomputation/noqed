"""Minimal platform evidence with fixed labels and aggregate mount counts."""
import re
import shlex
from pathlib import Path
from typing import List

from .host import _Unavailable, _read
from .model import Finding

# Report a recognized request, never infer how a particular kernel resolved it.
_OVERRIDES = frozenset("""
mitigations=off noexec=off noexec32=off nokaslr nopti pti=off nosmep nosmap
nospectre_v1 nospectre_v2 spectre_v2=off spec_store_bypass_disable=off
nospec_store_bypass_disable l1tf=off mds=off tsx_async_abort=off retbleed=off
""".split())
_DISTROS = {"trisquel": "Trisquel GNU/Linux", "debian": "Debian GNU/Linux",
            "ubuntu": "Ubuntu", "guix": "Guix System", "linuxmint": "Linux Mint"}
_MODELS = {"x200": "ThinkPad X200", "x200s": "ThinkPad X200s",
           "x200 tablet": "ThinkPad X200 Tablet", "x200t": "ThinkPad X200 Tablet"}


def _value(root, path, limit=512):
    try:
        return _read(root, path, limit).strip()
    except (OSError, _Unavailable):
        return ""


def _hardware(root):
    def dmi(key):
        return _value(root, "sys/class/dmi/id/" + key).lower()

    vendor = {"lenovo": "Lenovo", "ibm": "IBM"}.get(dmi("sys_vendor"), "")
    model = ""
    for name in ("product_version", "product_name", "board_name"):
        value = re.sub(r"^(?:lenovo +)?(?:thinkpad +)?", "", dmi(name))
        if value in _MODELS:
            model = _MODELS[value]
            break
    firmware = dmi("bios_vendor") + " " + dmi("bios_version")
    words = set(re.findall("[a-z0-9]+", firmware))
    labels = [brand for brand in ("Libreboot", "coreboot", "SeaBIOS") if brand.lower() in words]
    return " ".join(filter(None, (vendor, model))), ", ".join(labels)


def _distribution(root):
    release = (_value(root, "etc/os-release", 16384) or
               _value(root, "usr/lib/os-release", 16384))
    values = {}
    for line in release.splitlines():
        key, _, value = line.partition("=")
        if key in ("ID", "VERSION_ID"):
            values[key] = value.strip("\"'")
    name = _DISTROS.get(values.get("ID", "").lower())
    if not name:
        return ""
    version = values.get("VERSION_ID", "")
    return name + (" " + version if re.fullmatch(r"[0-9]{1,2}(?:\.[0-9]{1,2}){0,2}", version) else "")


def _kernel(root):
    raw = _value(root, "proc/sys/kernel/osrelease").lower()
    version = re.match(r"[0-9]{1,2}\.[0-9]{1,3}(?:\.[0-9]{1,4})?(?=$|[-+._])", raw)
    if not version:
        return "Kernel version unavailable"
    label = "Linux " + version.group()
    suffix = re.match(r"-(?:[0-9]{1,4}-)?(?:generic|amd64|lowlatency|gnu[0-9]?|linux-libre|libre)(?=$|[-+._])",
                      raw[version.end():])
    if suffix:
        label += suffix.group()
    if re.search(r"(?:^|[-+._])(?:gnu[0-9]?|libre)(?=$|[-+._])", raw):
        label += " (Linux-libre naming hint)"
    return label


def machine(root=Path("/")) -> str:
    """Return a short console header made exclusively of recognized labels."""
    root = Path(root).resolve()
    hardware, _ = _hardware(root)
    if "ThinkPad" in hardware:
        hardware = hardware[hardware.index("ThinkPad"):]
    return " / ".join(filter(None, (hardware, _distribution(root) or "Linux")))


def _identity(root):
    hardware, firmware = _hardware(root)
    hardware = hardware or "Hardware label unavailable"
    firmware = f"DMI reports {firmware}" if firmware else "No recognized DMI firmware label"
    distribution = _distribution(root) or "Distribution label unavailable"
    return Finding("platform.identity", "System", "info", "Platform labels",
                   f"{hardware}. {firmware}. {distribution}. {_kernel(root)}.",
                   "Labels cannot verify firmware, boot integrity or kernel provenance. "
                   "Compare against your trusted build and distribution records.")


def _boot(root):
    cpu = _value(root, "proc/cpuinfo", 262144)
    flags = [line.split(":", 1)[1].split() for line in cpu.splitlines()
             if line.partition(":")[0].strip() == "flags" and ":" in line]
    nx = ("NX is listed in every reported CPU flags line." if flags and all("nx" in f for f in flags)
          else "NX support is inconclusive from the reported flags.")
    line = _value(root, "proc/cmdline", 16384)
    detected = set()
    try:
        tokens = shlex.shlex(line, posix=True)
        tokens.whitespace_split = True
        tokens.commenters = ""
        for token in tokens:
            if token == "--":
                break
            if token in _OVERRIDES:
                detected.add(token)
    except ValueError:
        line = ""
    if detected:
        level, message = "high", "Boot options requesting reduced protections include " + ", ".join(sorted(detected))
    elif not line:
        level, message = "unknown", "Boot parameters unavailable or incomplete"
    else:
        level, message = "info", "No selected protection override observed"
    return Finding("platform.boot", "System", level, "Boot options and NX",
                   message + ". " + nx,
                   "Compare the boot entry with your intended configuration and check the "
                   "running kernel's CPU mitigation report. Option support varies by version.")


def _removable(root, device):
    node = (root / "sys/dev/block" / device).resolve(strict=True)
    node.relative_to(root / "sys")
    if re.fullmatch("[1-9][0-9]{0,8}", _value(root, node / "partition", 32)):
        node = node.parent
        node.relative_to(root / "sys")
    return _value(root, node / "removable", 32)


def _media(root):
    mounts = _value(root, "proc/self/mountinfo", 524288).splitlines()
    cache = {}
    missing = not mounts or len(mounts) > 2048
    total = suid = dev = 0
    for line in mounts[:2048]:
        fields = line.split()
        if (len(fields) < 10 or "-" not in fields[6:] or
                not re.fullmatch("[0-9]{1,7}:[0-9]{1,7}", fields[2])):
            missing = True
            continue
        device = fields[2]
        if device.startswith("0:"):
            continue  # No direct block device identified.
        if device not in cache:
            if len(cache) >= 64:
                missing = True
                continue
            try:
                cache[device] = _removable(root, device)
            except (OSError, ValueError, RuntimeError):
                cache[device] = ""
        if cache[device] not in ("0", "1"):
            missing = True
        if cache[device] == "1":
            options = fields[5].split(",")
            total += 1
            suid += "nosuid" not in options
            dev += "nodev" not in options
    detail = f"{total} mounts marked removable, {suid} missing nosuid, {dev} missing nodev."
    if missing:
        detail += " Some mount or device data could not be checked."
    level = "review" if suid or dev else ("unknown" if missing else "info")
    return Finding("platform.media", "System", level, "Removable media mount options", detail,
                   "Review removable media with findmnt. Prefer nosuid and nodev for data media. "
                   "Some USB disks and encrypted volumes lack a visible removable flag.")


def scan(root=Path("/")) -> List[Finding]:
    root = Path(root).resolve()
    return [_identity(root), _boot(root), _media(root)]
