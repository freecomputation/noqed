"""Read-only USB function inventory. No serials, names, MACs or device I/O."""
import json
import os
import re
import stat
from collections import Counter
from pathlib import Path

from . import guard, integrity as files
from .model import Finding

_KIND = "security-guardian-peripherals-1"
_LIMIT = 256
_HUB = re.compile(r"usb[1-9][0-9]{0,3}")
_USB = re.compile(r"([1-9][0-9]{0,3})-([0-9]{1,3}(?:\.[0-9]{1,3}){0,6})(:[0-9]{1,3}\.[0-9]{1,3})?")
_PCI = re.compile(r"[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]")
_PROFILE = re.compile(r"[0-9a-f]{10}(?:/[0-9a-f]{6}[01])*")
_REVIEW = ("Confirm expected hardware and any new functions locally. Disconnect unexpected "
           "devices if safe. Only replace a reference on a trusted system.")


def _row(code, level, title, evidence, advice=_REVIEW):
    return Finding("peripherals." + code, "System", level, title, evidence, advice)


def _links(bus, kind):
    """Interpret only kernel bus links, never follow a link from the filesystem."""
    result = {}
    with os.scandir(bus) as entries:
        for entry in entries:
            name = entry.name
            valid = (_HUB.fullmatch(name) or _USB.fullmatch(name)
                     if kind == "usb" else _PCI.fullmatch(name))
            if not valid or len(result) >= _LIMIT or not entry.is_symlink():
                raise ValueError("Invalid or oversized bus directory")
            parts = os.readlink(name, dir_fd=bus).split("/")
            if (parts[:4] != ["..", "..", "..", "devices"] or parts[-1] != name
                    or not 5 <= len(parts) <= 32
                    or any(p in (".", "..") or not re.fullmatch(r"[a-zA-Z0-9_.:+-]{1,96}", p)
                           for p in parts[4:])):
                raise ValueError("Invalid sysfs bus link")
            result[name] = parts[4:]
    return result


def _attr(fd, key, pattern):
    with guard._file(fd, key) as stream:
        value = os.read(stream, 32)
    if len(value) >= 32 or not re.fullmatch(pattern, value.strip()):
        raise ValueError("Unexpected sysfs attribute")
    return value.strip().decode("ascii").lower()


def _interface(fd):
    descriptor = "".join(_attr(fd, item, rb"[0-9a-fA-F]{2}") for item in
                         ("bInterfaceClass", "bInterfaceSubClass", "bInterfaceProtocol"))
    # A vendor-specific interface can also own a network device. Do not open
    # the directory or read interface names, addresses or traffic counters.
    try:
        if not stat.S_ISDIR(os.stat("net", dir_fd=fd, follow_symlinks=False).st_mode):
            raise ValueError("Unexpected network child")
        network = True
    except FileNotFoundError:
        network = descriptor[:4] in ("0206", "020d", "020e") or descriptor == "e00103"
    return descriptor + str(int(network))


def _inventory(root):
    profiles, defaults = [], []
    blocked_devices = blocked_interfaces = 0
    with guard._directory(root, "sys", "bus", "usb", "devices") as bus:
        links = _links(bus, "usb")
        children = {}
        for name, parts in links.items():
            if _HUB.fullmatch(name):
                with guard._directory(root, "sys", "devices", *parts) as fd:
                    defaults.append(_attr(fd, "authorized_default", rb"[012]") +
                                    _attr(fd, "interface_authorized_default", rb"[01]"))
                continue
            number, ports, interface = _USB.fullmatch(name).groups()
            if interface and ports != "0":
                parent = name.split(":")[0]
                children.setdefault(parent, []).append(name)
            elif "." in ports:
                parent = name.rsplit(".", 1)[0]
            else:
                parent = "usb" + number
            if links.get(parent) != parts[:-1] or (ports == "0" and not interface):
                raise ValueError("USB topology changed or incomplete")

        for name, parts in links.items():
            if _HUB.fullmatch(name) or ":" in name:
                continue
            with guard._directory(root, "sys", "devices", *parts) as fd:
                if _attr(fd, "authorized", rb"[01]") == "0":
                    blocked_devices += 1
                    continue
                model = (_attr(fd, "idVendor", rb"[0-9a-fA-F]{4}") +
                         _attr(fd, "idProduct", rb"[0-9a-fA-F]{4}") +
                         _attr(fd, "bDeviceClass", rb"[0-9a-fA-F]{2}"))
                count = int(_attr(fd, "bNumInterfaces", rb"[0-9]{1,3}"))
                if count != len(children.get(name, ())):
                    raise ValueError("USB interface count changed or incomplete")
                functions = []
                for child in children.get(name, ()):
                    with guard._directory(root, "sys", "devices", *links[child]) as sub:
                        if _attr(sub, "authorized", rb"[01]") == "0":
                            blocked_interfaces += 1
                            continue
                        functions.append(_interface(sub))
                if _attr(fd, "authorized", rb"[01]") != "1":
                    raise ValueError("USB authorization changed")
                profiles.append("/".join([model] + sorted(functions)))
        if links != _links(bus, "usb"):
            raise ValueError("USB topology unstable")
    data = {"kind": _KIND, "uid": os.geteuid(),
            "profiles": sorted(profiles), "defaults": sorted(defaults)}
    return data, blocked_devices, blocked_interfaces


def _firewire(root):
    # Positive evidence only. A PCI class does not establish the state of DMA.
    try:
        with guard._directory(root, "sys", "bus", "pci", "devices") as bus:
            devices = _links(bus, "pci")
        for parts in devices.values():
            with guard._directory(root, "sys", "devices", *parts) as fd:
                if _attr(fd, "class", rb"0x[0-9a-fA-F]{6}").startswith("0x0c00"):
                    return [_row("firewire", "info", "FireWire controller present",
                                 "PCI class 0c00 observed. External DMA exposure is unverified.",
                                 "Avoid untrusted FireWire accessories. Review firmware settings "
                                 "and physical access if the port is unused.")]
    except (OSError, ValueError):
        pass
    return []


def _quantity(count, unit):
    return f"{count} {unit}" + ("" if count == 1 else "s")


def _summary(profiles):
    functions = [item for profile in profiles for item in profile.split("/")[1:]]
    network = sum(item.endswith("1") for item in functions)
    composite = sum(profile.count("/") > 1 for profile in profiles)
    return (f"{_quantity(len(profiles), 'device')}, {_quantity(len(functions), 'interface')} "
            f"({sum(item.startswith('03') for item in functions)} HID, "
            f"{_quantity(network, 'network indicator')}, "
            f"{sum(item.startswith('08') for item in functions)} storage). "
            f"{_quantity(composite, 'composite device')}.")


def _policy(defaults):
    return (sum(item[0] == "1" for item in defaults),
            sum(item[0] == "2" for item in defaults),
            sum(item[1] == "1" for item in defaults))


def _scan(root):
    rows = _firewire(root)
    try:
        data, blocked, disabled = _inventory(root)
    except (ValueError, OSError):
        rows.append(_row("unavailable", "unknown", "USB inventory incomplete",
                         "USB sysfs is unavailable, incomplete, unstable or outside scan limits.",
                         "Check access and retry after device changes settle. No reference was updated."))
        return None, rows
    hubs = len(data["defaults"])
    auto, internal, interfaces = _policy(data["defaults"])
    rows.extend([
        _row("inventory", "info", "Authorized USB inventory", _summary(data["profiles"]) +
             f" Excluded {_quantity(blocked, 'unauthorized device')} and "
             f"{_quantity(disabled, 'unauthorized interface')}."),
        _row("policy", "info", "USB authorization defaults",
             f"{_quantity(hubs, 'root hub')}. New devices allowed on {auto}, internal only on {internal}, "
             f"blocked on {hubs - auto - internal}. Interfaces allowed by default on {interfaces}.",
             "Kernel defaults and current authorizations can differ. Review any device manager policy."),
    ])
    return data, rows


def _load(directory):
    before = os.stat(files._FILE, dir_fd=directory, follow_symlinks=False)
    files._private_file(before)
    with os.fdopen(os.open(files._FILE, files._READ, dir_fd=directory), "rb") as stream:
        files._private_file(os.fstat(stream.fileno()))
        raw = stream.read(16385)
        if len(raw) > 16384 or files._identity(os.fstat(stream.fileno())) != files._identity(before):
            raise ValueError("USB reference unstable or oversized")
    try:
        data = json.loads(raw)["snapshot"]
        if (files._encode(data) != raw or set(data) != {"uid", "kind", "profiles", "defaults"}
                or type(data["uid"]) is not int or data["uid"] != os.geteuid() or data["kind"] != _KIND
                or not isinstance(data["profiles"], list) or not isinstance(data["defaults"], list)
                or not all(_PROFILE.fullmatch(p) for p in data["profiles"])
                or not all(re.fullmatch("[012][01]", d) for d in data["defaults"])
                or sum(1 + p.count("/") for p in data["profiles"]) + len(data["defaults"]) > _LIMIT):
            raise ValueError
        return data
    except (KeyError, TypeError, RecursionError, ValueError, OverflowError):
        raise ValueError("Invalid USB reference") from None


def create(state, *, replace=False, root=Path("/")):
    """Store only numeric device models, interface descriptors and policy counts."""
    data, rows = _scan(root)
    if data is None:
        return rows
    with files._directory(state, private=True, create=True):
        with files._directory(Path(state) / "peripherals", private=True, create=True) as directory:
            try:
                files._publish(directory, data, replace)
            except FileExistsError:
                raise ValueError("Reference exists. Review security-guardian devices check before "
                                 "security-guardian devices init --replace.") from None
    rows.append(_row("saved", "info", "USB reference saved", _summary(data["profiles"]),
                     "Check as the same user. Device descriptors can be imitated."))
    return rows


def check(state, *, root=Path("/")):
    """Compare authorized function inventories without learning new devices."""
    current, rows = _scan(root)
    try:
        with files._directory(state, private=True):
            with files._directory(Path(state) / "peripherals", private=True) as directory:
                previous = _load(directory)
    except FileNotFoundError:
        rows.append(_row("missing", "unknown", "No USB reference", "No inventory for this account.",
                         "Inspect connected hardware on a trusted host before running security-guardian devices init."))
        return rows
    except (OSError, ValueError):
        rows.append(_row("invalid", "unknown", "Cannot trust USB reference",
                         "The private reference is inaccessible, damaged or incompatible.",
                         "Check the saved file and its ownership independently."))
        return rows
    if current is None:
        return rows
    old, new = Counter(previous["profiles"]), Counter(current["profiles"])
    extras = list((new - old).elements())
    if extras:
        previous_models = {p.split("/")[0] for p in old}
        changed = len(previous_models & {p.split("/")[0] for p in extras if p not in old})
        rows.append(_row("added", "review", "New or changed authorized USB functions",
                         _summary(extras) + f" Changed profiles on {_quantity(changed, 'known model')}."))
    prior = _policy(previous["defaults"])
    now = _policy(current["defaults"])
    if now[0] > prior[0] or sum(now[:2]) > sum(prior[:2]) or now[2] > prior[2]:
        rows.append(_row("relaxed", "review", "More permissive USB defaults observed",
                         "More root hubs now allow new devices, internal devices or interfaces by default.",
                         "Confirm changes to USB controller inventory and authorization policy."))
    if not extras:
        rows.append(_row("match", "ok", "No unfamiliar USB functions observed",
                         "Current authorized profiles fit the reference. Disconnected devices are ignored.",
                         "A descriptor match cannot establish device identity."))
    return rows
