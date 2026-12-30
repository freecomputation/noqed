"""Explicit system installation and controlled, offline application replacement."""
import fcntl
import hashlib
import json
import os
import pwd
import stat
import sys
import uuid
from contextlib import contextmanager
from pathlib import Path

from . import boot, bundle, guard, integrity, peripherals, persistence, privilege, units
from .engine import state_path
from .local import run
from .model import Finding

ROOT = Path("/")
STORE = ("usr", "local", "lib", "security-guardian")
SYSTEM = ("etc", "systemd", "system")
META = "install.json"
CURRENT = "security-guardian"
PREVIOUS = "security-guardian.previous"
MAX_SIZE = 4 * 1024 * 1024


def _item(code, title, evidence, advice="Use ./security-guardian status to check the services.", level="info"):
    return Finding("service." + code, "System", level, title, evidence, advice)


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _ctl(*args):
    return run(["/usr/bin/systemctl", "--system", "--no-pager", "--no-ask-password", *args],
               timeout=130 if args[0] in ("start", "restart", "stop") or "--now" in args else 20)


def _unit_info(name):
    raw = _ctl("show", name, "--property=ActiveState,SubState,UnitFileState,StatusText,"
               "FragmentPath,DropInPaths,NeedDaemonReload,Result,ExecMainCode,ExecMainStatus")
    return dict(line.split("=", 1) for line in raw.splitlines() if "=" in line)


def _read(fd, name, mode=0o644):
    try:
        meta = os.stat(name, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    if (not stat.S_ISREG(meta.st_mode) or stat.S_IMODE(meta.st_mode) != mode
            or meta.st_size > MAX_SIZE or meta.st_nlink != 1 or meta.st_uid != guard._ADMIN):
        raise ValueError(f"Untrusted installation file: {name}")
    with guard._file(fd, name) as source:
        with os.fdopen(os.dup(source), "rb") as stream:
            content = stream.read(MAX_SIZE + 1)
        if os.fstat(source).st_ino != meta.st_ino or len(content) != meta.st_size:
            raise ValueError(f"Unstable installation file: {name}")
        return content


def _write(fd, name, data, mode=0o644, *, expected=None):
    """Complete and sync the new file before publishing it inside a locked directory."""
    if not data or len(data) > MAX_SIZE:
        raise ValueError(f"Invalid size for {name}")
    temp = ".security-guardian-" + uuid.uuid4().hex
    handle = os.open(temp, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW,
                     0o600, dir_fd=fd)
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fchmod(stream.fileno(), mode)
            os.fsync(stream.fileno())
        if _read(fd, name, mode) != expected:
            raise ValueError(f"Refusing to overwrite an unexpected {name}")
        if expected is None:
            os.link(temp, name, src_dir_fd=fd, dst_dir_fd=fd)
        else:
            os.replace(temp, name, src_dir_fd=fd, dst_dir_fd=fd)
    finally:
        try:
            os.unlink(temp, dir_fd=fd)
        except FileNotFoundError:
            pass
    os.fsync(fd)


@contextmanager
def _locked(create=False):
    if os.geteuid() != guard._ADMIN:
        raise PermissionError("System management needs a local administrator")
    if not (ROOT / "run/systemd/system").is_dir():
        raise ValueError("This installation requires a running systemd system manager")
    if create:
        for i, part in enumerate(STORE):
            with guard._directory(ROOT, *STORE[:i]) as parent:
                try:
                    os.mkdir(part, 0o755, dir_fd=parent)
                    os.chmod(part, 0o755, dir_fd=parent)
                except FileExistsError:
                    pass
    with guard._directory(ROOT, *STORE) as app, guard._directory(ROOT, *SYSTEM) as system:
        fcntl.flock(app, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield app, system


def _manifest(uid, network, binary, previous=None):
    return json.dumps({"format": 1, "uid": uid, "firewall": network,
                       "sha256": _sha(binary), "backup": _sha(previous) if previous else None},
                      sort_keys=True).encode("ascii")


def _verify(app, system):
    metadata = _read(app, META)
    binary = _read(app, CURRENT, 0o755)
    if metadata is None or binary is None:
        raise ValueError("No complete installation found. Inspect /usr/local/lib/security-guardian")
    try:
        info = json.loads(metadata)
        uid, network = info["uid"], info["firewall"]
        previous = _read(app, PREVIOUS, 0o755)
        if type(network) is not bool or _manifest(uid, network, binary, previous) != metadata:
            raise ValueError
    except (TypeError, KeyError, RecursionError, ValueError):
        raise ValueError("The installed application or manifest has changed") from None
    for name, data in units.definitions(uid, network).items():
        if _read(system, name) != data:
            raise ValueError(f"{name} differs from this installer. Review it before proceeding")
    return uid, network, binary


def _account():
    raw = os.environ.get("SUDO_UID")
    if raw in (None, "0"):
        return None
    try:
        account = pwd.getpwuid(int(raw))
        if account.pw_uid <= 0 or account.pw_gid == 0 or not account.pw_dir.startswith("/"):
            raise ValueError
        return account.pw_uid
    except (KeyError, ValueError, OverflowError):
        raise ValueError("Cannot verify the invoking desktop account") from None


def _confirm_local():
    if not os.isatty(0) or any(os.getenv(k) for k in ("SSH_TTY", "SSH_CONNECTION", "SSH_CLIENT")):
        raise PermissionError("Use a local interactive console for permanent inbound filtering")
    print("New incoming SSH, LAN sharing and discovery can stop across reboots. "
          "Type LOCAL at the laptop to enable the workstation firewall.", file=sys.stderr)
    if input().strip() != "LOCAL":
        raise ValueError("Firewall setup cancelled")


def prepare_reference():
    """First explicit setup only. Never learn missing files during a monitoring pass."""
    state = state_path()
    existing = integrity.check(state)
    if any(r.code == "integrity.missing" for r in existing):
        existing = integrity.create(state)
    if any(r.code in ("integrity.invalid", "integrity.unavailable") for r in existing):
        raise ValueError("Inspect the existing integrity reference before setup")
    return existing


def _bootstrap(uid):
    results = prepare_reference()
    inventory = privilege.check(state_path())
    if any(r.code == "privilege.missing" for r in inventory):
        inventory = privilege.create(state_path())
    if any(r.code == "privilege.invalid" for r in inventory):
        raise ValueError("Inspect the privileged executable reference before setup")
    startup = boot.check(state_path())
    if any(r.code == "boot.missing" for r in startup):
        startup = boot.create(state_path())
    if any(r.code == "boot.invalid" for r in startup):
        raise ValueError("Review the existing boot reference before setup")
    extras = prepare_extra()
    _home(uid, "prepare-home")
    return results + inventory + startup + extras


def prepare_extra():
    """Enroll only missing 0.5 inventories when the operator explicitly requests it."""
    state = state_path()
    rows = []
    for name, inventory in (("persistence", persistence), ("peripherals", peripherals)):
        current = inventory.check(state)
        if any(r.code == name + ".invalid" for r in current):
            raise ValueError(f"Inspect the existing {name} reference before enrollment")
        if any(r.code == name + ".missing" for r in current):
            current = inventory.create(state)
        rows.extend(current)
    return rows


def enroll():
    with _locked() as (app, system):
        uid, network, installed = _verify(app, system)
        _check_units(uid, network)
        if installed != bundle.build():
            raise ValueError("Update the installed program before enrolling new references")
        rows = prepare_extra()
        _home(uid, "prepare-extra")
        if uid:
            rows.append(_item("account", "Desktop enrollment checked", f"Account UID {uid}.",
                              "Check ./security-guardian scan --brief for account-specific coverage."))
        return rows


def _home(uid, operation):
    if uid:
        # This subprocess never receives administrative privileges or the caller's environment.
        account = pwd.getpwuid(uid)
        try:
            run(["/usr/bin/setpriv", f"--reuid={uid}", f"--regid={account.pw_gid}",
                 "--clear-groups", "--no-new-privs", units.APP, operation], timeout=60)
        except OSError as exc:
            raise OSError("Desktop enrollment failed. Run ./security-guardian scan as the desktop user "
                          "and inspect ownership and permissions on ~/.local/state/security-guardian "
                          "and its parents. Check /usr/bin/setpriv.") from exc


def _unexpected_source(name, info):
    return (info.get("FragmentPath") != "/etc/systemd/system/" + name
            or bool(info.get("DropInPaths")) or info.get("NeedDaemonReload") == "yes")


def _check_units(uid, network):
    for name in units.definitions(uid, network):
        info = _unit_info(name)
        if _unexpected_source(name, info):
            raise ValueError(f"Unexpected systemd source or override for {name}")


def _health(names):
    for name in names:
        info = _unit_info(name)
        if info.get("ActiveState") != "active" or info.get("UnitFileState") != "enabled":
            raise ValueError(f"{name} is not active and enabled")


def _release(network):
    from . import enforce, firewall
    results = []
    operations = [("kernel", enforce.release)]
    if network:
        operations.insert(0, ("firewall", firewall.release))
    for name, action in operations:
        try:
            results.extend(action())
        except (OSError, ValueError) as error:
            results.append(_item("release." + name, f"Could not release {name} policy",
                                 str(error), "Review the local policy and retry disable.", "high"))
    return results


def _fresh(app, system, uid, network, binary):
    definitions = units.definitions(uid, network)
    for name in definitions:
        if _read(system, name) is not None or any(
                (ROOT / part / name).exists() for part in
                ("usr/lib/systemd/system", "lib/systemd/system", "run/systemd/system",
                 "usr/local/lib/systemd/system")):
            raise ValueError(f"{name} already exists. Refusing to replace another unit")
    if _read(app, PREVIOUS, 0o755) is not None or _read(app, CURRENT, 0o755) is not None:
        raise ValueError("An unmanaged installation exists. Inspect /usr/local/lib/security-guardian")
    created = []
    try:
        for fd, name, data, mode in [(app, CURRENT, binary, 0o755),
                                     *((system, n, b, 0o644) for n, b in definitions.items()),
                                     (app, META, _manifest(uid, network, binary), 0o644)]:
            _write(fd, name, data, mode)
            created.append((fd, name, data, mode))
    except (OSError, ValueError, KeyboardInterrupt):
        for fd, name, data, mode in reversed(created):
            if _read(fd, name, mode) == data:
                os.unlink(name, dir_fd=fd)
        raise


# Refuse to compete with an earlier installation. Never open its state,
# adopt its units, or create replacement baselines under the new name.
PREVIOUS_LAYOUT = (
    "usr/local/lib/noqed", "etc/systemd/system/noqed.service",
    "var/lib/noqed", "run/noqed-enforce", "etc/sysctl.d/90-noqed.conf",
)


def setup(network):
    from . import firewall, enforce
    if os.geteuid() != guard._ADMIN:
        raise PermissionError("Setup requires a local administrator")
    for marker in PREVIOUS_LAYOUT:
        try:
            (ROOT / marker).lstat()
        except FileNotFoundError:
            continue
        raise ValueError("Earlier installation found. Keep its original build and references.")
    if network:
        _confirm_local()
    with _locked(create=True) as (app, system):
        new = _read(app, META) is None
        if new:
            uid = _account()
        else:
            uid, selected, _ = _verify(app, system)
            if network != selected:
                raise ValueError("Setup must use the installed firewall choice. Check ./security-guardian status")
        if network:
            firewall.preflight(fresh=new)
        if new:
            _fresh(app, system, uid, network, bundle.build())
        _ctl("daemon-reload")
        _check_units(uid, network)
        names = units.enabled(uid)
        running = _unit_info(units.MAIN).get("ActiveState") == "active"
        if running:
            _health(names)
            return [_item("installed", "Already active", "No installation changes needed.")]
        policy_started = False
        try:
            _ctl("enable", *names)
            rows = _bootstrap(uid)
            policy_started = True
            rows.extend(enforce.reconcile())
            if network:
                applied = firewall.reconcile()
                if any(r.level == "high" for r in applied):
                    raise ValueError("Workstation input policy could not be verified")
                rows.extend(applied)
            _ctl("start", *names)
            _health(names)
        except (OSError, ValueError, KeyboardInterrupt) as exc:
            try:
                _ctl("disable", "--now", *names)
                if policy_started:
                    rollback = _release(network)
                    if any(r.level == "high" for r in rollback):
                        raise ValueError("Manual policy recovery required")
            except (OSError, ValueError) as recovery:
                raise OSError(f"Setup failed ({exc}). Inspect recovery failure ({recovery})") from exc
            raise OSError(f"Activation failed ({exc}). Files and references retained for review.") from exc
        return [_item("active", "Boot monitoring enabled", ", ".join(names))] + rows


def disable():
    with _locked() as (app, system):
        uid, network, _ = _verify(app, system)
        _check_units(uid, network)
        names = units.enabled(uid)
        _ctl("disable", "--now", *names)
        _ctl("stop", *[f"security-guardian-{task}.service" for task in units.TASKS])
        return [_item("disabled", "Boot monitoring stopped",
                      "Application, units and references retained. Independent boot profiles remain.",
                      "Restart with your original setup command.")] + _release(network)


def _switch(app, old, new, previous, uid, network):
    _write(app, PREVIOUS, old, 0o755, expected=previous)
    try:
        _write(app, CURRENT, new, 0o755, expected=old)
        _write(app, META, _manifest(uid, network, new, old),
               expected=_manifest(uid, network, old, previous))
    except (OSError, ValueError, KeyboardInterrupt):
        if _read(app, CURRENT, 0o755) == new:
            _write(app, CURRENT, old, 0o755, expected=new)
        if previous is not None:
            _write(app, PREVIOUS, previous, 0o755, expected=old)
        elif _read(app, PREVIOUS, 0o755) == old:
            os.unlink(PREVIOUS, dir_fd=app)
            os.fsync(app)
        raise


def update(*, rollback=False):
    """Never fetch code as root. Switch only to reviewed local code or the previous copy."""
    with _locked() as (app, system):
        uid, network, old = _verify(app, system)
        _check_units(uid, network)
        previous = _read(app, PREVIOUS, 0o755)
        new = previous if rollback else bundle.build()
        if new is None:
            raise ValueError("No previous application to restore")
        if new == old:
            return [_item("unchanged", "Application unchanged", "The selected copy is already installed.")]
        from . import usb_guard
        if usb_guard.pending(ROOT):
            raise ValueError("Release the USB hold before changing the installed program")
        running = [n for n in units.enabled(uid) if n.endswith(".service")
                   and _unit_info(n).get("ActiveState") == "active"]
        _switch(app, old, new, previous, uid, network)
        try:
            run([units.APP, "--version"])
            if running:
                _ctl("restart", *running)
                _health(running)
        except (OSError, ValueError, KeyboardInterrupt) as exc:
            _switch(app, new, old, old, uid, network)
            if previous is not None:
                _write(app, PREVIOUS, previous, 0o755, expected=new)
            elif _read(app, PREVIOUS, 0o755) == new:
                os.unlink(PREVIOUS, dir_fd=app)
                os.fsync(app)
            _write(app, META, _manifest(uid, network, old, previous),
                   expected=_manifest(uid, network, old, new))
            if running:
                _ctl("restart", *running)
                _health(running)
            raise OSError(f"Update failed ({exc}). The prior application was restored.") from exc
        return [_item("updated", "Previous application restored" if rollback else "Application updated",
                      "Installed SHA-256 " + _sha(new) + ". Existing references were preserved.")]


def _installed_files():
    with guard._directory(ROOT, *STORE) as app, guard._directory(ROOT, *SYSTEM) as system:
        return _verify(app, system)


def installation():
    """Check root-owned files from each monitor without a systemd round trip."""
    try:
        _installed_files()
    except (ValueError, OSError) as exc:
        return [_item("integrity", "Automatic defense files unverified", str(exc),
                      "Inspect the installation and compare it to a trusted copy. "
                      "An update in progress can briefly affect this check.", "high")]
    return []


def _maintenance_result(name, info):
    """Distinguish a completed review from a high finding or crashed job."""
    if info.get("ActiveState") != "failed":
        return []
    review = (info.get("Result") == "exit-code" and info.get("ExecMainCode") == "1"
              and info.get("ExecMainStatus") == "3")
    title = "Scheduled review has findings" if review else "Scheduled verification needs attention"
    return [_item(name, title, name, "Inspect sudo journalctl -u " + name + ".",
                  "review" if review else "high")]


def status():
    try:
        uid, network, binary = _installed_files()
    except FileNotFoundError:
        return [_item("absent", "System service is not installed", "Interactive checks remain available.",
                      "Preview the options with ./security-guardian setup.", "unknown")]
    except (ValueError, OSError) as error:
        return [_item("unverified", "Installation unverified", str(error),
                      "Inspect installed files and permissions locally.", "unknown")]
    try:
        _check_units(uid, network)
    except (ValueError, OSError) as error:
        return [_item("source", "Loaded service definitions unverified", str(error),
                      "Inspect systemctl cat and systemctl show for the affected unit.", "high")]
    rows = [_item("binary", "Verified installed files",
                  f"Workstation firewall {'selected' if network else 'not selected'}. "
                  f"Desktop monitor {'selected' if uid else 'not selected'}. "
                  "SHA-256 " + _sha(binary))]
    for name in units.enabled(uid):
        info = _unit_info(name)
        active = info.get("ActiveState") == "active" and info.get("UnitFileState") == "enabled"
        label = info.get("StatusText", "")
        level = "ok" if active else "high"
        if active and label.startswith("Degraded"):
            level = "review" if "| 0 high," in label else "high"
        rows.append(_item(name, name, " / ".join(filter(None, [
            info.get("ActiveState"), info.get("UnitFileState"), label])),
            "Inspect sudo journalctl -u " + name + " -b.", level))
    for task in units.TASKS:
        name = f"security-guardian-{task}.service"
        rows.extend(_maintenance_result(name, _unit_info(name)))
    return rows


def preview(command, network=False):
    text = {
        "setup": ("Start a boot service, monitor the invoking desktop account when using sudo, "
                  "record missing system, boot, privilege, startup and device references, enforce kernel and IPv4 redirect, source-route and SYN-cookie policies, and schedule deeper checks."
                  + (" Block unsolicited inbound TCP and UDP across reboots." if network else
                     " Existing firewall rules remain in control.")),
        "enroll": "Establish only missing USB and startup references for root and the installed desktop account. Verify current devices and files independently first.",
        "disable": "Stop services and timers. Release managed rules and restore eligible same-boot controls.",
        "update": "Replace the installed application with this local build, keeping one previous copy.",
        "rollback": "Restore the previous installed application and restart active monitoring.",
    }
    extra = " --firewall" if network else ""
    return [_item("preview", command.capitalize() + " preview", text[command],
                  "Review docs/service.md and the source first. To proceed, run sudo ./security-guardian "
                  + command + " --apply" + extra + ".")]


def supervision():
    """Propagate system guard and timer failures into the desktop and console."""
    watched = [units.MAIN] + [f"security-guardian-{t}.{s}" for t in units.TASKS for s in ("timer", "service")]
    advice = "Run ./security-guardian status and inspect the system journal for the affected service."
    try:
        raw = _ctl("show", "--property=Id,ActiveState,UnitFileState,StatusText,"
                   "FragmentPath,DropInPaths,NeedDaemonReload,Result,ExecMainCode,ExecMainStatus",
                   *watched)
        results = {}
        for block in raw.strip().split("\n\n"):
            data = dict(line.split("=", 1) for line in block.splitlines() if "=" in line)
            results[data["Id"]] = data
        if set(results) != set(watched):
            raise ValueError("Incomplete service status")
        findings = []
        for name in watched:
            state = results[name]["ActiveState"]
            if _unexpected_source(name, results[name]):
                findings.append(_item("source." + name, "Service definition needs review",
                                      name, advice, "high"))
            if name == units.MAIN or name.endswith(".timer"):
                if state != "active" or results[name].get("UnitFileState") != "enabled":
                    findings.append(_item(name, "Automatic protection inactive", name, advice, "high"))
                elif name == units.MAIN:
                    text = results[name].get("StatusText", "")
                    severity = "info"
                    if text.startswith("Degraded"):
                        severity = "review" if "| 0 high," in text else "high"
                    findings.append(_item(name, "System coordinator", text or "Service active.",
                                          advice, severity))
            else:
                findings.extend(_maintenance_result(name, results[name]))
        return findings
    except (OSError, ValueError, KeyError):
        return [_item("visibility", "System coordinator status unavailable",
                      "Unable to inspect automatic protection.", advice, "unknown")]
