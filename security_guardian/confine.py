"""Opt-in isolation of a noninteractive system tool using Bubblewrap and libseccomp."""
import errno
import os
import re
import selectors
import stat
import subprocess
import sys
import time
from contextlib import ExitStack
from pathlib import Path

from .model import Finding

_BWRAP = "/usr/bin/bwrap"
_LIB = "/lib/x86_64-linux-gnu/libseccomp.so.2"
_MAX_INPUT = 32 * 1024 * 1024
_MAX_OUTPUT = 1024 * 1024
_TIMEOUT = 120
_PROGRAM = re.compile(r"/(?:usr/)?bin/[a-zA-Z0-9_+][a-zA-Z0-9_.+-]*")
# Include the dynamic loader on both split and merged /usr installations.
_SYSTEM = ("/usr/bin", "/usr/lib", "/bin", "/lib", "/lib64")
_NETWORK = ("/etc/resolv.conf", "/etc/ssl/certs/ca-certificates.crt")


def _trusted(path, *, executable=False):
    """Accept files and their resolved directories only within system paths."""
    try:
        target = Path(path).resolve(strict=True)
    except RuntimeError:
        raise ValueError("Circular link in a system path") from None
    if executable and not _PROGRAM.fullmatch(str(target)):
        raise ValueError("Select a system program in /usr/bin or /bin")
    if not executable and target.parent != Path("/usr/lib/x86_64-linux-gnu") and (
            target.parent != Path("/lib/x86_64-linux-gnu")):
        raise ValueError("Unexpected libseccomp path")
    for directory in target.parents:
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid or info.st_mode & 0o022:
            raise ValueError("Unsafe system directory")
    info = target.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid or info.st_mode & 0o6022
            or (executable and not os.access(target, os.X_OK))):
        raise ValueError("Expected a root-owned, unprivileged system file")
    if executable:
        try:
            os.getxattr(target, "security.capability")
        except OSError as error:
            if error.errno != errno.ENODATA:
                raise
        else:
            raise ValueError("Executables with file capabilities are excluded")


def _available():
    if (sys.platform != "linux" or os.uname().machine != "x86_64"
            or sys.maxsize <= 2**32 or not hasattr(os, "memfd_create")):
        raise ValueError("This profile requires native amd64 Linux with memfd support")
    for path in (_BWRAP, _LIB):
        _trusted(path, executable=path == _BWRAP)
    for name in ("user/max_user_namespaces", "kernel/unprivileged_userns_clone"):
        try:
            with open("/proc/sys/" + name, "rb") as stream:
                if int(stream.read(32)) <= 0:
                    raise ValueError("Unprivileged user namespaces disabled")
        except FileNotFoundError:
            pass  # The distribution-specific switch is optional.


def scan():
    """Check prerequisites only. Never start a helper or probe a namespace on scan."""
    try:
        _available()
    except (ValueError, OSError):
        return [Finding("confine.available", "System", "info", "Optional CLI isolation unavailable",
                        "Check the amd64 Bubblewrap and libseccomp installation and user namespace policy.",
                        "See docs/confine.md. Keep existing kernel and AppArmor protections enabled.")]
    return [Finding("confine.available", "System", "info", "CLI isolation tools detected",
                    "Static check only. The kernel or local policy may still refuse a launch.",
                    "Preview with security-guardian confine -- /usr/bin/id. Run as a regular user.")]


def _validate(argv, network):
    if (not isinstance(argv, (list, tuple)) or not argv or len(argv) > 256
            or any(not isinstance(s, str) or "\0" in s for s in argv)
            or not _PROGRAM.fullmatch(argv[0])
            or sum(len(os.fsencode(s)) + 1 for s in argv) > 65536):
        raise ValueError("Expected -- /usr/bin/program [arguments] or -- /bin/program [arguments]")
    if type(network) is not bool:
        raise ValueError("Specify network access explicitly with --network")


def preview(argv, *, network=False, input_file=None):
    """Describe exposure without reading the input, echoing arguments or running code."""
    _validate(argv, network)
    files = ("One private read-only copy at /input." if input_file is not None
             else "No input file.")
    access = ("Host IPv4/IPv6 access, including local services and data transfer."
              if network else "No host network.")
    return [Finding("confine.preview", "System", "review" if network else "info",
                    "Confinement preview", f"{argv[0]} with a disposable home and /tmp. "
                    f"{files} {access} No interactive terminal.",
                    "Review the command. Add --apply before -- to run as a regular user.")] + scan()


def _memory(stack, name):
    fd = os.memfd_create(name, os.MFD_CLOEXEC)
    stack.callback(os.close, fd)
    if fd < 3:
        raise ValueError("Standard descriptors must be open")
    return fd


def _copy_input(stack, name):
    """Open without following links, including ancestors, and bound the private copy."""
    path = Path(name)
    if not path.name or ".." in path.parts or path.anchor == "//":
        raise ValueError("Use a regular input path without parent traversal")
    with ExitStack() as pins:
        def pin(part, flags, parent=None):
            fd = os.open(part, os.O_PATH | os.O_NOFOLLOW | flags, dir_fd=parent)
            pins.callback(os.close, fd)
            return fd

        parent = pin(path.anchor or ".", os.O_DIRECTORY)
        for part in path.parts[int(path.is_absolute()):-1]:
            parent = pin(part, os.O_DIRECTORY, parent)
        source = pin(path.name, 0, parent)
        meta = os.fstat(source)
        if not stat.S_ISREG(meta.st_mode) or not 0 <= meta.st_size <= _MAX_INPUT:
            raise ValueError("Input must be a regular file of at most 32 MiB")
        dest = _memory(stack, "security-guardian-input")
        remaining = meta.st_size
        # Reopen the pinned regular file, never the caller's mutable pathname.
        with open(f"/proc/self/fd/{source}", "rb", buffering=0) as src:
            while remaining:
                data = src.read(min(remaining, 65536))
                if not data or os.write(dest, data) != len(data):
                    raise OSError("Incomplete input copy")
                remaining -= len(data)
            after = os.fstat(src.fileno())
            if (src.read(1) or (after.st_dev, after.st_ino, after.st_ctime_ns, after.st_size)
                    != (meta.st_dev, meta.st_ino, meta.st_ctime_ns, meta.st_size)):
                raise ValueError("Input changed during copy")
        os.lseek(dest, 0, os.SEEK_SET)
        return dest


def _filter(fd, network):
    """Export a native-ABI filter for bwrap. Never install a filter on the caller."""
    try:
        import ctypes as c
    except ImportError:
        raise ValueError("Confinement needs Python ctypes") from None

    # Public libseccomp ABI from seccomp.h. Other ABIs use its default kill action.
    class Comparison(c.Structure):
        _fields_ = [("arg", c.c_uint), ("op", c.c_int),
                    ("datum_a", c.c_uint64), ("datum_b", c.c_uint64)]

    lib = c.CDLL(_LIB)
    ptr, integer, u32 = c.c_void_p, c.c_int, c.c_uint32

    def function(name, result, *args):
        entry = getattr(lib, "seccomp_" + name, None)
        if entry is None:
            raise ValueError("Incomplete libseccomp installation")
        entry.restype, entry.argtypes = result, list(args)
        return entry

    init = function("init", ptr, u32)
    release = function("release", None, ptr)
    resolve = function("syscall_resolve_name", integer, c.c_char_p)
    add = function("rule_add_array", integer, ptr, u32, integer, c.c_uint, c.POINTER(Comparison))
    export = function("export_bpf", integer, ptr, integer)
    allow, fail = 0x7fff0000, 0x00050000  # SCMP_ACT_ALLOW, SCMP_ACT_ERRNO
    lt, eq, gt, masked = 2, 4, 6, 7
    context = init(allow)
    if not context:
        raise OSError("Cannot initialize libseccomp")

    def reject(name, test=None, error=errno.EPERM):
        number = resolve(name.encode("ascii"))
        criterion = None if test is None else c.byref(Comparison(0, *test))
        if number < 0 or add(context, fail | error, number, int(test is not None), criterion):
            raise OSError("Cannot build syscall policy for " + name)

    try:
        for name in ("add_key", "request_key", "keyctl", "bpf", "perf_event_open", "userfaultfd",
                     "ptrace", "process_vm_readv", "process_vm_writev", "open_by_handle_at",
                     "io_uring_setup", "io_uring_enter", "io_uring_register", "mount", "umount2",
                     "setns", "unshare", "fork", "vfork"):
            reject(name)
        # Allow ordinary native threads. glibc falls back to clone on ENOSYS.
        reject("clone3", error=errno.ENOSYS)
        reject("clone", (masked, 0x00010000, 0))  # CLONE_THREAD required
        reject("clone", (masked, 0x10000000, 0x10000000))  # CLONE_NEWUSER forbidden
        if network:
            # A shared network namespace also shares abstract UNIX sockets.
            # Allow only AF_INET and AF_INET6, including for direct syscall users.
            reject("socket", (lt, 2))
            for family in range(3, 10):
                reject("socket", (eq, family))
            reject("socket", (gt, 10))
        else:
            reject("socket")
        if export(context, fd) or not os.fstat(fd).st_size:
            raise OSError("Cannot export the syscall policy")
        os.lseek(fd, 0, os.SEEK_SET)
    finally:
        release(context)


def _command(argv, network, policy, data):
    args = [_BWRAP, "--die-with-parent", "--new-session", "--unshare-user", "--unshare-pid",
            "--unshare-ipc", "--unshare-uts", "--unshare-cgroup", "--hostname", "security-guardian",
            "--cap-drop", "ALL", "--clearenv", "--setenv", "HOME", "/home/user",
            "--setenv", "PATH", "/usr/bin:/bin", "--setenv", "LC_ALL", "C.UTF-8",
            "--setenv", "TMPDIR", "/tmp", "--setenv", "TERM", "dumb"]
    if not network:
        args.append("--unshare-net")
    for path in _SYSTEM + (_NETWORK if network else ()):
        args.extend(["--ro-bind", path, path])
    args.extend(["--proc", "/proc", "--remount-ro", "/proc", "--dev", "/dev",
                 "--tmpfs", "/tmp", "--tmpfs", "/home", "--dir", "/home/user",
                 "--chdir", "/home/user"])
    if data is not None:
        args.extend(["--ro-bind-data", str(data), "/input"])
    return args + ["--remount-ro", "/", "--seccomp", str(policy), "--", *argv]


def _text(data):
    # Do not forward escape sequences, carriage returns, bidi controls or C1 bytes.
    return "".join(chr(b) if b == 10 or 32 <= b <= 126 else f"\\x{b:02x}" for b in data)


def _execute(command, descriptors):
    with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, close_fds=True, pass_fds=descriptors,
                          cwd="/", env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                          start_new_session=True) as child:
        deadline = time.monotonic() + _TIMEOUT
        output, errors = bytearray(), bytearray()
        try:
            with selectors.DefaultSelector() as poll:
                poll.register(child.stdout, selectors.EVENT_READ, output)
                poll.register(child.stderr, selectors.EVENT_READ, errors)
                while poll.get_map():
                    ready = poll.select(max(0, deadline - time.monotonic()))
                    if not ready or time.monotonic() >= deadline:
                        raise TimeoutError("The confined command exceeded its time limit")
                    for key, _ in ready:
                        block = os.read(key.fd, 16384)
                        if not block:
                            poll.unregister(key.fd)
                        key.data.extend(block)
                        if len(output) + len(errors) > _MAX_OUTPUT:
                            raise ValueError("Confined output exceeded 1 MiB")
            status = child.wait(timeout=max(0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            raise TimeoutError("The confined command exceeded its time limit") from None
        finally:
            if child.returncode is None:
                child.kill()  # --die-with-parent tears down the nested PID namespace.
    sys.stdout.write(_text(output))
    sys.stderr.write(_text(errors))
    return status if status >= 0 else 128 - status


def launch(argv, *, network=False, input_file=None):
    """Run once, without a shell. Any setup failure ends the attempt."""
    if (0 in os.getresuid() or len(set(os.getresuid())) != 1
            or 0 in os.getresgid() or len(set(os.getresgid())) != 1):
        raise PermissionError("Run confinement as a regular user, without sudo")
    _validate(argv, network)
    _available()
    _trusted(argv[0], executable=True)
    with ExitStack() as stack:
        policy = _memory(stack, "security-guardian-seccomp")
        _filter(policy, network)
        data = _copy_input(stack, input_file) if input_file is not None else None
        descriptors = (policy,) if data is None else (policy, data)
        return _execute(_command(argv, network, policy, data), descriptors)
