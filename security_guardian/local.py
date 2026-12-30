"""Bounded, non-interactive execution of fixed system utilities."""
import os
import selectors
import signal
import subprocess
import time


def run(argv, *, data=b"", timeout=3.0, limit=512 * 1024):
    """Return UTF-8 output or raise. Never invoke a shell, PATH lookup or pager."""
    if not os.path.isabs(argv[0]) or len(data) > 4096:
        raise ValueError("Expected an absolute system command and a short request")
    with subprocess.Popen(
        argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        cwd="/", start_new_session=True,
        env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C",
             "SYSTEMD_COLORS": "0", "SYSTEMD_PAGER": "cat"},
    ) as child, selectors.DefaultSelector() as poll:
        deadline = time.monotonic() + timeout
        result = bytearray()
        errors = bytearray()
        try:
            if data:
                child.stdin.write(data)
            child.stdin.close()
            poll.register(child.stdout, selectors.EVENT_READ, result)
            poll.register(child.stderr, selectors.EVENT_READ, errors)
            while poll.get_map():
                ready = poll.select(max(0, deadline - time.monotonic()))
                if not ready or time.monotonic() >= deadline:
                    raise TimeoutError("Local query timed out")
                for key, _ in ready:
                    chunk = os.read(key.fd, 16384)
                    if not chunk:
                        poll.unregister(key.fd)
                        continue
                    key.data.extend(chunk)
                    if len(result) + len(errors) > limit:
                        raise OSError("Local query exceeded the output limit")
            try:
                status = child.wait(timeout=max(0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                raise TimeoutError("Local query timed out") from None
            if status:
                # Stderr may contain local paths, journal entries or rule contents.
                raise OSError(f"{os.path.basename(argv[0])} exited with status {status}")
            return result.decode("utf-8")
        finally:
            if child.returncode is None:
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
