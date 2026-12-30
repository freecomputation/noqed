"""Exercise security-guardian between two unconnected-to-host Linux network namespaces."""
import os
import socket
import subprocess
import sys
import time
from contextlib import ExitStack
from pathlib import Path

# Documentation addresses on a private veth pair. There is no default route.
HOSTS = ("192.0.2.1", "2001:db8:1::1")
PORT = 19732


def link(*args):
    subprocess.run(["/usr/sbin/ip", *args], check=True, timeout=5)


def configure(device, last):
    link("link", "set", "lo", "up")
    link("link", "set", device, "up")
    link("addr", "add", f"192.0.2.{last}/30", "dev", device)
    link("-6", "addr", "add", f"2001:db8:1::{last}/64", "dev", device, "nodad")


def probe(family, proto, destination):
    channel = socket.socket(family, proto)
    channel.settimeout(1)
    try:
        channel.connect((destination, PORT))
        channel.sendall(b"test")
        return channel
    except socket.timeout:
        channel.close()
        return None


def client():
    print("ready", flush=True)
    retained = None
    responders = {}
    for line in sys.stdin:
        cmd = line.strip()
        if cmd == "configure":
            configure("nqclient", 2)
            for version, family, addr in [("4", socket.AF_INET, "192.0.2.2"),
                                          ("6", socket.AF_INET6, "2001:db8:1::2")]:
                for label, proto in [("tcp", socket.SOCK_STREAM), ("udp", socket.SOCK_DGRAM)]:
                    channel = socket.socket(family, proto)
                    channel.settimeout(2)
                    channel.bind((addr, PORT + 1))
                    if proto == socket.SOCK_STREAM:
                        channel.listen()
                    responders[label + version] = channel
        elif cmd.startswith("reply-"):
            channel = responders[cmd[6:]]
            if channel.type == socket.SOCK_STREAM:
                connection, _ = channel.accept()
                with connection:
                    connection.settimeout(1)
                    connection.sendall(connection.recv(4))
            else:
                packet, endpoint = channel.recvfrom(4)
                channel.sendto(packet, endpoint)
        elif cmd == "continue":
            retained.sendall(b"same")
        else:
            target = HOSTS[int(cmd.endswith("6"))]
            proto = socket.SOCK_STREAM if cmd.startswith("tcp") else socket.SOCK_DGRAM
            family = socket.AF_INET6 if ":" in target else socket.AF_INET
            sent = probe(family, proto, target)
            if cmd == "tcp-keep":
                retained = sent
            elif sent:
                sent.close()
        print("done", flush=True)


def ask(peer, command):
    peer.stdin.write(command + "\n")
    peer.stdin.flush()
    if peer.stdout.readline().strip() != "done":
        raise RuntimeError("Disconnected test peer")


def receive(server):
    try:
        if server.type == socket.SOCK_STREAM:
            conn, _ = server.accept()
            with conn:
                conn.settimeout(1)
                return conn.recv(4)
        return server.recv(4)
    except socket.timeout:
        return None


def exercise(peer, stack):
    # Import the code under test only after validating namespace separation.
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from security_guardian import shield, firewall
    from security_guardian.local import run
    from security_guardian.sensors import NFT

    def listener(family, proto, host):
        sock = stack.enter_context(socket.socket(family, proto))
        sock.settimeout(0.7)
        sock.bind((host, PORT))
        if proto == socket.SOCK_STREAM:
            sock.listen()
        return sock

    servers = {}
    for family, host, version in [(socket.AF_INET, HOSTS[0], "4"),
                                  (socket.AF_INET6, HOSTS[1], "6")]:
        servers["tcp" + version] = listener(family, socket.SOCK_STREAM, host)
        servers["udp" + version] = listener(family, socket.SOCK_DGRAM, host)

    def check(phase, delivery):
        for name, server in servers.items():
            ask(peer, name)
            if receive(server) != (b"test" if delivery else None):
                raise RuntimeError(f"Unexpected {name} delivery during {phase}")
        print(phase, "TCP/UDP delivery verified on IPv4 and IPv6", flush=True)

    def outgoing():
        for version, family, addr in [("4", socket.AF_INET, "192.0.2.2"),
                                      ("6", socket.AF_INET6, "2001:db8:1::2")]:
            for label, proto in [("tcp", socket.SOCK_STREAM), ("udp", socket.SOCK_DGRAM)]:
                with socket.socket(family, proto) as channel:
                    channel.settimeout(2)
                    channel.connect((addr, PORT + 1))
                    channel.sendall(b"ping")
                    ask(peer, "reply-" + label + version)
                    if channel.recv(4) != b"ping":
                        raise RuntimeError("Expected a reply to an outbound request")
        print("Outbound TCP and UDP with replies verified for IPv4 and IPv6", flush=True)

    check("Before filter", True)
    ask(peer, "tcp-keep")
    established = stack.enter_context(servers["tcp4"].accept()[0])
    established.settimeout(2)
    if established.recv(4) != b"test":
        raise RuntimeError("Missing initial message")
    for options in (["-c"], []):
        subprocess.run([NFT, *options, "-f", "-"], input=shield.RULES.encode(), check=True, timeout=5)
    shield.inspect_table(installing=True)
    check("During filter", False)
    outgoing()
    ask(peer, "continue")
    if established.recv(4) != b"same":
        raise RuntimeError("Established connection interrupted")
    loopback = listener(socket.AF_INET, socket.SOCK_STREAM, "127.0.0.1")
    with socket.create_connection(("127.0.0.1", PORT), timeout=1) as client_socket:
        client_socket.sendall(b"test")
        if receive(loopback) != b"test":
            raise RuntimeError("Loopback interrupted")
    print("Established TCP and loopback preserved", flush=True)
    shield.change(release=True)
    if shield.TABLE in run([NFT, "list", "tables"]):
        raise RuntimeError("Temporary table was not released")
    check("After release", True)

    # Exercise automatic expiry with the same rules and a short test-only lease.
    short = shield.RULES.replace("timeout 15m", "timeout 5s")
    if short.count("timeout 5s") != 2:
        raise RuntimeError("Unexpected timed set")
    subprocess.run([NFT, "-f", "-"], input=short.encode(), check=True, timeout=5)
    shield.inspect_table(installing=True)
    ask(peer, "udp4")
    if receive(servers["udp4"]) is not None:
        raise RuntimeError("Short filter was inactive before expiry")
    time.sleep(5)
    check("After kernel expiry", True)
    shield.change(release=True)

    firewall.preflight()
    for _ in range(2):
        if firewall.reconcile()[0].level == "high":
            subprocess.run([NFT, "-j", "-a", "-n", "list", "table", "inet", firewall.TABLE])
            raise RuntimeError("Workstation guard activation or read-back failed")
        if firewall.inspect_table() is None:
            raise RuntimeError("Missing workstation input table")
    check("Workstation guard", False)
    outgoing()
    if firewall.release()[0].level == "high":
        raise RuntimeError("Workstation guard could not be released")
    check("After workstation guard", True)


def main():
    mapping = Path("/proc/self/uid_map").read_text().split()
    if (len(sys.argv) != 2 or os.geteuid() != 0 or len(mapping) != 3 or
            mapping[0] != "0" or mapping[1] == "0" or mapping[2] != "1" or
            (sys.argv[1] != "peer" and not sys.argv[1].startswith("net:[")) or
            os.readlink("/proc/self/ns/net") == sys.argv[1] or
            {name for _, name in socket.if_nameindex()} != {"lo"}):
        raise SystemExit("Run contrib/check-shield.sh as an unprivileged user")
    if sys.argv[1] == "peer":
        client()
        return
    with ExitStack() as stack:
        peer = stack.enter_context(subprocess.Popen(
            ["unshare", "--net", sys.executable, "-I", "-u", __file__, "peer"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True))
        stack.callback(peer.terminate)
        if (peer.stdout.readline().strip() != "ready" or
                os.readlink(f"/proc/{peer.pid}/ns/net") == os.readlink("/proc/self/ns/net")):
            raise RuntimeError("Could not isolate test peer")
        link("link", "add", "nqserver", "type", "veth", "peer", "name", "nqclient",
             "netns", str(peer.pid))
        configure("nqserver", 1)
        ask(peer, "configure")
        exercise(peer, stack)


if __name__ == "__main__":
    main()
