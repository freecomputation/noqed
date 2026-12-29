#!/bin/bash
# Executes exclusively inside the disposable image built by check-vm.sh.
set -euo pipefail
[[ $EUID == 0 && $0 == /opt/fixture/guest && $(systemd-detect-virt --vm) == qemu ]] || exit 2
stage=$(sed -n 's/.*noqed.fixture=\([a-z]*\).*/\1/p' /proc/cmdline)
[[ $stage == enroll || $stage == restart ]] || exit 2
finish() {
    rc=$?
    trap - EXIT
    set +e
    if (( rc )); then
        echo "NOQED-VM-FAIL $stage"
        systemctl --no-pager status noqed.service noqed-home.service
        journalctl --no-pager -b -u noqed.service -u noqed-home.service -u 'noqed-usb-*' -n 35
        ls -ld /usr/local /usr/local/lib /etc/systemd/system
    else
        echo "NOQED-VM-PASS $stage"
    fi
    sync
    systemctl --no-block poweroff
    exit "$rc"
}
trap finish EXIT
trap 'echo "Guest check failed at line $LINENO" >&2' ERR
cd /opt/fixture
app=/usr/local/lib/noqed/noqed
field() {
    systemctl show "$1" --value --property="$2"
}
check_state() {
    for unit in noqed.service noqed-home.service noqed-privilege.timer noqed-packages.timer; do
        systemctl is-enabled --quiet "$unit"
        systemctl is-active --quiet "$unit"
    done
    runuser -u desktop -- "$app" status --json > /run/status.json || test $? -eq 1
    python3 - <<'PY'
import json
rows = json.load(open("/run/status.json"))["findings"]
for r in rows:
    print(r["code"], r["level"], r["evidence"])
assert {"service.binary", "service.noqed.service", "service.noqed-home.service",
        "service.noqed-packages.timer", "service.noqed-privilege.timer"} <= {r["code"] for r in rows}
assert not any(r["level"] == "high" or "controls unconfirmed" in r["evidence"]
               or "Firewall unconfirmed" in r["evidence"] for r in rows)
PY
    nft list table inet noqed_input >/dev/null
    test "$(sysctl -n net.ipv4.conf.all.send_redirects)" = 0
    test "$(sysctl -n kernel.randomize_va_space)" = 2
    pid=$(field noqed.service MainPID)
    grep -Eq '^NoNewPrivs:[[:space:]]+1' "/proc/$pid/status"
    grep -Eq '^Seccomp:[[:space:]]+2' "/proc/$pid/status"
    test "$(stat -c %u "/proc/$(field noqed-home.service MainPID)")" = "$(id -u desktop)"
}
if [[ $stage == enroll ]]; then
    useradd -m desktop
    # Emulate sudo's UID handoff and the local TTY confirmation in the guest.
    export SUDO_UID=$(id -u desktop)
    printf 'LOCAL\n' | script -qec './noqed setup --apply --firewall' /dev/null
    check_state
    test -s /home/desktop/.local/state/noqed/baseline.json
    test -s /var/lib/noqed/boot/baseline.json
    for state in /var/lib/noqed /home/desktop/.local/state/noqed; do
        test -s "$state/persistence/baseline.json"
        test -s "$state/peripherals/baseline.json"
    done
    sha256sum /var/lib/noqed/{persistence,peripherals}/baseline.json \
        /home/desktop/.local/state/noqed/{persistence,peripherals}/baseline.json \
        /var/lib/noqed/boot/baseline.json /var/lib/noqed/baseline.json /home/desktop/.local/state/noqed/baseline.json \
        "$app" > /opt/fixture/original.sha256
else
    check_state
    sha256sum --check original.sha256
    "$app" enroll --apply >/dev/null
    sha256sum --check original.sha256
    test "$(field noqed.service NRestarts)" = 0
    test "$(field noqed-home.service NRestarts)" = 0
    last=$(field noqed.service WatchdogTimestampMonotonic)
    # A confined desktop command gets only a temporary input copy. No host
    # network, private home, display or D-Bus connection should be reachable.
    runuser -u desktop -- touch /home/desktop/private-test
    printf 'public test' > /opt/fixture/data
    runuser -u desktop -- "$app" confine --apply --input /opt/fixture/data -- /usr/bin/python3 -I -c '
import os, pathlib, socket
assert not os.path.exists("/home/desktop/private-test")
assert not os.path.exists("/run/dbus") and not os.path.exists("/etc/shadow")
assert "DISPLAY" not in os.environ
assert pathlib.Path("/input").read_text() == "public test"
assert "NoNewPrivs:\t1" in pathlib.Path("/proc/self/status").read_text()
try:
    pathlib.Path("/input").write_text("edited")
except OSError:
    pass
else:
    raise RuntimeError("expected a read-only input")
try:
    socket.socket()
except PermissionError:
    pass
else:
    raise RuntimeError("offline socket was allowed")
pathlib.Path("temporary-test").write_text("discard")
print("Offline application profile verified")
'
    test "$(cat /opt/fixture/data)" = "public test"
    test ! -e /home/desktop/temporary-test
    runuser -u desktop -- "$app" confine --apply -- /usr/bin/python3 -I -c \
        'import os; assert not os.path.exists("temporary-test")'
    # The VM has no NIC. Check permission to create IP sockets without
    # attempting any connections, and keep local UNIX sockets isolated.
    if ! test -e /etc/resolv.conf; then
        printf 'nameserver 127.0.0.1\n' > /etc/resolv.conf
    fi
    runuser -u desktop -- "$app" confine --apply --network -- /usr/bin/python3 -I -c '
import socket
socket.socket(socket.AF_INET).close()
try:
    socket.socket(socket.AF_UNIX)
except PermissionError:
    print("Optional IP access and local socket isolation verified")
else:
    raise RuntimeError("local socket was allowed")
'
    # A USB hold leaves the attached keyboard alone. Trigger the timer's
    # service early to exercise the same release command without waiting 15 min.
    "$app" devices check --strict
    bus=/sys/bus/usb/devices
    grep -l '^03$' "$bus"/*:*/bInterfaceClass > /run/keyboards
    test -s /run/keyboards
    sha256sum "$bus"/usb*/authorized_default > /run/usb-before
    printf 'LOCAL\n' | script -qec "$app usb-guard --apply" /dev/null
    for hub in "$bus"/usb*/authorized_default; do test "$(cat "$hub")" = 0; done
    while read -r interface; do test "$(cat "$(dirname "$interface")/authorized")" = 1; done < /run/keyboards
    token=$(python3 -c 'import json;print(json.load(open("/run/noqed-usb/lease.json"))["token"])')
    systemctl is-active --quiet "noqed-usb-$token.timer"
    "$app" scan --json > /run/hold.json
    python3 -c 'import json; assert any(r["code"]=="usb.active" for r in json.load(open("/run/hold.json"))["findings"])'
    systemctl start "noqed-usb-$token.service"
    journalctl --no-pager -b -u "noqed-usb-$token.service" -n 10
    sha256sum --check /run/usb-before
    test ! -e /run/noqed-usb/lease.json
    echo "USB hold, existing HID authorization and timer release verified"

    # Verify a harmless new desktop launch point is reported without starting it.
    testdir=/home/desktop/.local/share/dbus-1/services
    runuser -u desktop -- mkdir -p "$testdir"
    runuser -u desktop -- touch "$testdir/fixture.service"
    runuser -u desktop -- "$app" persistence check --json > /run/startup.json
    python3 -c 'import json; assert any(r["code"]=="persistence.added" for r in json.load(open("/run/startup.json"))["findings"])'
    runuser -u desktop -- rm "$testdir/fixture.service"
    runuser -u desktop -- rmdir "$testdir"
    echo "New desktop activation file reported"
    # A test-only interface gives the policy loop a fresh control to manage.
    dev=test0
    if ! ip link add test0 type dummy; then
        echo "Dummy interface unavailable. Checking guest loopback policy."
        dev=lo
    fi
    sysctl -q -w net.ipv4.conf.$dev.send_redirects=1
    for attempt in {1..50}; do
        sleep 2
        if [[ $(sysctl -n net.ipv4.conf.$dev.send_redirects) == 0 ]] &&
           (( $(field noqed.service WatchdogTimestampMonotonic) > last )); then break; fi
    done
    test "$(sysctl -n net.ipv4.conf.$dev.send_redirects)" = 0
    (( $(field noqed.service WatchdogTimestampMonotonic) > last ))
    echo "Watchdog advanced and the interface policy was repaired"
    # Exercise the scheduled comparison under its real service permissions.
    # The fixture boots directly into its kernel, with no GRUB configuration.
    systemctl start noqed-privilege.service || test "$(field noqed-privilege.service ExecMainStatus)" = 3
    test "$(field noqed-privilege.service ConditionResult)" = yes
    journalctl -b -u noqed-privilege.service --no-pager -n 12
    # Create an inert new build from this exact bundle. Only the ZIP comment changes.
    cp noqed candidate
    python3 -c 'import zipfile; z=zipfile.ZipFile("candidate", "a"); z.comment=b"test"; z.close()'
    ./candidate update --apply
    cmp candidate "$app"
    check_state
    ./noqed rollback --apply
    sha256sum --check original.sha256
    check_state
    ./noqed disable --apply
    for unit in noqed.service noqed-home.service noqed-privilege.timer noqed-packages.timer; do
        test "$(field "$unit" ActiveState)" = inactive
        test "$(field "$unit" UnitFileState)" = disabled
    done
    nft list tables inet > /run/tables
    if grep -Fwq noqed_input /run/tables; then exit 1; fi
    test "$(sysctl -n net.ipv4.conf.$dev.send_redirects)" = 1
    echo "Update, rollback, reference preservation and release verified"
fi
