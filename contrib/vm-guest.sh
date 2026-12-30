#!/bin/bash
# Executes exclusively inside the disposable image built by check-vm.sh.
set -euo pipefail
[[ $EUID == 0 && $0 == /opt/fixture/guest && $(systemd-detect-virt --vm) == qemu ]] || exit 2
stage=$(sed -n 's/.*security-guardian.fixture=\([a-z]*\).*/\1/p' /proc/cmdline)
[[ $stage == enroll || $stage == restart ]] || exit 2
finish() {
    rc=$?
    trap - EXIT
    set +e
    if (( rc )); then
        echo "SECURITY-GUARDIAN-VM-FAIL $stage"
        systemctl --no-pager status security-guardian.service security-guardian-home.service
        journalctl --no-pager -b -u security-guardian.service -u security-guardian-home.service -u 'security-guardian-usb-*' -n 35
        ls -ld /usr/local /usr/local/lib /etc/systemd/system
    else
        echo "SECURITY-GUARDIAN-VM-PASS $stage"
    fi
    sync
    systemctl --no-block poweroff
    exit "$rc"
}
trap finish EXIT
trap 'echo "Guest check failed at line $LINENO" >&2' ERR
cd /opt/fixture
app=/usr/local/lib/security-guardian/security-guardian
field() {
    systemctl show "$1" --value --property="$2"
}
check_state() {
    for unit in security-guardian.service security-guardian-home.service security-guardian-privilege.timer security-guardian-packages.timer; do
        systemctl is-enabled --quiet "$unit"
        systemctl is-active --quiet "$unit"
    done
    runuser -u desktop -- "$app" status --json > /run/status.json || test $? -eq 1
    python3 - <<'PY'
import json
rows = json.load(open("/run/status.json"))["findings"]
for r in rows:
    print(r["code"], r["level"], r["evidence"])
assert {"service.binary", "service.security-guardian.service", "service.security-guardian-home.service",
        "service.security-guardian-packages.timer", "service.security-guardian-privilege.timer"} <= {r["code"] for r in rows}
assert not any(r["level"] == "high" or "controls unconfirmed" in r["evidence"]
               or "Firewall unconfirmed" in r["evidence"] for r in rows)
PY
    nft list table inet security_guardian_input >/dev/null
    test "$(sysctl -n net.ipv4.conf.all.send_redirects)" = 0
    test "$(sysctl -n kernel.randomize_va_space)" = 2
    pid=$(field security-guardian.service MainPID)
    grep -Eq '^NoNewPrivs:[[:space:]]+1' "/proc/$pid/status"
    grep -Eq '^Seccomp:[[:space:]]+2' "/proc/$pid/status"
    test "$(stat -c %u "/proc/$(field security-guardian-home.service MainPID)")" = "$(id -u desktop)"
}
if [[ $stage == enroll ]]; then
    useradd -m desktop
    # Emulate sudo's UID handoff and the local TTY confirmation in the guest.
    export SUDO_UID=$(id -u desktop)
    printf 'LOCAL\n' | script -qec './security-guardian setup --apply --firewall' /dev/null
    check_state
    test -s /home/desktop/.local/state/security-guardian/baseline.json
    test -s /var/lib/security-guardian/boot/baseline.json
    for state in /var/lib/security-guardian /home/desktop/.local/state/security-guardian; do
        test -s "$state/persistence/baseline.json"
        test -s "$state/peripherals/baseline.json"
    done
    sha256sum /var/lib/security-guardian/{persistence,peripherals}/baseline.json \
        /home/desktop/.local/state/security-guardian/{persistence,peripherals}/baseline.json \
        /var/lib/security-guardian/boot/baseline.json /var/lib/security-guardian/baseline.json /home/desktop/.local/state/security-guardian/baseline.json \
        "$app" > /opt/fixture/original.sha256
else
    check_state
    sha256sum --check original.sha256
    "$app" enroll --apply >/dev/null
    sha256sum --check original.sha256
    test "$(field security-guardian.service NRestarts)" = 0
    test "$(field security-guardian-home.service NRestarts)" = 0
    last=$(field security-guardian.service WatchdogTimestampMonotonic)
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
    token=$(python3 -c 'import json;print(json.load(open("/run/security-guardian-usb/lease.json"))["token"])')
    systemctl is-active --quiet "security-guardian-usb-$token.timer"
    "$app" scan --json > /run/hold.json
    python3 -c 'import json; assert any(r["code"]=="usb.active" for r in json.load(open("/run/hold.json"))["findings"])'
    systemctl start "security-guardian-usb-$token.service"
    journalctl --no-pager -b -u "security-guardian-usb-$token.service" -n 10
    sha256sum --check /run/usb-before
    test ! -e /run/security-guardian-usb/lease.json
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
           (( $(field security-guardian.service WatchdogTimestampMonotonic) > last )); then break; fi
    done
    test "$(sysctl -n net.ipv4.conf.$dev.send_redirects)" = 0
    (( $(field security-guardian.service WatchdogTimestampMonotonic) > last ))
    echo "Watchdog advanced and the interface policy was repaired"
    # Exercise the scheduled comparison under its real service permissions.
    # The fixture boots directly into its kernel, with no GRUB configuration.
    systemctl start security-guardian-privilege.service || test "$(field security-guardian-privilege.service ExecMainStatus)" = 3
    test "$(field security-guardian-privilege.service ConditionResult)" = yes
    journalctl -b -u security-guardian-privilege.service --no-pager -n 12
    # Create an inert new build from this exact bundle. Only the ZIP comment changes.
    cp security-guardian candidate
    python3 -c 'import zipfile; z=zipfile.ZipFile("candidate", "a"); z.comment=b"test"; z.close()'
    ./candidate update --apply
    cmp candidate "$app"
    check_state
    ./security-guardian rollback --apply
    sha256sum --check original.sha256
    check_state
    ./security-guardian disable --apply
    for unit in security-guardian.service security-guardian-home.service security-guardian-privilege.timer security-guardian-packages.timer; do
        test "$(field "$unit" ActiveState)" = inactive
        test "$(field "$unit" UnitFileState)" = disabled
    done
    nft list tables inet > /run/tables
    if grep -Fwq security_guardian_input /run/tables; then exit 1; fi
    test "$(sysctl -n net.ipv4.conf.$dev.send_redirects)" = 1
    echo "Update, rollback, reference preservation and release verified"
fi
