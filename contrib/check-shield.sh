#!/bin/sh
# Offline smoke test. Isolate even the check-only command from the computer's rules.
set -eu
if [ "$(id -u)" -eq 0 ] || [ ! -x /usr/sbin/nft ]; then
    echo 'Run as a normal user with nftables installed.' >&2
    exit 77
fi
cd "$(dirname "$0")/.."
parent_net=$(readlink /proc/self/ns/net)
unshare --user --map-root-user --net -- /usr/bin/python3 -I - "$parent_net" <<'PY'
import os
import sys
if os.geteuid() != 0 or os.readlink("/proc/self/ns/net") == sys.argv[1]:
    raise SystemExit("Expected a private user and network namespace")
sys.path.insert(0, os.getcwd())
from noqed_core import shield
from noqed_core.local import run
from noqed_core.sensors import NFT
from subprocess import run as command

command([NFT, "-c", "-f", "-"], input=shield.RULES.encode(), check=True)
command([NFT, "-f", "-"], input=shield.RULES.encode(), check=True)
shield.inspect_table(installing=True)
shield.change(release=True)
if shield.TABLE in run([NFT, "list", "tables"]):
    raise SystemExit("The isolated table was not released")
print("Checked the Noqed shield in a temporary network namespace.")
PY
