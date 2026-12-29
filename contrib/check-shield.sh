#!/bin/sh
# Offline smoke test. Isolate even the check-only command from the computer's rules.
set -eu
if [ "$(id -u)" -eq 0 ] || [ ! -x /usr/sbin/nft ]; then
    echo 'Run as a normal user with nftables installed.' >&2
    exit 77
fi
cd "$(dirname "$0")/.."
parent_net=$(readlink /proc/self/ns/net)
timeout 80 unshare --user --map-root-user --net -- /usr/bin/python3 -I contrib/net_test.py "$parent_net"
