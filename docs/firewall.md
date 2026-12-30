# Workstation input guard

Use this optional profile for a laptop that initiates connections and does not need to receive new connections from other machines. It applies on **all interfaces**, including home networks and VPNs.

**Activate only at the laptop's own keyboard.** New incoming SSH sessions, remote administration, file sharing and service discovery can stop working. An existing session can also be interrupted. This profile has no timer and no public service exceptions. If the machine needs incoming connections, use a firewall policy tailored to those services instead.

## Enable and inspect

Review the checkout and verify that untrusted users cannot change it. The profile requires the system service, a compatible kernel and `/usr/sbin/nft` with JSON support. The following command sets up security-guardian with the profile enabled.

```sh
sudo ./security-guardian setup --apply --firewall
```

Check the running service and the dedicated kernel table from the console.

```sh
systemctl status security-guardian.service
sudo nft list table inet security_guardian_input
```

A running process alone cannot establish that the rules are active. Investigate any **Firewall unconfirmed** alert. Check the table again after reboot and after other firewall managers reload.

## What the rules do

security-guardian creates one input chain at priority 10 in the `inet security_guardian_input` table. Rules run in the following order.

| Traffic | Treatment in this chain |
| --- | --- |
| Loopback over `lo` | Allow |
| Established or related connection tracking state | Allow |
| TCP packets with ACK set and SYN clear | Pass to the host's TCP stack to help preserve sessions that predate tracking |
| IPv4 UDP from port 67 to 68 or IPv6 UDP from 547 to 546 | Allow DHCP client traffic by port pair |
| Remaining TCP and UDP | Drop |
| Other protocols, including ICMP and ICMPv6 | Leave to the existing policy |

The ACK exception checks flags only and the DHCP exceptions check ports only. Neither authenticates the sender. Other firewall chains can still drop traffic. This profile leaves outbound traffic, forwarding and other network namespaces alone. It does not isolate a compromised machine.

## Monitoring and recovery

The service checks the table at startup and approximately every minute. When the table is absent, security-guardian tests a fixed transaction with `nft -c`, requests exclusive creation and inspects the result. A reboot or a firewall reload can leave a gap before the next successful check. Avoid managers that routinely clear the entire ruleset.

If a same-name table has different rules, comments, order or chain settings, security-guardian reports a high-priority finding and leaves it in place. A different nft JSON format can also prevent verification. Inspect the table and service journal locally before changing anything. security-guardian uses the expected rule structure as an ownership check. An administrator with permission to change the rules can reproduce that structure or alter it between inspection and removal.

## Disable

At the local console, use the system service rollback command. **This disables the security-guardian service as well as the managed guard.** Stopping the process by itself can leave the kernel filter in place.

```sh
sudo ./security-guardian disable --apply
sudo nft list tables inet
```

security-guardian only requests deletion by the verified table handle. Confirm that `security_guardian_input` is gone and the workstation still has appropriate protection. A separately activated temporary shield uses `security_guardian_guard` and has its own release command. Never flush the entire ruleset to resolve a conflict.

See the [nft manual](https://manpages.ubuntu.com/manpages/jammy/man8/nft.8.html) and the [nftables JSON format](https://manpages.debian.org/trixie/libnftables1/libnftables-json.5.en.html) for the kernel rule interface and reporting format.
