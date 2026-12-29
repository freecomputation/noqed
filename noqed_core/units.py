"""Systemd definitions shared by the installer, health checks and integration tests."""

APP = "/usr/local/lib/noqed/noqed"
MAIN = "noqed.service"
HOME = "noqed-home.service"
TASKS = ("privilege", "packages")

_BASE = """NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
ProtectKernelModules=yes
ProtectControlGroups=yes
PrivateTmp=yes
LockPersonality=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
RestrictNamespaces=yes
RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6
IPAddressDeny=any
SystemCallArchitectures=native
UMask=0077
LimitCORE=0
TasksMax=24
"""

_SLOW = """Nice=15
IOSchedulingClass=idle
MemoryMax=192M
ProtectKernelTunables=yes
CapabilityBoundingSet=CAP_DAC_READ_SEARCH
"""


def enabled(uid):
    return [MAIN] + ([HOME] if uid else []) + [f"noqed-{task}.timer" for task in TASKS]


def definitions(uid=None, firewall=False):
    if uid is not None and (type(uid) is not int or uid <= 0 or uid >= 4294967295):
        raise ValueError("Unexpected local user ID")
    units = {MAIN: f"""[Unit]
Description=Noqed active workstation defense
After=local-fs.target systemd-sysctl.service nftables.service ufw.service
Wants=network-pre.target
Before=network-pre.target
StartLimitIntervalSec=0

[Service]
Type=notify
NotifyAccess=main
ExecStart={APP} agent{' --firewall' if firewall else ''}
Restart=always
RestartSec=15s
WatchdogSec=120s
TimeoutStartSec=90s
TimeoutStopSec=25s
RuntimeDirectory=noqed-enforce
RuntimeDirectoryMode=0700
RuntimeDirectoryPreserve=yes
CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_NET_ADMIN CAP_NET_RAW
MemoryMax=128M
{_BASE}
[Install]
WantedBy=multi-user.target
"""}
    if uid:
        units[HOME] = f"""[Unit]
Description=Noqed desktop account monitor
After=local-fs.target noqed.service
StartLimitIntervalSec=0

[Service]
Type=simple
User={uid}
ExecStart={APP} watch --brief --notify --summary --interval 90
Restart=always
RestartSec=20s
TimeoutStopSec=25s
CapabilityBoundingSet=
{_SLOW.replace('CapabilityBoundingSet=CAP_DAC_READ_SEARCH', '')}{_BASE}
[Install]
WantedBy=multi-user.target
"""
    for task, calendar in zip(TASKS, ("daily", "weekly")):
        name = "noqed-" + task
        # dpkg must be able to read packaged kernel modules. For this job
        # deny module syscalls without masking /usr/lib/modules.
        sandbox = (_BASE.replace("ProtectKernelModules=yes", "SystemCallFilter=~@module")
                   if task == "packages" else _BASE)
        units[name + ".timer"] = f"""[Unit]
Description=Schedule Noqed {task} review

[Timer]
OnCalendar={calendar}
RandomizedDelaySec=30m
Persistent=yes

[Install]
WantedBy=timers.target
"""
        units[name + ".service"] = f"""[Unit]
Description=Noqed scheduled {task} review
ConditionACPower=true
After=local-fs.target

[Service]
Type=oneshot
ExecStart={APP} maintenance {task}
TimeoutStartSec=20min
{_SLOW}{sandbox}"""
    return {name: body.encode("ascii") for name, body in units.items()}
