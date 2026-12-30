"""Systemd definitions shared by the installer, health checks and integration tests."""

APP = "/usr/local/lib/security-guardian/security-guardian"
MAIN = "security-guardian.service"
HOME = "security-guardian-home.service"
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
    return [MAIN] + ([HOME] if uid else []) + [f"security-guardian-{task}.timer" for task in TASKS]


def definitions(uid=None, firewall=False):
    if uid is not None and (type(uid) is not int or uid <= 0 or uid >= 4294967295):
        raise ValueError("Unexpected local user ID")
    units = {MAIN: f"""[Unit]
Description=security-guardian active workstation defense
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
RuntimeDirectory=security-guardian-enforce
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
Description=security-guardian desktop account monitor
After=local-fs.target security-guardian.service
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
        name = "security-guardian-" + task
        # dpkg must be able to read packaged kernel modules. For this job
        # deny module syscalls without masking /usr/lib/modules.
        sandbox = (_BASE.replace("ProtectKernelModules=yes", "SystemCallFilter=~@module")
                   if task == "packages" else _BASE)
        units[name + ".timer"] = f"""[Unit]
Description=Schedule security-guardian {task} review

[Timer]
OnCalendar={calendar}
RandomizedDelaySec=30m
Persistent=yes

[Install]
WantedBy=timers.target
"""
        units[name + ".service"] = f"""[Unit]
Description=security-guardian scheduled {task} review
ConditionACPower=true
After=local-fs.target

[Service]
Type=oneshot
ExecStart={APP} maintenance {task}
TimeoutStartSec=20min
{_SLOW}{sandbox}"""
    return {name: body.encode("ascii") for name, body in units.items()}
