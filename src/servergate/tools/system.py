"""Basic facts about the host system."""
from __future__ import annotations

from typing import Literal

from servergate.script import Script
from servergate.tools.registry import Context, tool

SystemFact = Literal["os", "disk", "memory", "crontab", "listening_ports", "processes"]

SYSTEM = {
    "os": Script("cat /etc/os-release; uname -r"),
    "disk": Script("df -h"),
    "memory": Script("free -m"),
    "crontab": Script("crontab -l 2>&1"),
    "listening_ports": Script("ss -tln 2>/dev/null || netstat -tln"),
    "processes": Script("ps -eo user,pid,pcpu,pmem,args --sort=-pmem | head -n 31"),
}


@tool
def system(ctx: Context, host: str, what: SystemFact) -> str:
    """Basic system facts: OS release, disk usage, memory, the login user's crontab, listening TCP ports,
    or the 30 processes using the most memory."""
    return ctx.ssh.text(host, SYSTEM[what].render())
