"""Capacity: the processes the kernel killed for memory and the pressure on the host, the PHP-FPM pools measured
against its memory, and its connections counted by state and port.

Every script is fixed: the agent gives a host and, for oom_kills, a bounded number of minutes. The kernel messages
come from the journal (groups adm or systemd-journal) or dmesg (kernel.dmesg_restrict=0); the reply says which,
or why neither could be read. The connections are counted on the host by state and local or remote port: no remote
address leaves it.
"""
from __future__ import annotations

from servergate import capacity, confparse, logparse, network, nodeconfig, systemd
from servergate.output import clip
from servergate.script import Script
from servergate.tools.declared import PROCESS_LIST, UNITS, inspect, web_configuration_if_readable
from servergate.tools.reading import MAX_SINCE_MINUTES, bounded
from servergate.tools.registry import Context, tool

MEMINFO = "echo '@@ meminfo'; grep -E '^(MemTotal|MemAvailable|SwapTotal|SwapFree):' /proc/meminfo; "
# The lines of an OOM kill (the invoking allocation, the cgroups, the kill), and what journalctl and dmesg print to a
# user who may not read them.
OOM_LINES = ("grep -i -E 'out of memory|oom-kill|invoked oom-killer|killed process|not seeing messages|"
             "insufficient permissions|no journal files|read kernel buffer failed|operation not permitted'")
MAX_OOM_LINES = 600
# The server's clock; user names by uid; the uptime, to time dmesg lines; the OOM lines of the kernel journal of the
# window (all boots: `-k` would keep the current one only) and of dmesg; the pressure files, or why each is missing;
# the memory; the Node.js units, to join a kill to its application.
OOM_KILLS = Script(
    "date '+%s %z'; echo '@@ users'; cut -d: -f1,3 /etc/passwd 2>/dev/null; "
    "echo '@@ uptime'; cat /proc/uptime 2>/dev/null; "
    "echo '@@ journal'; if command -v journalctl >/dev/null 2>&1; then "
    "journalctl --no-pager --output=short-iso _TRANSPORT=kernel --since='{minutes} min ago' 2>&1 | "
    + OOM_LINES + f" | tail -n {MAX_OOM_LINES}; else echo 'journalctl not found'; fi; "
    "echo '@@ dmesg'; if command -v dmesg >/dev/null 2>&1; then dmesg 2>&1 | "
    + OOM_LINES + f" | tail -n {MAX_OOM_LINES}; else echo 'dmesg not found'; fi; "
    "echo '@@ pressure'; for r in cpu memory io; do f=/proc/pressure/$r; "
    "if [ -e \"$f\" ]; then cat -- \"$f\" 2>&1 | sed \"s/^/$r /\"; else echo \"$r absent\"; fi; done; "
    + MEMINFO + UNITS + "true")
# The memory, then every process with its resident memory: the PHP-FPM workers, their masters, the others.
PHP_FPM_CAPACITY = Script(MEMINFO + PROCESS_LIST + "true")
# How the host resolves names; its listening sockets with their accept queues; the local port range; then its TCP
# connections counted by state and local port (to a port it listens on) or remote port (the others), and its Unix
# stream connections by state and socket path. The remote addresses stay on the host.
CONNECTIONS = Script(
    "echo '@@ nsswitch'; grep -E '^[[:space:]]*hosts:' /etc/nsswitch.conf 2>&1; "
    "echo '@@ resolv'; grep -v -E '^[[:space:]]*(#|;|$)' /etc/resolv.conf 2>&1; "
    "echo '@@ resolved'; grep -E '^nameserver' /run/systemd/resolve/resolv.conf 2>/dev/null; "
    "echo '@@ hosts'; grep -v -E '^[[:space:]]*(#|$)' /etc/hosts 2>&1 | head -n 300; "
    "echo '@@ ports'; cat /proc/sys/net/ipv4/ip_local_port_range 2>/dev/null; "
    "echo '@@ listen'; ss -tln 2>&1; echo '@@ listen-unix'; ss -xln 2>/dev/null; "
    "p=\" $(ss -tln 2>/dev/null | while read -r s q w l x; do [ \"$s\" = LISTEN ] && printf '%s ' \"${{l##*:}}\"; "
    "done)\"; "
    "echo '@@ tcp'; ss -tan 2>/dev/null | while read -r s q w l r x; do case \"$s\" in State|LISTEN|'') continue;; "
    "esac; case \"$p\" in *\" ${{l##*:}} \"*) echo \"in $s ${{l##*:}}\";; *) echo \"out $s ${{r##*:}}\";; esac; "
    "done | sort | uniq -c; "
    "echo '@@ unix'; ss -xan 2>/dev/null | while read -r n s q w l x; do [ \"$n\" = u_str ] || continue; "
    "case \"$l\" in /*) echo \"$s $l\";; esac; done | sort | uniq -c; true")


@tool
def oom_kills(ctx: Context, host: str, since_minutes: int = 1440) -> str:
    """Whether the host ran out of memory: the processes the kernel's OOM killer killed in the last `since_minutes`
    minutes (default 1440, up to 10080), each joined to what ran it (a PHP-FPM pool by its user and PHP version, a
    Node.js application by its systemd unit, Apache, another service), whether the whole host or a cgroup's memory
    limit ran out, and the allocation that started the killer; then the memory and swap, and the pressure stall
    information of the kernel (PSI: the share of time tasks waited for memory, io or cpu). The kernel messages come
    from the journal (groups adm or systemd-journal), else from dmesg; the reply says when neither is readable, or
    when PSI is missing."""
    minutes = bounded(since_minutes, 1, MAX_SINCE_MINUTES)
    text = ctx.ssh.read(host, OOM_KILLS.render(minutes=minutes))
    clock, rest = logparse.read_clock(text)
    if clock is None:
        return clip(text)
    sections = confparse.sections(rest)
    configuration = web_configuration_if_readable(ctx, host)
    units = [unit for unit in systemd.parse_units(sections.get("units", []))
             if nodeconfig.runs_node(unit.command or "")]
    apache_module = bool(configuration) and any(handler.kind == "module" for site in configuration.sites
                                                for handler in site.handlers)
    owners = capacity.Owners(capacity.parse_users(sections.get("users", [])),
                             configuration.pools if configuration else [], units, apache_module)
    notes = [] if configuration else ["the PHP-FPM configuration could not be read: a kill is not joined to its pool"]
    log = capacity.kernel_log(sections, clock, minutes)
    return clip(capacity.describe_kills(clock, minutes, log, owners, capacity.parse_meminfo(sections.get("meminfo", [])),
                                        capacity.parse_pressure(sections.get("pressure", [])), notes))


@tool
def php_fpm_capacity(ctx: Context, host: str) -> str:
    """Whether the PHP-FPM pools fit in the memory of the host: for each pool, its pm and pm.max_children, the
    workers running now with their mean and largest resident memory, what the pool would take at max_children, its
    memory_limit as the bound of a worker, and whether every worker is busy; then the other large consumers
    (MariaDB, Redis, Node.js...) and the sum of the pools at max_children and the rest, against the memory of the
    host. A pool that runs without being declared, or that is declared and runs no worker, is named."""
    text = ctx.ssh.read(host, PHP_FPM_CAPACITY.render())
    sections = confparse.sections(text)
    found = nodeconfig.parse_discovery(text)
    configuration = web_configuration_if_readable(ctx, host)
    notes = []
    if configuration is None:
        notes.append("the PHP-FPM configuration could not be read: max_children and memory_limit are unknown")
    if found.hidepid():
        notes.append("/proc is mounted with hidepid: only the login user's processes are measured")
    loads = capacity.pool_loads(found.processes, configuration)
    return clip(capacity.describe_capacity(loads, found.processes, capacity.parse_meminfo(sections.get("meminfo", [])),
                                           notes))


@tool
def connections(ctx: Context, host: str) -> str:
    """How the host resolves names and how busy its sockets are: the hosts line of /etc/nsswitch.conf,
    /etc/resolv.conf (and the servers behind systemd-resolved), /etc/hosts with the names of this host's sites it
    pins; each listening TCP and Unix socket with its accept queue (connections waiting / its size), what listens
    there (a PHP-FPM pool, a Node.js application, the sites of nginx or Apache, a known service) and its
    connections by state; the connections the host opened, by remote port (MariaDB, Redis, SMTP, HTTPS...).
    Counts only: no remote address is read. Notes name a full accept queue, a pool declared on an address nothing
    listens on, CLOSE-WAIT leaks and local port exhaustion."""
    text = ctx.ssh.read(host, CONNECTIONS.render())
    sections = confparse.sections(text)
    node = inspect(ctx, host)
    apps = nodeconfig.applications(node.found, node.configuration, node.files)
    owners = network.Owners(node.configuration, apps)
    listeners = network.parse_listeners(sections.get("listen", []), sections.get("listen-unix", []))
    counts = network.parse_counts(sections.get("tcp", []), sections.get("unix", []))
    notes = [] if node.configuration else ["the nginx, Apache and PHP-FPM configuration could not be read: sockets "
                                           "are not joined to sites or pools"]
    if not listeners:
        notes.append("ss printed no listening socket: " + (" ".join(sections.get("listen", []))[:200] or "no output"))
    out = network.describe_resolution(network.parse_resolution(sections), node.configuration)
    out += [""] + network.describe_connections(listeners, counts, owners,
                                               network.parse_port_range(sections.get("ports", [])), notes)
    return clip("\n".join(out).rstrip() + "\n")
