"""Memory and pressure, read on this machine: the processes the kernel killed for memory and what ran them (a PHP-FPM
pool, a Node.js application, another service), the pressure stall information of the kernel (PSI), and the PHP-FPM
pools measured against the memory of the host.

Pure functions over text that already went through `SSH.read()`, redaction included: nothing here reaches a host or
decides a refusal. The text is the output of the scripts of tools/capacity.py, in sections that a line `@@ <name>`
opens. nodeconfig.py reads the process list, systemd.py the units, webconfig.py the pools.

What the host does not show is said, not guessed: a kernel journal or a dmesg the login user may not read, PSI on a
kernel without it, the processes of other users under /proc mounted `hidepid`.
"""
from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from servergate import logparse, systemd, webconfig
from servergate.confparse import file_of
from servergate.nodeconfig import NODE_BINARIES, Process
from servergate.systemd import Unit
from servergate.webconfig import Configuration, Layer, Pool

MAX_KILLS_SHOWN = 50
MAX_CONSUMERS = 8
CONSUMER_FLOOR = 20 * 1024       # KiB: smaller programs are counted in the total, not named
PHP_DEFAULT_MEMORY_LIMIT = "128M"


def size(kib: float) -> str:
    """KiB as MB, or GB from 10 GB on."""
    return f"{kib / 1048576:.1f} GB" if kib >= 10 * 1048576 else f"{kib / 1024:.0f} MB"


# -- /proc/meminfo --------------------------------------------------------------------------------------------------

MEMINFO = re.compile(r"^(MemTotal|MemAvailable|SwapTotal|SwapFree):\s+(\d+) kB$")


@dataclass
class Memory:
    """The memory of the host, in KiB; None for a field not read."""

    total: int | None = None
    available: int | None = None
    swap_total: int | None = None
    swap_free: int | None = None

    def describe(self) -> str:
        if self.total is None:
            return "memory: /proc/meminfo was not read"
        parts = [f"{size(self.total)} total"]
        if self.available is not None:
            parts.append(f"{size(self.available)} available")
        swap = "no swap" if not self.swap_total else f"swap {size(self.swap_total)}, {size(self.swap_free or 0)} free"
        return "memory: " + ", ".join(parts) + "; " + swap


def parse_meminfo(lines: list[str]) -> Memory:
    found: dict[str, int] = {}
    for raw in lines:
        match = MEMINFO.match(raw.strip())
        if match:
            found[match.group(1)] = int(match.group(2))
    return Memory(found.get("MemTotal"), found.get("MemAvailable"), found.get("SwapTotal"), found.get("SwapFree"))


# -- pressure stall information --------------------------------------------------------------------------------------

PSI_LINE = re.compile(r"^(cpu|memory|io) (some|full) avg10=([\d.]+) avg60=([\d.]+) avg300=([\d.]+) total=\d+$")
PSI_RESOURCES = ("memory", "io", "cpu")
# Shares of time over 60 s from which the reply names a pressure: a guide, not a rule of the kernel.
PSI_THRESHOLDS = {("memory", "some"): 10.0, ("memory", "full"): 5.0, ("io", "some"): 20.0, ("io", "full"): 10.0,
                  ("cpu", "some"): 50.0}


@dataclass
class Pressure:
    values: dict[tuple[str, str], tuple[float, float, float]] = field(default_factory=dict)   # avg10, avg60, avg300
    missing: dict[str, str] = field(default_factory=dict)                                      # resource -> why

    def describe(self) -> list[str]:
        if not self.values:
            reasons = set(self.missing.values())
            if reasons == {"absent"}:
                return ["pressure (PSI): not available: /proc/pressure is missing (a kernel before 4.20, or a "
                        "container that hides it)"]
            if any("not supported" in reason.lower() for reason in reasons):
                return ["pressure (PSI): disabled in this kernel (boot it with psi=1; RHEL 8 disables PSI by "
                        "default)"]
            return ["pressure (PSI): not read: " + "; ".join(sorted(reasons))]
        out = ["pressure (PSI): the share of time some tasks (some) or all non-idle tasks (full) waited for the "
               "resource, over the last 10 s, 60 s and 300 s:"]
        for resource in PSI_RESOURCES:
            kinds = [f"{kind} {' '.join(f'{value:.2f}%' for value in self.values[(resource, kind)])}"
                     for kind in ("some", "full") if (resource, kind) in self.values]
            if kinds:
                out.append(f"  {resource}: " + "; ".join(kinds))
            elif resource in self.missing:
                out.append(f"  {resource}: not read: {self.missing[resource]}")
        named = [f"{resource} {kind} {self.values[(resource, kind)][1]:.2f}% over 60 s"
                 for (resource, kind), threshold in PSI_THRESHOLDS.items()
                 if (resource, kind) in self.values and self.values[(resource, kind)][1] >= threshold]
        out.append("  reading: " + ("under pressure: " + ", ".join(named) if named else
                                    "no pressure above 10% (memory), 20% (io) or 50% (cpu) over 60 s"))
        return out


def parse_pressure(lines: list[str]) -> Pressure:
    """`<resource> <line of /proc/pressure/<resource>>`, `<resource> absent`, or `<resource> <error of cat>`."""
    found = Pressure()
    for raw in lines:
        match = PSI_LINE.match(raw.strip())
        if match:
            found.values[(match.group(1), match.group(2))] = (float(match.group(3)), float(match.group(4)),
                                                              float(match.group(5)))
            continue
        resource, _, rest = raw.strip().partition(" ")
        if resource in PSI_RESOURCES and rest:
            found.missing.setdefault(resource, rest.rsplit(": ", 1)[-1] if ": " in rest else rest)
    return found


# -- kernel messages: the OOM killer --------------------------------------------------------------------------------

JOURNAL_LINE = re.compile(r"^(?P<time>\d{4}-\d{2}-\d{2}T\S+) \S+ kernel: (?P<message>.*)$")
DMESG_LINE = re.compile(r"^\[\s*(?P<seconds>\d+(?:\.\d+)?)\] (?P<message>.*)$")
KILLED = re.compile(r"Killed process (?P<pid>\d+) \((?P<program>[^)]*)\)")
OOM_KILL = re.compile(r"\boom-kill:(?P<fields>\S+)")
INVOKED = re.compile(r"^(?P<program>.+?) invoked oom-killer:")
KB_FIELD = re.compile(r"\b(total-vm|anon-rss|file-rss|shmem-rss):(\d+)kB")
UID_FIELD = re.compile(r"\bUID:(\d+)")
# What journalctl prints for a user who may not read the system journal, and what dmesg prints when
# kernel.dmesg_restrict closes it.
JOURNAL_CLOSED = ("not seeing messages from other users", "insufficient permissions", "no journal files")
DMESG_CLOSED = ("read kernel buffer failed", "operation not permitted")


@dataclass
class Kill:
    """A process the OOM killer killed."""

    when: datetime | None
    pid: int
    program: str                 # its name as the kernel writes it: 15 characters at most
    uid: int | None = None
    unit: str | None = None      # the systemd unit or scope of its memory cgroup (task_memcg)
    limit: str | None = None     # the memory cgroup whose limit was reached; None when the whole host ran out
    rss: int | None = None       # anonymous resident memory when it was killed, KiB
    invoked_by: str = ""         # the process whose allocation started the OOM killer


@dataclass
class KernelLog:
    source: str                  # "journal", "dmesg", or "" when neither could be read
    kills: list[Kill] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def journal_messages(lines: list[str], clock: logparse.Clock) -> list[tuple[datetime | None, str]]:
    messages: list[tuple[datetime | None, str]] = []
    for raw in lines:
        match = JOURNAL_LINE.match(raw)
        if match:
            written = logparse.ISO.match(match.group("time"))
            messages.append((logparse.iso_time(written, clock) if written else None, match.group("message")))
    return messages


def dmesg_messages(lines: list[str], clock: logparse.Clock, uptime: float | None) -> list[tuple[datetime | None, str]]:
    """dmesg lines, `[seconds since boot] message`, timed from the uptime: a guess after a suspend."""
    messages: list[tuple[datetime | None, str]] = []
    for raw in lines:
        match = DMESG_LINE.match(raw)
        if match:
            when = None if uptime is None else clock.now - timedelta(seconds=uptime - float(match.group("seconds")))
            messages.append((when, match.group("message")))
    return messages


def oom_fields(text: str) -> dict[str, str]:
    """The key=value fields of an `oom-kill:` line: constraint, oom_memcg, task_memcg, task, pid, uid."""
    return dict(part.split("=", 1) for part in text.split(",") if "=" in part)


def kills_of(messages: list[tuple[datetime | None, str]]) -> list[Kill]:
    """The kills of a run of kernel messages: an `invoked oom-killer` line, the `oom-kill:` line with the cgroups and
    the uid (kernel 4.19 and later), then `Killed process <pid> (<name>)` with its memory. A Killed line without
    the line before it is a kill all the same."""
    kills: list[Kill] = []
    pending: dict[int, tuple[datetime | None, dict[str, str]]] = {}
    invoker = ""
    for when, message in messages:
        invoked = INVOKED.match(message)
        if invoked:
            invoker = invoked.group("program").strip()
            continue
        oom = OOM_KILL.search(message)
        if oom:
            fields = oom_fields(oom.group("fields"))
            if fields.get("pid", "").isdigit():
                pending[int(fields["pid"])] = (when, fields)
            continue
        killed = KILLED.search(message)
        if not killed:
            continue
        pid = int(killed.group("pid"))
        _, fields = pending.pop(pid, (None, {}))
        kills.append(kill_of(when, pid, killed.group("program"), fields, message, invoker))
        invoker = ""
    for pid, (when, fields) in pending.items():
        kills.append(kill_of(when, pid, fields.get("task", "?"), fields, "", ""))
    return sorted(kills, key=lambda kill: (kill.when is None, kill.when or datetime.min))


def kill_of(when: datetime | None, pid: int, program: str, fields: dict[str, str], message: str,
            invoker: str) -> Kill:
    kill = Kill(when, pid, program, invoked_by=invoker)
    uid = UID_FIELD.search(message)
    written = uid.group(1) if uid else fields.get("uid", "")
    kill.uid = int(written) if written.isdigit() else None
    memory = dict(KB_FIELD.findall(message))
    kill.rss = int(memory["anon-rss"]) if "anon-rss" in memory else None
    if fields.get("task_memcg"):
        kill.unit = systemd.cgroup_unit(fields["task_memcg"])
    if fields.get("constraint") == "CONSTRAINT_MEMCG" or "cgroup out of memory" in message.lower():
        kill.limit = fields.get("oom_memcg") or fields.get("task_memcg") or "its memory cgroup"
    return kill


def kernel_log(sections: dict[str, list[str]], clock: logparse.Clock, minutes: int) -> KernelLog:
    """The kills of the window: from the journal when the login user may read it, else from dmesg, whose ring buffer
    starts at boot or where it wrapped."""
    journal = sections.get("journal", [])
    dmesg = sections.get("dmesg", [])
    since = clock.now - timedelta(minutes=minutes)
    closed_journal = journal_closed(journal)
    if not closed_journal:
        found = KernelLog("journal", kills_of(journal_messages(journal, clock)))
    else:
        closed_dmesg = dmesg_closed(dmesg)
        if closed_dmesg:
            return KernelLog("", notes=[
                f"the kernel messages could not be read: {closed_journal}, and {closed_dmesg}. Reading them needs the "
                "adm or systemd-journal group (journal), or kernel.dmesg_restrict=0 (dmesg)"])
        uptime = next((float(raw.split()[0]) for raw in sections.get("uptime", [])
                       if raw.split() and re.fullmatch(r"\d+(?:\.\d+)?", raw.split()[0])), None)
        found = KernelLog("dmesg", kills_of(dmesg_messages(dmesg, clock, uptime)), notes=[
            f"read from dmesg, since {closed_journal}: the kernel ring buffer holds the messages since boot or since "
            "it wrapped, and their times are estimated from the uptime"])
    found.kills = [kill for kill in found.kills if kill.when is None or kill.when >= since]
    return found


def journal_closed(lines: list[str]) -> str:
    """Why the system journal could not be read, or "" when it could."""
    text = " ".join(lines).lower()
    if "journalctl not found" in text:
        return "journalctl is not installed"
    if any(sign in text for sign in JOURNAL_CLOSED):
        return "the login user may not read the system journal (groups adm or systemd-journal)"
    return ""


def dmesg_closed(lines: list[str]) -> str:
    text = " ".join(lines).lower()
    if "dmesg not found" in text:
        return "dmesg is not installed"
    if any(sign in text for sign in DMESG_CLOSED):
        return "dmesg is closed to the login user (kernel.dmesg_restrict)"
    return ""


# -- what ran a killed process ---------------------------------------------------------------------------------------

PHP_FPM_PROGRAM = re.compile(r"^php-fpm(?P<version>\d+\.\d+)?")
PHP_FPM_UNIT = re.compile(r"^(?:php(?P<debian>\d+\.\d+)-fpm|plesk-php(?P<plesk>\d)(?P<plesk_minor>\d+)-fpm|"
                          r"ea-php(?P<cpanel>\d)(?P<cpanel_minor>\d+)-php-fpm|php-fpm)\.service$")


@dataclass
class Owners:
    """What a killed process is joined to."""

    users: dict[int, str]        # uid -> user name, from /etc/passwd
    pools: list[Pool]
    node_units: list[Unit]
    apache_module: bool          # a site runs PHP in the Apache module


def parse_users(lines: list[str]) -> dict[int, str]:
    """`name:uid` lines of /etc/passwd."""
    users: dict[int, str] = {}
    for raw in lines:
        name, _, uid = raw.strip().partition(":")
        if name and uid.isdigit():
            users.setdefault(int(uid), name)
    return users


def php_fpm_version(kill: Kill) -> tuple[bool, str | None]:
    """(the process is a PHP-FPM worker or master, its PHP version when its name or its unit says it)."""
    program = PHP_FPM_PROGRAM.match(kill.program)
    unit = PHP_FPM_UNIT.match(kill.unit or "")
    if not program and not unit:
        return False, None
    if program and program.group("version"):
        return True, program.group("version")
    if unit and unit.group("debian"):
        return True, unit.group("debian")
    if unit and unit.group("plesk"):
        return True, f"{unit.group('plesk')}.{unit.group('plesk_minor')}"
    if unit and unit.group("cpanel"):
        return True, f"{unit.group('cpanel')}.{unit.group('cpanel_minor')}"
    return True, None


def where(unit: str | None) -> str:
    if unit is None:
        return ""
    if unit.startswith("session-") and unit.endswith(".scope"):
        return f"started from a login session ({unit})"
    return f"systemd unit {unit}" if unit.endswith(".service") else unit


def owner(kill: Kill, owners: Owners) -> str:
    """What ran the killed process: a Node.js application by the unit of its cgroup, a PHP-FPM pool by its user and
    PHP version, Apache, or the program itself with its unit and user."""
    user = owners.users.get(kill.uid) if kill.uid is not None else None
    for unit in owners.node_units:
        if unit.instance_of(kill.unit):
            if unit.is_pm2_daemon():
                return (f"an application of the PM2 daemon of systemd unit {unit.name} (the pm2.log of its PM2 home "
                        "names it)")
            return f"the Node.js application of systemd unit {kill.unit}"
    php, version = php_fpm_version(kill)
    if php:
        pools = [pool for pool in owners.pools if user and pool.get("user") == user
                 and (version is None or pool.version in (None, version))]
        if len(pools) == 1:
            pool = pools[0]
            return (f"PHP-FPM pool {pool.name}" + (f" (PHP {pool.version})" if pool.version else "")
                    + f", which runs as {user} ({pool.source})")
        if pools:
            return f"PHP-FPM, one of the pools that run as {user}: " + ", ".join(pool.name for pool in pools)
        label = "PHP-FPM" + (f" {version}" if version else "")
        return label + (f", user {user}: no pool of the configuration read runs as {user}" if user else "")
    if kill.program in ("apache2", "httpd"):
        return "Apache" + (", whose PHP module runs the PHP of its sites" if owners.apache_module else "")
    label = "a Node.js process" if kill.program in NODE_BINARIES else kill.program
    details = [part for part in (where(kill.unit), f"user {user}" if user else "") if part]
    return label + (f" ({', '.join(details)})" if details else "")


def describe_kills(clock: logparse.Clock, minutes: int, log: KernelLog, owners: Owners, memory: Memory,
                   pressure: Pressure, notes: list[str]) -> str:
    source = {"journal": "from the journal", "dmesg": "from dmesg", "": "not read"}[log.source]
    out = [f"server time {clock.show(clock.now)} (UTC{clock.offset()}); kernel messages of the last {minutes} "
           f"minutes, {source}", memory.describe()]
    out += [f"note: {note}" for note in log.notes + notes]
    out.append("")
    if log.source and not log.kills:
        out.append(f"no process was killed for memory in the last {minutes} minutes")
    elif log.kills:
        out.append(f"{len(log.kills)} process(es) killed for memory in the last {minutes} minutes:")
        shown = log.kills[-MAX_KILLS_SHOWN:]
        if len(log.kills) > len(shown):
            out.append(f"  ({len(log.kills) - len(shown)} earlier kills are not shown)")
        ran: Counter[str] = Counter()
        for kill in shown:
            what = owner(kill, owners)
            ran[what] += 1
            when = clock.show(kill.when) if kill.when else "time unknown"
            memory_used = f", {size(kill.rss)} resident" if kill.rss is not None else ""
            cause = (f"the memory limit of {kill.limit} was reached (the MemoryMax of a unit, or a container's limit)"
                     if kill.limit else "the whole host was out of memory")
            asked = f" (the allocation of {kill.invoked_by} started the OOM killer)" if kill.invoked_by else ""
            out.append(f"  {when}  {kill.program} pid {kill.pid}{memory_used}: {what}; {cause}{asked}")
        if len(ran) > 1:
            out.append("by what ran them: " + "; ".join(f"{what}: {count}" for what, count in ran.most_common(10)))
        if any(kill.limit is None for kill in log.kills):
            out.append("php_fpm_capacity tells whether the PHP-FPM pools fit in the memory of the host")
    out += ["", *pressure.describe()]
    return "\n".join(out).rstrip() + "\n"


# -- PHP-FPM pools against the memory of the host --------------------------------------------------------------------

FPM_WORKER = re.compile(r"^php-fpm[\w.-]*: pool (?P<pool>\S+)")
FPM_MASTER = re.compile(r"^php-fpm[\w.-]*: master process \((?P<conf>[^)]+)\)")
SIZE = re.compile(r"^\s*(-?\d+)\s*([KMG]?)B?\s*$", re.IGNORECASE)


def memory_limit_kib(value: str) -> float | None:
    """A PHP memory_limit in KiB: 512M, 1G, 134217728; None for -1 (no limit) or a value that is not a size."""
    match = SIZE.match(value)
    if not match or int(match.group(1)) < 0:
        return None
    number, unit = int(match.group(1)), match.group(2).upper()
    return number * {"": 1 / 1024, "K": 1, "M": 1024, "G": 1048576}[unit]


@dataclass
class PoolLoad:
    """A PHP-FPM pool, its configuration and the workers that run now."""

    name: str
    version: str | None
    pool: Pool | None            # None: a pool that runs but that the configuration read does not declare
    workers: list[Process] = field(default_factory=list)
    memory_limit: str = ""

    @property
    def max_children(self) -> int | None:
        value = self.pool.get("pm.max_children") if self.pool else None
        return int(value) if value and value.isdigit() else None

    @property
    def mean(self) -> float | None:
        return sum(worker.rss for worker in self.workers) / len(self.workers) if self.workers else None

    @property
    def largest(self) -> int | None:
        return max(worker.rss for worker in self.workers) if self.workers else None

    @property
    def peak(self) -> float | None:
        """The resident memory of the pool with max_children workers of the mean size of those running now."""
        return self.max_children * self.mean if self.max_children and self.mean is not None else None


def pool_memory_limit(pool: Pool, configuration: Configuration) -> str:
    """The memory_limit a pool's workers start with: its ini files, then its php_value and php_admin_value."""
    layers = [webconfig.ini_layer(configuration, webconfig.php_build(file_of(pool.source))),
              Layer(f"pool {pool.name}", tuple(pool.applied()))]
    steps = webconfig.effective(layers, "memory_limit")
    return webconfig.winner(steps).value if steps else f"{PHP_DEFAULT_MEMORY_LIMIT} (PHP's default)"


def is_php_fpm(process: Process) -> bool:
    return bool(FPM_WORKER.match(process.args) or FPM_MASTER.match(process.args))


def pool_loads(processes: dict[int, Process], configuration: Configuration | None) -> list[PoolLoad]:
    """Every pool of the configuration, then every pool that runs without being declared there, each with its
    workers: `php-fpm: pool <name>` processes, whose master names the configuration file and so the PHP version."""
    pools = configuration.pools if configuration else []
    loads: dict[tuple[str | None, str], PoolLoad] = {}
    for pool in pools:
        loads.setdefault((pool.version, pool.name), PoolLoad(pool.name, pool.version, pool))
    for process in sorted(processes.values(), key=lambda process: process.pid):
        worker = FPM_WORKER.match(process.args)
        if not worker:
            continue
        name = worker.group("pool")
        master = processes.get(process.ppid)
        conf = FPM_MASTER.match(master.args) if master else None
        version = webconfig.php_build(conf.group("conf")).version if conf else None
        load = loads.get((version, name))
        if load is None and version is None:   # RHEL, or a master not visible: the name alone, when one pool has it
            named = [found for (_, pool_name), found in loads.items() if pool_name == name]
            load = named[0] if len(named) == 1 else None
        if load is None:
            load = loads.setdefault((version, name), PoolLoad(name, version, None))
        load.workers.append(process)
    for load in loads.values():
        if load.pool is not None and configuration is not None:
            load.memory_limit = pool_memory_limit(load.pool, configuration)
    return list(loads.values())


def program_of(process: Process) -> str:
    """The name a process is grouped under: its program, without the `:` of a title (nginx: worker process)."""
    return process.program.rstrip(":") or "?"


def other_consumers(processes: dict[int, Process]) -> tuple[list[tuple[str, int, int]], int]:
    """(program, processes, resident KiB) of the largest programs other than PHP-FPM, and the resident memory of all
    of them."""
    sizes: Counter[str] = Counter()
    counts: Counter[str] = Counter()
    for process in processes.values():
        if process.rss <= 0 or is_php_fpm(process):
            continue
        name = "Node.js (node)" if program_of(process) in NODE_BINARIES else program_of(process)
        sizes[name] += process.rss
        counts[name] += 1
    largest = [(name, counts[name], rss) for name, rss in sizes.most_common(MAX_CONSUMERS) if rss >= CONSUMER_FLOOR]
    return largest, sum(sizes.values())


def describe_pool(load: PoolLoad) -> list[str]:
    where_declared = f", {load.pool.source}" if load.pool else ""
    title = f"pool {load.name} (PHP {load.version or 'version not in the path'}{where_declared})"
    if load.pool is None:
        title += ": runs, but the configuration read does not declare it: its max_children is unknown"
    settings = []
    if load.pool:
        settings.append(f"pm {load.pool.get('pm') or 'not set'}")
        settings.append(f"max_children {load.max_children if load.max_children is not None else 'not set'}")
    out = [f"  {title}" + (": " + ", ".join(settings) if settings else "")]
    if load.workers:
        out.append(f"    now: {len(load.workers)} worker(s), {size(load.mean or 0)} each on average, "
                   f"{size(load.largest or 0)} the largest")
    else:
        out.append("    now: no worker runs (pm ondemand, or the pool is down): its size is not measured")
    if load.peak is not None and load.max_children:
        out.append(f"    at max_children: {size(load.peak)}, up to {size(load.max_children * (load.largest or 0))} "
                   "if each grew to the largest")
    if load.memory_limit and load.max_children:
        limit = memory_limit_kib(load.memory_limit.split()[0])
        bound = (f"{size(limit * load.max_children)} if every worker used all of it" if limit
                 else "no limit: a worker can use all the memory of the host")
        out.append(f"    memory_limit {load.memory_limit}: {bound}")
    if load.max_children and len(load.workers) >= load.max_children:
        out.append(f"    every one of its {load.max_children} workers runs: when all are busy, requests wait in its "
                   "listen queue (502 or 504 under load; its PHP-FPM log says \"server reached pm.max_children\")")
    return out


def describe_capacity(loads: list[PoolLoad], processes: dict[int, Process], memory: Memory,
                      notes: list[str]) -> str:
    out = [memory.describe()]
    out += [f"note: {note}" for note in notes]
    if not loads:
        out += ["", "no PHP-FPM pool: none is declared in the configuration read, and no `php-fpm: pool` process "
                "runs"]
    else:
        out += ["", "PHP-FPM pools, measured now (the resident memory of each worker):"]
        for load in loads:
            out += describe_pool(load)
    consumers, others = other_consumers(processes)
    if consumers:
        out += ["", "the other large consumers, measured now:"]
        out += [f"  {name}: {count} process(es), {size(rss)}" for name, count, rss in consumers]
    measured = [load for load in loads if load.peak is not None]
    if memory.total is not None and measured:
        peak = sum(load.peak or 0 for load in measured)
        largest = sum((load.max_children or 0) * (load.largest or 0) for load in measured)
        need = peak + others
        verdict = (f"fits, {size(memory.total - need)} to spare" if need <= memory.total else
                   f"exceeds the memory of the host by {size(need - memory.total)}: under full load the host swaps, "
                   "then the kernel kills processes (oom_kills)")
        out += ["", f"total: the pools at max_children ({size(peak)}, up to {size(largest)} with the largest "
                f"workers) and every other process now ({size(others)}): {size(need)} of {size(memory.total)}: "
                f"{verdict}"]
        unmeasured = [load.name for load in loads if load.peak is None]
        if unmeasured:
            out.append("  not counted, without a running worker or a max_children: " + ", ".join(unmeasured))
    out += ["", "note: resident memory counts what the workers share (OPcache, libraries) once in each of them: the "
            "sums overestimate"]
    return "\n".join(out).rstrip() + "\n"
