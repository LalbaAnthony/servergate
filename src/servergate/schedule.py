"""Scheduled tasks, read on this machine: the lines of /etc/crontab, /etc/cron.d and the login user's crontab, the
scripts of the run-parts directories (/etc/cron.hourly...), the systemd timers with the service each one starts; the
website each task works for; and whether each cron line ran, from the journal of cron.

Pure functions over text that already went through `SSH.read()`, redaction included: nothing here reaches a host or
decides a refusal. The text is the output of tools/system.SCHEDULE, in sections that a line `@@ <name>` opens.
A cron line can carry a credential: the redaction masks it by its key name only (docs/security.md). The crontabs of
the other users, in /var/spool/cron, are root's only and are not read.
"""
from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

from servergate import confparse, logparse, policy, systemd
from servergate.capacity import journal_closed
from servergate.webconfig import Configuration

RUN_MINUTES = 24 * 60
MAX_TASKS = 200
SPECIAL = re.compile(r"^@(reboot|yearly|annually|monthly|weekly|daily|midnight|hourly)\s+(.*)$")
FIELDS = re.compile(r"^(\S+\s+\S+\s+\S+\s+\S+\s+\S+)\s+(.*)$")
CRON_FIELD = re.compile(r"^[\d*/,?LW#A-Za-z-]+$")
ENVIRONMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\s*=")
# Debian's cron reads the files of /etc/cron.d, and its run-parts the scripts of /etc/cron.daily..., whose name is
# made of letters, digits, underscores and hyphens only: `backup.sh` is skipped without a word.
DEBIAN_NAME = re.compile(r"^[A-Za-z0-9_-]+$")
# The names the run-parts of RHEL's crontabs package skips.
RHEL_SKIPPED = re.compile(r"(?:~|,|\.rpmsave|\.rpmorig|\.rpmnew|\.swp|\.cfsaved)$")
URL = re.compile(r"\bhttps?://([A-Za-z0-9.-]+)", re.IGNORECASE)
KINDS = ((re.compile(r"wp-cron\.php"), "WordPress cron (wp-cron.php)"),
         (re.compile(r"\bcron\s+event\s+run\b"), "WordPress cron (WP-CLI)"),
         (re.compile(r"\bartisan\s+schedule:run\b"), "Laravel scheduler"),
         (re.compile(r"\bartisan\s+queue:work\b"), "Laravel queue worker"),
         (re.compile(r"\bbin/console\b"), "Symfony console"))
# `<time> <host> CRON[<pid>]: (<user>) CMD (<command>)`: Debian's cron and RHEL's cronie (CROND).
RUN_LINE = re.compile(r"^(?P<time>\d{4}-\d{2}-\d{2}T\S+) \S+ (?i:[\w/.-]*cron\w*)\[\d+\]: \((?P<user>[^)]*)\) "
                      r"CMD \((?P<command>.*)\)\s*$")
TIMER_SHOWN = frozenset({"OnCalendar", "OnBootSec", "OnStartupSec", "OnActiveSec", "OnUnitActiveSec",
                         "OnUnitInactiveSec", "RandomizedDelaySec", "Persistent", "Unit"})


@dataclass
class Task:
    """A cron line, or a systemd timer and the service it starts."""

    title: str                   # where it is declared
    schedule: str
    user: str
    command: str
    root: str | None = None      # the WorkingDirectory of a timer's service
    sites: list[str] = field(default_factory=list)
    kind: str = ""
    runs: list[datetime] | None = None   # None: not looked for
    notes: list[str] = field(default_factory=list)


@dataclass
class Schedule:
    clock: logparse.Clock
    login: str = ""
    debian: bool = False
    tasks: list[Task] = field(default_factory=list)
    timers: list[Task] = field(default_factory=list)
    periodic: dict[str, list[tuple[str, str]]] = field(default_factory=dict)   # directory -> (name, why skipped)
    files: list[str] = field(default_factory=list)                            # what is wrong with a cron file
    runs: str = ""               # why the runs were not read, or "" when they were
    notes: list[str] = field(default_factory=list)


def cron_task(text: str, source: str, user: str | None) -> Task | None:
    """A cron line: five fields or an @word, the user for a system crontab (`user` None), then the command. An
    environment line (MAILTO=, PATH=) is no task."""
    text = text.strip()
    if not text or ENVIRONMENT.match(text):
        return None
    special = SPECIAL.match(text)
    fields = None if special else FIELDS.match(text)
    if special:
        schedule, rest = "@" + special.group(1), special.group(2)
    elif fields and all(CRON_FIELD.match(part) for part in fields.group(1).split()):
        schedule, rest = " ".join(fields.group(1).split()), fields.group(2)
    else:
        return None
    if user is None:
        words = rest.split(None, 1)
        if len(words) < 2:
            return None
        user, rest = words
    command = rest.strip()
    if not command:
        return None
    return Task(source, schedule, user, command)


def parse_cron_files(lines: list[str], debian: bool) -> tuple[list[Task], list[str]]:
    """The cron.d section: `file <mode>|<owner>|<1 when it ends with a line break>|<path>` before the lines of each
    file, `unreadable <path>` for a file the login user cannot read."""
    tasks: list[Task] = []
    problems: list[str] = []
    ignored: set[str] = set()
    for raw in lines:
        if raw.startswith("unreadable "):
            problems.append(f"{raw[len('unreadable '):]}: not readable by the login user")
            continue
        if raw.startswith("file "):
            mode, owner, newline, path = (raw[len("file "):].split("|", 3) + ["", "", "", ""])[:4]
            name = posixpath.basename(path)
            if debian and not DEBIAN_NAME.match(name):
                problems.append(f"{path}: Debian's cron ignores it: its name holds a character other than letters, "
                                "digits, _ and -")
                ignored.add(path)
            if owner and owner != "root":
                problems.append(f"{path}: owned by {owner}, not root: cron ignores it (WRONG FILE OWNER)")
                ignored.add(path)
            if mode[-2:].isdigit() and (int(mode[-2]) & 2 or int(mode[-1]) & 2):
                problems.append(f"{path}: mode {mode}, writable by group or others: cron ignores it (INSECURE MODE)")
                ignored.add(path)
            if newline == "0":
                problems.append(f"{path}: its last line ends without a line break: cron ignores that line")
            continue
        parsed, _ = confparse.config_lines([raw])
        for line in parsed:
            task = cron_task(line.text, line.source, None)
            if task:
                if line.file in ignored:
                    task.notes.append("in a file cron ignores (see below)")
                tasks.append(task)
    return tasks, problems


def parse_periodic(lines: list[str], debian: bool) -> dict[str, list[tuple[str, str]]]:
    """`<directory>|<x when executable>|<name>`: each script with why run-parts skips it, or ""."""
    found: dict[str, list[tuple[str, str]]] = {}
    for raw in lines:
        parts = raw.split("|", 2)
        if len(parts) != 3:
            continue
        directory, executable, name = parts
        why = ""
        if executable != "x":
            why = "not executable"
        elif debian and not DEBIAN_NAME.match(name):
            why = "Debian's run-parts skips a name with a character other than letters, digits, _ and -"
        elif not debian and RHEL_SKIPPED.search(name):
            why = "run-parts skips this suffix"
        found.setdefault(directory, []).append((name, why))
    return found


def place(unit: systemd.Unit) -> tuple[str, str]:
    """(where a unit belongs, its name): "" for the system, the directory of a user unit; a timer starts the service
    of the same place."""
    where = posixpath.dirname(unit.files[0]) if unit.scope == "user" and unit.files else ""
    return where, unit.name


def parse_timers(lines: list[str], enabled: set[str], stamps: dict[str, int],
                 clock: logparse.Clock) -> tuple[list[Task], list[str]]:
    """The timers section: the active lines of each timer, then the section headers and the ExecStart, User, Group
    and WorkingDirectory lines of the service it starts; `masked <path>` and `unreadable <path>`. `stamps`: the last
    trigger of each persistent timer, epoch seconds."""
    notes: list[str] = []
    raws: list[str] = []
    for raw in lines:
        if raw.startswith("masked "):
            notes.append(f"{posixpath.basename(raw[len('masked '):])} is masked (a link to /dev/null): it never "
                         "starts")
        elif raw.startswith("unreadable "):
            notes.append(f"{raw[len('unreadable '):]}: not readable by the login user")
        else:
            raws.append(raw)
    units = systemd.parse_units(raws)
    services = {place(unit): unit for unit in units if unit.name.endswith(".service")}
    timers: list[Task] = []
    for unit in units:
        if not unit.name.endswith(".timer"):
            continue
        settings = [f"{name}={value}" for section, name, value in unit.directives
                    if section == "Timer" and name in TIMER_SHOWN]
        service_name = unit.last("Unit", "Timer") or unit.name[:-len(".timer")] + ".service"
        service = services.get((place(unit)[0], service_name))
        command = service.command if service and service.command else ""
        user = (service.last("User") if service else None) or ("the unit's owner" if unit.scope == "user" else "root")
        task = Task(f"{unit.name} ({', '.join(unit.files)})", ", ".join(settings) or "no trigger set",
                    user, command.lstrip("-@:+!"))
        task.root = ((service.last("WorkingDirectory") or "").lstrip("-") or None) if service else None
        task.notes.append(f"starts {service_name}" + ("" if service else ", whose unit file was not found"))
        if unit.scope == "system" and unit.name not in enabled:
            task.notes.append("in no .wants directory: probably not enabled, so it never starts")
        stamp = stamps.get(unit.name)
        if stamp is not None:
            task.notes.append(f"last trigger: {clock.show(datetime.fromtimestamp(stamp, timezone.utc))} (its stamp, "
                              "kept for a persistent timer)")
        timers.append(task)
    return timers, notes


def parse_runs(lines: list[str], clock: logparse.Clock) -> tuple[dict[tuple[str, str], list[datetime]], str]:
    """The CMD lines of the cron journal by (user, command), and why the journal could not be read, or ""."""
    closed = journal_closed(lines)
    runs: dict[tuple[str, str], list[datetime]] = {}
    for raw in lines:
        match = RUN_LINE.match(raw)
        written = logparse.ISO.match(match.group("time")) if match else None
        if match and written:
            runs.setdefault((match.group("user"), match.group("command").strip()), []).append(
                logparse.iso_time(written, clock))
    return runs, closed


def runs_of(task: Task, runs: dict[tuple[str, str], list[datetime]]) -> list[datetime]:
    """The runs logged for a cron line: the same user and command, or a command that cron logged cut short."""
    exact = runs.get((task.user, task.command))
    if exact is not None:
        return exact
    return sorted(moment for (user, command), moments in runs.items() for moment in moments
                  if user == task.user and len(command) >= 40 and task.command.startswith(command))


# -- the website of a task -------------------------------------------------------------------------------------------

def path_in(command: str, directory: str) -> bool:
    return re.search(r"(?<![\w./-])" + re.escape(directory.rstrip("/")) + r"(?=$|[/\s'\";&|)])", command) is not None


def attach(task: Task, configuration: Configuration | None) -> None:
    """The websites a task works for: the site a URL of its command names, else the site whose docroot or project
    directory (the parent of a `public` docroot) its command or working directory names, the longest one."""
    text = " ".join(part for part in (task.command, task.root or "") if part)
    task.kind = next((label for pattern, label in KINDS if pattern.search(text)), "")
    if configuration is None:
        return
    labels: list[str] = []
    for name in URL.findall(text):
        labels += [site.label for site in configuration.find(name)]
    matched: list[tuple[int, str]] = []
    for docroot, sites in configuration.local_docroots().items():
        for directory in {posixpath.normpath(docroot), policy.project_directory(docroot)}:
            if directory != "/" and path_in(text, directory):
                matched += [(len(directory), site.label) for site in sites]
    if matched:
        longest = max(length for length, _ in matched)
        labels += [label for length, label in matched if length == longest]
    task.sites = list(dict.fromkeys(labels))


# -- the whole --------------------------------------------------------------------------------------------------------

def parse(text: str, configuration: Configuration | None) -> Schedule | None:
    """The output of tools/system.SCHEDULE; None when it does not start with the server's clock."""
    clock, rest = logparse.read_clock(text)
    if clock is None:
        return None
    sections = confparse.sections(rest)
    found = Schedule(clock)
    found.login = next((raw.strip() for raw in sections.get("login", []) if raw.strip()), "")
    found.debian = any(raw.strip() == "debian" for raw in sections.get("layout", []))
    parsed, others = confparse.config_lines(sections.get("crontab", []))
    found.tasks = [task for line in parsed for task in [cron_task(line.text, line.source, None)] if task]
    found.files += [f"{raw[len('unreadable '):]}: not readable by the login user" for raw in others
                    if raw.startswith("unreadable ")]
    tasks, problems = parse_cron_files(sections.get("crond", []), found.debian)
    found.tasks += tasks
    found.files += problems
    user_lines = sections.get("user", [])
    if any(raw.lower().startswith("no crontab for") for raw in user_lines):
        found.notes.append(f"{found.login or 'the login user'} has no crontab")
    else:
        found.tasks += [task for raw in user_lines
                        for task in [cron_task(raw, f"crontab of {found.login or 'the login user'}",
                                               found.login or "")] if task]
    found.periodic = parse_periodic(sections.get("periodic", []), found.debian)
    enabled = {raw.strip() for raw in sections.get("enabled", []) if raw.strip()}
    stamps: dict[str, int] = {}
    for raw in sections.get("stamps", []):
        written, _, path = raw.strip().partition(" ")
        name = posixpath.basename(path)
        if written.isdigit() and name.startswith("stamp-"):
            stamps[name[len("stamp-"):]] = int(written)
    found.timers, notes = parse_timers(sections.get("timers", []), enabled, stamps, clock)
    found.notes += notes
    runs, found.runs = parse_runs(sections.get("runs", []), clock)
    for task in found.tasks + found.timers:
        attach(task, configuration)
    if not found.runs:
        for task in found.tasks:
            task.runs = runs_of(task, runs)
        if not runs and found.tasks:
            found.runs = ("the journal of cron holds no CMD line in the last 24 hours: cron logs elsewhere "
                          "(/var/log/cron, /var/log/syslog), or nothing ran")
    return found


def describe(found: Schedule, configuration: Configuration | None) -> str:
    clock = found.clock
    out = [f"server time {clock.show(clock.now)} (UTC{clock.offset()}); runs read from the journal of cron.service "
           "and crond.service over the last 24 hours"]
    if found.runs:
        out.append(f"runs not read: {found.runs}")
    if configuration is None:
        out.append("the nginx and Apache configuration could not be read: no task is joined to a website")
    out += ["", "cron lines:" if found.tasks else "cron lines: none in /etc/crontab, /etc/cron.d and the crontab of "
            f"{found.login or 'the login user'}"]
    for task in found.tasks[:MAX_TASKS]:
        out += describe_task(task, clock)
    if len(found.tasks) > MAX_TASKS:
        out.append(f"  and {len(found.tasks) - MAX_TASKS} more")
    if found.files:
        out += ["", "cron files:"] + [f"  {problem}" for problem in found.files]
    if found.periodic:
        out += ["", "run-parts directories (run by /etc/crontab, /etc/cron.d or anacron):"]
        for directory, entries in found.periodic.items():
            run = [name for name, why in entries if not why]
            out.append(f"  {directory}: " + (", ".join(run) or "nothing it runs"))
            out += [f"    skipped: {name}: {why}" for name, why in entries if why]
    out += ["", "systemd timers:" if found.timers else "systemd timers: none found"]
    for timer in found.timers[:MAX_TASKS]:
        out += describe_task(timer, clock)
    out += ["", *[f"note: {note}" for note in found.notes],
            "note: the crontabs of the other users (/var/spool/cron) are readable by root only: they are not listed"]
    return "\n".join(out).rstrip() + "\n"


def describe_task(task: Task, clock: logparse.Clock) -> list[str]:
    out = [f"  {task.title}  {task.schedule}  as {task.user}: {task.command or '(no command read)'}"]
    if task.root:
        out.append(f"    working directory: {task.root}")
    if task.sites or task.kind:
        out.append("    site: " + (", ".join(task.sites) or "none of the configuration")
                   + (f" ({task.kind})" if task.kind else ""))
    if task.runs is not None:
        if task.runs:
            out.append(f"    runs: {len(task.runs)} in the last 24 hours, the last at {clock.show(max(task.runs))}")
        elif task.schedule == "@reboot":
            out.append("    runs: none logged in the last 24 hours (it runs at boot only)")
        else:
            out.append("    runs: none logged in the last 24 hours")
    out += [f"    {note}" for note in task.notes]
    return out
