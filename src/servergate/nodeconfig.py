"""Parse what the Node.js tools read, and join it: processes with their systemd unit, working directory, binary and
listening sockets; the systemd units that start Node.js; the Node.js installations; the PM2 homes, their dump.pm2
and the live list of `pm2 jlist`; package.json files; the websites of webconfig.py that send requests to an
application, by proxy or through Passenger.

Pure functions over text that already went through `SSH.text()`, redaction included: nothing here reaches a host or
decides a refusal. The text is the output of the scripts of tools/node.py, in sections that a line `@@ <name>` opens.

What the login user cannot see is said, not guessed: another user's process shows its command line and its systemd
unit, never its working directory, its binary or its sockets; with /proc mounted `hidepid`, it does not show at all.
"""
from __future__ import annotations

import itertools
import json
import posixpath
import re
import shlex
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable

from servergate import webconfig
from servergate.output import json_document
from servergate.policy import APP_FILES, PM2_FILES, unit_template
from servergate.webconfig import Configuration, DeclaredLog, Line, Site

SECTION = "@@ "

# Programs that start Node.js, or are Node.js under another name.
NODE_BINARIES = frozenset({"node", "nodejs"})
NODE_PROGRAMS = NODE_BINARIES | {"npm", "npx", "yarn", "pnpm", "pm2", "pm2-runtime", "nodemon", "ts-node", "tsx"}
SHELLS = frozenset({"sh", "bash", "dash", "zsh"})
# A short option cluster of a shell that includes -c: sh -c, bash -lc, sh -ec.
COMMAND_OPTION = re.compile(r"-[A-Za-z]*c[A-Za-z]*\Z")
SHELL_NODE = re.compile(r"(?:^|[\s;&|/(])(?:node|nodejs|npm|npx|yarn|pnpm|pm2|pm2-runtime)(?:\s|$|;)")
# Process titles that Node.js programs give themselves.
NODE_TITLES = ("PM2 v", "next-server", "next-router-worker", "Passenger NodeApp", "Passenger AppPreloader")
GOD_DAEMON = re.compile(r"^PM2 v[\d.]+: God Daemon \((?P<home>.+)\)$")

# Environment variables whose value is shown: they say how the application runs and hold no secret. Of the others,
# only the names are shown.
SHOWN_VALUES = frozenset({"NODE_ENV", "PORT", "HOST", "NODE_OPTIONS", "PM2_HOME", "TZ", "APP_ENV", "LOG_LEVEL",
                          "NODE_EXTRA_CA_CERTS"})
# Names that every process inherits: left out of the environment of a PM2 app.
INHERITED = re.compile(r"^(?:PATH|HOME|USER|LOGNAME|SHELL|PWD|OLDPWD|LANG|LANGUAGE|TERM|SHLVL|MAIL|_|INVOCATION_ID|"
                       r"JOURNAL_STREAM|SYSTEMD_EXEC_PID|MOTD_SHOWN|LS_COLORS|LESSOPEN|LESSCLOSE|EDITOR|HOSTNAME|"
                       r"(?:LC|SSH|XDG|NVM|PM2|DBUS|SUDO)_\w*|pm_\w*|unique_id|km_link|vizion_running)$")
MAX_NAMES = 40
VERSION_IN_PATH = re.compile(r"/v?(\d+\.\d+\.\d+)(?:/|$)")
MAJOR_IN_PATH = re.compile(r"(?:/opt/plesk/node/|/alt-nodejs|/ea-nodejs)(\d+)(?:/|$)")
SOURCES = (("/.nvm/", "nvm"), ("/n/versions/", "n"), ("/.volta/", "volta"), ("/fnm/", "fnm"), ("/.asdf/", "asdf"),
           ("/opt/plesk/node/", "Plesk"), ("/opt/alt/alt-nodejs", "CloudLinux"), ("/ea-nodejs", "cPanel"))


# -- model -----------------------------------------------------------------------------------------------------

@dataclass
class Process:
    pid: int
    ppid: int
    elapsed: int                 # seconds since it started
    rss: int                     # resident memory, KiB
    user: str
    args: str
    unit: str | None = None      # the systemd unit or scope of its cgroup
    cwd: str | None = None       # readable for the login user's own processes only
    exe: str | None = None
    listens: list[str] = field(default_factory=list)   # addresses as ss writes them

    @property
    def program(self) -> str:
        words = self.args.split()
        return posixpath.basename(words[0]) if words else ""

    def is_node(self) -> bool:
        if self.exe and posixpath.basename(self.exe) in NODE_BINARIES:
            return True
        return self.program in NODE_PROGRAMS or self.args.startswith(NODE_TITLES)

    def summary(self) -> str:
        return f"pid {self.pid} {self.user}, up {duration(self.elapsed)}, {self.rss / 1024:.0f} MB: {self.args}"


@dataclass(frozen=True)
class Socket:
    address: str                 # as ss writes it: 127.0.0.1:3000, *:3000, /run/app.sock
    pids: tuple[int, ...]        # empty when the socket belongs to another user


@dataclass
class Unit:
    """A systemd service that starts Node.js: its unit file, then its drop-ins, as `file:line:content`."""

    name: str                    # acme-api.service; a template keeps its @: app@.service
    scope: str                   # "system" or "user"
    files: list[str] = field(default_factory=list)
    directives: list[tuple[str, str, str]] = field(default_factory=list)   # (section, name, value), in order
    sources: dict[str, str] = field(default_factory=dict)                 # directive name -> file:line of the last

    def values(self, name: str) -> list[str]:
        """Every value of a [Service] directive, in order; an empty value resets the list, as systemd does."""
        found: list[str] = []
        for section, key, value in self.directives:
            if section == "Service" and key == name:
                found = [] if value == "" else [*found, value]
        return found

    def last(self, name: str, section: str = "Service") -> str | None:
        found = [value for where, key, value in self.directives if where == section and key == name]
        return found[-1] if found else None

    @property
    def command(self) -> str | None:
        starts = self.values("ExecStart")
        return starts[-1] if starts else None

    def environment(self) -> dict[str, str]:
        variables: dict[str, str] = {}
        for value in self.values("Environment"):
            for word in split_words(value):
                name, separator, setting = word.partition("=")
                name = name.strip("\"'")   # a quote left by redaction, which masks up to the end of the word
                if separator and name:
                    variables[name] = setting
        return variables

    def is_pm2_daemon(self) -> bool:
        """The unit `pm2 startup` writes: it starts the PM2 daemon, which starts the applications."""
        words = command_words(self.command or "")
        return bool(words) and posixpath.basename(words[0]) in ("pm2", "pm2-runtime") and "resurrect" in words

    def instance_of(self, unit: str | None) -> bool:
        """`unit`, the unit of a process's cgroup, is this service or an instance of this template."""
        return unit is not None and (unit == self.name or unit_template(unit) == self.name)


@dataclass
class Runtime:
    path: str                    # where it was found
    real: str                    # resolved on the host
    owner: str
    version: str                 # as `node -v` printed it, else read from the path, else ""
    on_path: bool = False        # the `node` of the login PATH
    globals: dict[str, str] = field(default_factory=dict)   # globally installed package -> version

    @property
    def source(self) -> str:
        return next((label for marker, label in SOURCES if marker in self.real), "system")


@dataclass
class Pm2App:
    """One application of a PM2 home: an entry of dump.pm2, or of `pm2 jlist` when `live`."""

    home: str
    name: str
    pm_id: Any = None
    mode: str = ""
    instances: Any = None
    script: str = ""
    cwd: str = ""
    interpreter: str = ""
    node_version: str = ""
    args: str = ""
    out_log: str = ""
    err_log: str = ""
    status: str = ""
    restarts: Any = None
    unstable: Any = None
    since: int | None = None     # pm_uptime: when the current process started, epoch milliseconds
    environment: dict[str, str] = field(default_factory=dict)
    live: bool = False
    pid: int | None = None
    memory: int | None = None    # bytes
    cpu: Any = None


@dataclass
class Pm2Home:
    path: str
    daemon: Process | None = None
    unit: str | None = None      # the systemd unit that starts its daemon
    dump: str = ""               # path of the dump.pm2 read
    dump_time: int | None = None   # its last write, epoch seconds
    apps: list[Pm2App] = field(default_factory=list)
    note: str = ""               # why its apps are not known


@dataclass
class Discovery:
    """What the discovery script printed."""

    login: str = ""
    login_uid: str = ""
    login_home: str = ""
    processes: dict[int, Process] = field(default_factory=dict)
    sockets: list[Socket] = field(default_factory=list)
    units: list[Unit] = field(default_factory=list)
    runtimes: list[Runtime] = field(default_factory=list)
    path_node: str = ""          # `command -v node` of the login user
    pm2_homes: dict[str, Pm2Home] = field(default_factory=dict)
    unanswered: list[str] = field(default_factory=list)   # local proxy backends no application answers

    def node_units(self) -> list[Unit]:
        return [unit for unit in self.units if runs_node(unit.command or "")]

    def hidepid(self) -> bool:
        """Only the login user's processes are visible: /proc is mounted with hidepid."""
        return bool(self.processes) and 1 not in self.processes


@dataclass
class File:
    """A file read in a directory the host declares (tools/node.py fetch)."""

    path: str                    # resolved path
    body: str | None = None      # None: absent
    mtime: int | None = None
    note: str = ""               # why it was not read


@dataclass
class App:
    kind: str                    # "systemd", "pm2", "passenger", "process"
    title: str
    user: str = ""
    root: str | None = None
    command: str = ""
    node: str = ""
    environment: list[str] = field(default_factory=list)
    details: list[str] = field(default_factory=list)
    processes: list[Process] = field(default_factory=list)
    keys: list[tuple[str, str]] = field(default_factory=list)   # (address key, how it is known)
    sites: list[str] = field(default_factory=list)
    logs: list[str] = field(default_factory=list)
    files: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


# -- small helpers ---------------------------------------------------------------------------------------------

def split_words(value: str) -> list[str]:
    try:
        return shlex.split(value)
    except ValueError:   # an unbalanced quote
        return value.split()


def command_words(command: str) -> list[str]:
    """The words of a systemd ExecStart, without its prefixes (- @ : + !) and the `env` in front of a program."""
    words = split_words(command.lstrip("-@:+!"))
    if words and posixpath.basename(words[0]) == "env":
        words = list(itertools.dropwhile(lambda word: "=" in word or word.startswith("-"), words[1:]))
    return words


def runs_node(command: str) -> bool:
    """The command starts Node.js: node, npm, yarn, pm2..., a program of node_modules/.bin, or a shell that runs one."""
    words = command_words(command)
    if not words:
        return False
    program = posixpath.basename(words[0])
    if program in NODE_PROGRAMS or "/node_modules/.bin/" in words[0]:
        return True
    return program in SHELLS and bool(SHELL_NODE.search(" ".join(words[1:])))


def duration(seconds: int) -> str:
    if seconds < 3600:
        return f"{seconds // 60} min"
    if seconds < 86400:
        return f"{seconds // 3600} h {seconds % 3600 // 60} min"
    return f"{seconds // 86400} d {seconds % 86400 // 3600} h"


def version_of(path: str, runtimes: Iterable[Runtime]) -> str:
    """The Node.js version of a binary: `node -v` of that installation, else the version its path carries."""
    for runtime in runtimes:
        if path in (runtime.path, runtime.real) and runtime.version:
            return runtime.version
    exact = VERSION_IN_PATH.search(path)
    if exact:
        return "v" + exact.group(1)
    major = MAJOR_IN_PATH.search(path)
    return f"v{major.group(1)}.x" if major else ""


def shown_environment(variables: dict[str, str], inherited: bool = False) -> list[str]:
    """NAME=value for the names of SHOWN_VALUES, NAME alone for the others."""
    names = [name for name in variables if not (inherited and INHERITED.match(name))]
    shown = [f"{name}={variables[name]}" if name in SHOWN_VALUES else name for name in sorted(names)]
    if len(shown) > MAX_NAMES:
        shown = shown[:MAX_NAMES] + [f"{len(shown) - MAX_NAMES} more"]
    return shown


def address_key(address: str) -> str | None:
    """A listening address or a proxy target in the form webconfig.address_key gives a FastCGI address:
    127.0.0.1:3000, *:3000, [::]:3000, http://localhost:3000/x and 3000 are one port; /run/app.sock,
    http://unix:/run/app.sock:/x and unix:/run/app.sock|http://localhost/ are one socket."""
    target = address.strip().strip("\"'")
    target = re.sub(r"^(?:https?|wss?|h2c)://", "", target, flags=re.IGNORECASE)
    if target.lower().startswith("unix:"):
        path = target[len("unix:"):].split("|", 1)[0]
        path = path.split(":", 1)[0]          # nginx: http://unix:/run/app.sock:/uri
        return webconfig.address_key(path) if path.startswith("/") else None
    target = target.split("/", 1)[0] if not target.startswith("/") else target
    if target.startswith("[::ffff:"):
        target = target.replace("[::ffff:", "", 1).replace("]", "", 1)
    return webconfig.address_key(target)


def section_lines(text: str) -> dict[str, list[str]]:
    sections: dict[str, list[str]] = {}
    current: list[str] | None = None
    for raw in text.splitlines():
        if raw.startswith(SECTION):
            current = sections.setdefault(raw[len(SECTION):].strip(), [])
        elif current is not None:
            current.append(raw)
    return sections


# -- the discovery script -----------------------------------------------------------------------------------------

PS_LINE = re.compile(r"^\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\S+)\s+(.*)$")
CGROUP_LINE = re.compile(r"^/proc/(\d+)/cgroup:(?:0::|\d+:name=systemd:)(.*)$")
PROC_LINK = re.compile(r" /proc/(\d+)/(cwd|exe) -> (.+)$")
PIDS = re.compile(r"pid=(\d+)")
NETSTAT_PID = re.compile(r"^(\d+)/")


def parse_discovery(text: str) -> Discovery:
    sections = section_lines(text)
    found = Discovery()
    for raw in sections.get("processes", []):
        match = PS_LINE.match(raw)
        if match:
            pid = int(match.group(1))
            found.processes[pid] = Process(pid, int(match.group(2)), int(match.group(3)), int(match.group(4)),
                                           match.group(5), match.group(6).strip())
    for raw in sections.get("cgroups", []):
        match = CGROUP_LINE.match(raw)
        if match and int(match.group(1)) in found.processes:
            found.processes[int(match.group(1))].unit = cgroup_unit(match.group(2))
    for raw in sections.get("links", []):
        match = PROC_LINK.search(raw)
        if match and int(match.group(1)) in found.processes:
            setattr(found.processes[int(match.group(1))], match.group(2), match.group(3))
    found.sockets = parse_sockets(sections.get("listening", []))
    for socket in found.sockets:
        for pid in socket.pids:
            if pid in found.processes and socket.address not in found.processes[pid].listens:
                found.processes[pid].listens.append(socket.address)
    found.units = parse_units(sections.get("units", []))
    parse_runtimes(found, sections.get("runtimes", []))
    parse_pm2(found, sections.get("pm2", []))
    return found


def cgroup_unit(path: str) -> str | None:
    """The innermost unit of a cgroup path: /system.slice/acme.service, .../user@1000.service/app.slice/x.service,
    /user.slice/user-1000.slice/session-3.scope, /system.slice/docker-<id>.scope."""
    for part in reversed(path.strip().split("/")):
        if part.endswith((".service", ".scope")):
            return part
    return None


def parse_sockets(lines: list[str]) -> list[Socket]:
    """`ss -tlnp`, `ss -xlp`, or `netstat -tlnp`. Processes show only for the login user's own sockets."""
    sockets: list[Socket] = []
    for raw in lines:
        words = raw.split()
        if "LISTEN" in words and words[0].startswith("tcp") and len(words) >= 6 and words[3].count(":"):
            pid = NETSTAT_PID.match(words[-1])   # netstat: tcp 0 0 127.0.0.1:3000 0.0.0.0:* LISTEN 1234/node
            sockets.append(Socket(words[3], (int(pid.group(1)),) if pid else ()))
        elif "LISTEN" in words:
            index = words.index("LISTEN")
            if len(words) > index + 3:
                sockets.append(Socket(words[index + 3], tuple(int(pid) for pid in PIDS.findall(raw))))
    return sockets


def parse_units(lines: list[str]) -> list[Unit]:
    """The units of the `file:line:content` lines: unit files, then drop-ins (<unit>.d/*.conf)."""
    units: dict[tuple[str, str], Unit] = {}
    parsed, _ = webconfig.config_lines(lines)
    for file, file_lines in itertools.groupby(parsed, key=lambda line: line.file):
        directory, name = posixpath.split(file)
        dropin = directory.endswith(".service.d")
        unit_name = posixpath.basename(directory)[:-len(".d")] if dropin else name
        unit_dir = posixpath.dirname(directory) if dropin else directory
        scope = "user" if "/systemd/user" in unit_dir else "system"
        key = (unit_dir if scope == "user" else "", unit_name)
        unit = units.setdefault(key, Unit(unit_name, scope))
        unit.files.append(file)
        section = ""
        for line in joined(list(file_lines)):
            text = line.text.strip()
            header = webconfig.HEADER.match(text)
            if header:
                section = header.group(1).strip()
                continue
            name_part, separator, value = text.partition("=")
            if separator and name_part.strip():
                unit.directives.append((section, name_part.strip(), value.strip()))
                unit.sources[name_part.strip()] = line.source
    return list(units.values())


def joined(lines: list[Line]) -> list[Line]:
    """systemd lines with their `\\` continuations joined."""
    out: list[Line] = []
    carry: Line | None = None
    for line in lines:
        if carry is not None:
            line = Line(carry.file, carry.number, carry.text[:-1].rstrip() + " " + line.text.strip())
            carry = None
        if line.text.rstrip().endswith("\\"):
            carry = Line(line.file, line.number, line.text.rstrip())
            continue
        out.append(line)
    if carry is not None:
        out.append(Line(carry.file, carry.number, carry.text[:-1]))
    return out


GLOBAL_LINE = re.compile(r'^(?P<file>/.+/package\.json):\s*"version"\s*:\s*"(?P<version>[^"]*)"')
PACKAGE_NAME = re.compile(r"/node_modules/((?:@[^/]+/)?[^/]+)/package\.json$")


def parse_runtimes(found: Discovery, lines: list[str]) -> None:
    current: Runtime | None = None
    by_real: dict[str, Runtime] = {}
    for raw in lines:
        if raw.startswith("user "):
            found.login, _, rest = raw[len("user "):].partition("|")
            found.login_uid, _, found.login_home = rest.partition("|")
        elif raw.startswith("path "):
            found.path_node = raw[len("path "):].strip()
        elif raw.startswith("runtime "):
            parts = raw[len("runtime "):].split("|")
            if len(parts) != 4:
                continue
            path, real, owner, printed = parts
            version = printed.strip() if printed.strip().startswith("v") else ""
            runtime = Runtime(path, real, owner, version or version_of(real, []))
            found.runtimes.append(runtime)
            by_real[real] = runtime
        elif raw.startswith("globals "):
            current = by_real.get(raw[len("globals "):].strip())
        elif current is not None:
            match = GLOBAL_LINE.match(raw)
            if match:
                name = PACKAGE_NAME.search(match.group("file"))
                package = name.group(1) if name else posixpath.basename(posixpath.dirname(match.group("file")))
                current.globals.setdefault(package, match.group("version"))
    for runtime in found.runtimes:
        runtime.on_path = bool(found.path_node) and found.path_node in (runtime.path, runtime.real)


def parse_pm2(found: Discovery, lines: list[str]) -> None:
    """PM2 homes: those of the running daemons, the PM2_HOME of the units, and the .pm2 directories found."""
    for process in found.processes.values():
        match = GOD_DAEMON.match(process.args)
        if match:
            found.pm2_homes.setdefault(match.group("home"), Pm2Home(match.group("home"))).daemon = process
    for raw in lines:
        kind, _, path = raw.partition(" ")
        path = path.strip()
        if kind in ("home", "daemon") and path.startswith("/"):
            found.pm2_homes.setdefault(path, Pm2Home(path))
    for unit in found.units:
        home = unit.environment().get("PM2_HOME")
        if unit.is_pm2_daemon() and home and home.startswith("/"):
            found.pm2_homes.setdefault(home, Pm2Home(home)).unit = unit.name
        elif unit.is_pm2_daemon():
            for pm2_home in found.pm2_homes.values():
                if pm2_home.daemon and unit.instance_of(pm2_home.daemon.unit):
                    pm2_home.unit = unit.name


# -- files read in declared directories -------------------------------------------------------------------------

@dataclass(frozen=True)
class Wanted:
    """A file to read: `name` directly inside `directory`, which the host declares as a `kind` of directory."""

    kind: str                    # "app" (APP_FILES), "pm2" (PM2_FILES) or "docroot" (.htaccess)
    directory: str
    name: str


def wanted_dumps(found: Discovery) -> list[Wanted]:
    return [Wanted("pm2", home, name) for home in found.pm2_homes if "\n" not in home for name in PM2_FILES]


def wanted_app_files(roots: Iterable[str]) -> list[Wanted]:
    return [Wanted("app", posixpath.normpath(root), name) for root in roots for name in APP_FILES]


def app_roots(found: Discovery, configuration: Configuration | None) -> list[str]:
    """The application roots the host declares, before PM2's: WorkingDirectory of the Node.js units, the working
    directory of the running Node.js processes, Passenger app roots."""
    roots: list[str] = []
    for unit in found.node_units():
        root = (unit.last("WorkingDirectory") or "").lstrip("-")
        if root.startswith("/"):
            roots.append(posixpath.normpath(root))
    roots += [process.cwd for process in found.processes.values() if process.cwd and process.is_node()
              and process.cwd != "/"]
    if configuration:
        roots += [root for site in configuration.sites if webconfig.passenger_app(site)
                  for root in [webconfig.passenger_root(site)] if root]
    return list(dict.fromkeys(root for root in roots if "\n" not in root))


def wanted_files(found: Discovery, configuration: Configuration | None, roots: Iterable[str]) -> list[Wanted]:
    """The first read of node_apps: the files of the application roots, the PM2 dumps, the docroots' .htaccess."""
    wanted = wanted_app_files(roots) + wanted_dumps(found)
    if configuration:
        docroots = {site.docroot for site in configuration.sites if site.server == "apache" and site.docroot
                    and site.docroot.startswith("/") and "$" not in site.docroot}
        wanted += [Wanted("docroot", docroot, ".htaccess") for docroot in sorted(docroots)]
    return wanted


def later_roots(found: Discovery, configuration: Configuration | None, files: dict[Wanted, File]) -> list[str]:
    """The application roots that the files of the first read declare: the working directory of each PM2 app
    (dump.pm2, read before with read_dumps), the app root of the Passenger lines of a docroot's .htaccess."""
    roots = [app.cwd for home in found.pm2_homes.values() for app in home.apps if app.cwd.startswith("/")]
    if configuration:
        for site in configuration.sites:
            settings, _ = passenger_settings(site, files)
            root = passenger_root_of(site, settings) if passenger_on(settings) else None
            if root:
                roots.append(root)
    return list(dict.fromkeys(posixpath.normpath(root) for root in roots if "\n" not in root))


def read_dumps(found: Discovery, files: dict[Wanted, File]) -> None:
    """Give each PM2 home the applications of its dump.pm2."""
    for home in found.pm2_homes.values():
        read = files.get(Wanted("pm2", home.path, "dump.pm2"))
        if read is None or read.body is None:
            home.note = read.note if read and read.note else "no readable dump.pm2: its applications are not known"
            continue
        home.dump, home.dump_time = read.path, read.mtime
        entries = json_list(read.body)
        if entries is None:
            home.note = f"{read.path} could not be read as JSON"
            continue
        home.apps = [pm2_app(home.path, entry) for entry in entries if isinstance(entry, dict)]


def json_list(body: str) -> list[Any] | None:
    """The JSON array of a document, after the lines of text a command may print before it."""
    found = json_document(body)
    return found[1] if found is not None and isinstance(found[1], list) else None


def text_of(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, list):
        return " ".join(str(item) for item in value)
    return str(value)


def pm2_app(home: str, entry: dict[str, Any]) -> Pm2App:
    """An entry of dump.pm2 (the pm2_env of a process) or of `pm2 jlist` (pid, monit and pm2_env)."""
    live = isinstance(entry.get("pm2_env"), dict)
    env: dict[str, Any] = entry["pm2_env"] if live else entry
    variables = env.get("env") if isinstance(env.get("env"), dict) else {}
    monit = entry.get("monit") if isinstance(entry.get("monit"), dict) else {}
    pid = entry.get("pid") if isinstance(entry.get("pid"), int) and entry.get("pid") else None
    return Pm2App(
        home=home, name=text_of(env.get("name") or entry.get("name")) or "(no name)",
        pm_id=env.get("pm_id", entry.get("pm_id")), mode=text_of(env.get("exec_mode")).replace("_mode", ""),
        instances=env.get("instances"), script=text_of(env.get("pm_exec_path")), cwd=text_of(env.get("pm_cwd")),
        interpreter=text_of(env.get("exec_interpreter")), node_version=text_of(env.get("node_version")),
        args=text_of(env.get("args")), out_log=text_of(env.get("pm_out_log_path")),
        err_log=text_of(env.get("pm_err_log_path")), status=text_of(env.get("status")),
        restarts=env.get("restart_time"), unstable=env.get("unstable_restarts"),
        since=env.get("pm_uptime") if isinstance(env.get("pm_uptime"), int) else None,
        environment={str(name): text_of(value) for name, value in variables.items()},
        live=live, pid=pid, memory=monit.get("memory") if isinstance(monit.get("memory"), int) else None,
        cpu=monit.get("cpu"))


def package_summary(body: str) -> str:
    """name version, engines, the start script, main and module type, the dependencies with their ranges."""
    try:
        data = json.loads(body)
    except (ValueError, RecursionError):
        return "not valid JSON (or longer than the read limit)"
    if not isinstance(data, dict):
        return "not a JSON object"
    parts = [" ".join(text_of(data.get(key)) for key in ("name", "version") if data.get(key)) or "(no name)"]
    engines = data.get("engines")
    if isinstance(engines, dict) and engines:
        parts.append("engines " + ", ".join(f"{name} {range_}" for name, range_ in engines.items()))
    scripts = data.get("scripts") if isinstance(data.get("scripts"), dict) else {}
    if scripts.get("start"):
        parts.append(f"start: {scripts['start']}")
    for key in ("main", "type", "packageManager"):
        if data.get(key):
            parts.append(f"{key} {text_of(data[key])}")
    dependencies = data.get("dependencies") if isinstance(data.get("dependencies"), dict) else {}
    if dependencies:
        listed = ", ".join(f"{name} {range_}" for name, range_ in list(dependencies.items())[:30])
        more = f", and {len(dependencies) - 30} more" if len(dependencies) > 30 else ""
        parts.append(f"{len(dependencies)} dependencies: {listed}{more}")
    return "; ".join(parts)


def passenger_lines(body: str) -> dict[str, str]:
    """The Passenger lines that CloudLinux and cPanel write in a docroot's .htaccess, as `grep -n` printed them."""
    found: dict[str, str] = {}
    for raw in body.splitlines():
        match = webconfig.GREP_LINE.match(raw)
        words = webconfig.apache_words(match.group(2).strip()) if match else []
        if len(words) >= 2 and words[0].lower() in webconfig.APACHE_PASSENGER:
            found[webconfig.APACHE_PASSENGER[words[0].lower()]] = words[1]
    return found


# -- logs these applications declare ------------------------------------------------------------------------------

OUTPUT_FILE = re.compile(r"^(?:append|file|truncate):(/.+)$")


def standard_streams(unit: Unit) -> tuple[str, str]:
    """Where a unit sends its standard output and its standard error, as systemd writes it. With systemd's defaults,
    an unset or empty StandardOutput= is the journal, and an unset, empty or `inherit` StandardError= goes where
    standard output goes."""
    output = unit.last("StandardOutput") or "journal"
    error = unit.last("StandardError") or "inherit"
    return output, output if error == "inherit" else error


def unit_logs(unit: Unit) -> list[tuple[str, str, str]]:
    """(path, what writes it, file:line) of the files a unit sends its output to: one entry when standard error goes
    to the file of standard output."""
    output, error = standard_streams(unit)
    logs: list[tuple[str, str, str]] = []
    written = OUTPUT_FILE.match(output)
    if written:
        label = "standard output and standard error" if error == output else "standard output"
        logs.append((written.group(1), f"{label} of systemd unit {unit.name}",
                     unit.sources.get("StandardOutput", unit.files[0])))
    written = OUTPUT_FILE.match(error)
    if written and error != output:
        logs.append((written.group(1), f"standard error of systemd unit {unit.name}",
                     unit.sources.get("StandardError", unit.files[0])))
    return logs


def logs_to_journal(unit: Unit) -> bool:
    """Standard output or standard error of the unit is not sent to a file: by default, it goes to the journal."""
    return not all(OUTPUT_FILE.match(stream) for stream in standard_streams(unit))


def journal_name(unit: str) -> str:
    """The name to give `journal` for a unit: its own, or for a template the form of its instances."""
    return f"{unit[:-len('@.service')]}@<instance>.service" if unit.endswith("@.service") else unit


def declared_logs(found: Discovery) -> list[DeclaredLog]:
    """The log files the Node.js applications declare: the files of the units' StandardOutput and StandardError, the
    log of each PM2 daemon (pm2.log of its home: crashes and restarts of its apps), and the out and error logs of the
    PM2 apps (dump.pm2, read before with read_dumps)."""
    logs: list[DeclaredLog] = []
    for unit in found.node_units():
        for path, owner, source in unit_logs(unit):
            logs.append(webconfig.declared_log(path, unit.files[0], source, "errors", owner))
    for home in found.pm2_homes.values():
        if home.daemon or home.dump:
            logs.append(webconfig.declared_log(posixpath.join(home.path, "pm2.log"), home.dump or home.path,
                                               home.dump or home.path, "errors",
                                               f"log of the PM2 daemon of {home.path}: crashes and restarts of its apps"))
        for app in home.apps:
            for path, label in ((app.out_log, "output"), (app.err_log, "error output")):
                if path and path != "/dev/null":
                    logs.append(webconfig.declared_log(path, home.dump or home.path, home.dump or home.path, "errors",
                                                       f"{label} of PM2 app {app.name} ({home.path})"))
    return logs


# -- applications -------------------------------------------------------------------------------------------------

def applications(found: Discovery, configuration: Configuration | None, files: dict[Wanted, File]) -> list[App]:
    """Every Node.js application: systemd units, PM2 apps, Passenger apps, then the Node.js processes no service
    manager runs. Each gets its processes, the addresses it listens on, the sites that send it requests, its logs
    and the files of its root directory."""
    apps: list[App] = []
    claimed: set[int] = set()
    for unit in found.node_units():
        if not unit.is_pm2_daemon():
            apps.append(systemd_app(found, unit, claimed))
    for home in found.pm2_homes.values():
        apps += pm2_apps(found, home, claimed)
    if configuration:
        apps += passenger_apps(found, configuration, files, claimed)
    apps += process_apps(found, claimed)
    for app in apps:
        listening = [(key, "listening") for process in app.processes for address in process.listens
                     for key in [address_key(address)] if key]
        app.keys = listening + app.keys   # what is seen before what is presumed
        add_files(app, files)
    if configuration:
        link_sites(found, configuration, apps)
    return apps


def unit_processes(found: Discovery, unit: Unit, claimed: set[int]) -> list[Process]:
    processes = [process for process in found.processes.values() if unit.instance_of(process.unit)]
    claimed.update(process.pid for process in processes)
    return processes


def systemd_app(found: Discovery, unit: Unit, claimed: set[int]) -> App:
    command = unit.command or ""
    app = App("systemd", f"systemd unit {unit.name} ({', '.join(unit.files)})",
              user=unit.last("User") or ("the unit's user" if unit.scope == "user" else "root"),
              root=(unit.last("WorkingDirectory") or "").lstrip("-") or None, command=command)
    if unit.scope == "user":
        app.details.append("a user unit: `systemctl --user` of its owner starts it")
    words = command_words(command)
    program = words[0] if words else ""
    if posixpath.basename(program) in NODE_BINARIES and program.startswith("/"):
        version = version_of(program, found.runtimes)
        app.node = f"{program} {version}".strip()
    elif words:
        app.node = f"the node of the unit's PATH: {posixpath.basename(program)} starts it"
    restart = unit.last("Restart")
    app.details.append(f"restart: {restart or 'no (systemd default): it stays down after a crash'}")
    variables = unit.environment()
    app.environment = shown_environment(variables)
    for file in unit.values("EnvironmentFile"):
        app.environment.append(f"from file {file.lstrip('-')} (never read)")
    if app.root is None and app.command:
        app.notes.append("no WorkingDirectory: the process starts in / unless the command changes directory")
    app.processes = unit_processes(found, unit, claimed)
    if not app.processes and found.hidepid():
        app.notes.append("no visible process in this unit: it is stopped or failed, or its processes belong to "
                         "another user, which /proc hides")
    elif not app.processes:
        app.notes.append("no running process in this unit: it is stopped or failed; journal shows why")
    port = variables.get("PORT", "")
    if port.isdigit():
        app.keys.append((f"tcp:local:{port}", f"PORT={port} in its environment"))
    app.logs = [f"{path} ({owner}, {source}): read_config_or_log, log_summary"
                for path, owner, source in unit_logs(unit)]
    if logs_to_journal(unit):
        running = sorted({process.unit for process in app.processes if process.unit and process.unit != unit.name})
        app.logs.append("journal: call journal " + ", ".join(f'unit="{name}"' for name in running or
                                                             [journal_name(unit.name)]))
    return app


def pm2_apps(found: Discovery, home: Pm2Home, claimed: set[int]) -> list[App]:
    daemon = home.daemon
    children = [process for process in found.processes.values()
                if daemon and process.ppid == daemon.pid and process.pid not in claimed]
    header = f"PM2 home {home.path}"
    if daemon:
        claimed.add(daemon.pid)
        header += f", daemon pid {daemon.pid} of {daemon.user}, up {duration(daemon.elapsed)}"
    else:
        header += ", no PM2 daemon running from it"
    if home.unit:
        header += f", started at boot by systemd unit {home.unit}"
    if not home.apps:
        if not daemon:
            return []
        app = App("pm2", header, user=daemon.user)
        app.notes.append(home.note or "dump.pm2 lists no application")
        app.processes = children
        claimed.update(process.pid for process in children)
        return [app]
    apps: list[App] = []
    for entry in home.apps:
        app = App("pm2", f"PM2 app {entry.name} (id {entry.pm_id}), {header}", user=daemon.user if daemon else "",
                  root=entry.cwd or None, command=f"{entry.interpreter or 'node'} {entry.script} {entry.args}".strip())
        app.node = f"{entry.node_version}" if entry.node_version else ""
        if entry.interpreter and entry.interpreter not in ("node", "none"):
            app.node = f"{entry.interpreter} {app.node}".strip()
        if entry.mode == "cluster":
            app.details.append(f"cluster mode, {entry.instances} instances")
        elif entry.mode:
            app.details.append(f"{entry.mode} mode")
        written = "an unknown date"
        if home.dump_time:
            written = datetime.fromtimestamp(home.dump_time, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        app.details.append(f"state at the last `pm2 save` ({home.dump}, written {written}): "
                           f"{entry.status or 'no status'}, {entry.restarts} restarts; pm2_status gives the live state")
        app.environment = shown_environment(entry.environment, inherited=True)
        app.processes = [process for process in children
                         if entry.script and entry.script in process.args and process.pid not in claimed]
        claimed.update(process.pid for process in app.processes)
        if daemon and not app.processes:
            app.notes.append("no process of the PM2 daemon runs its script: stopped, errored, or deleted since "
                             "the last `pm2 save`")
        port = entry.environment.get("PORT", "")
        if port.isdigit():
            app.keys.append((f"tcp:local:{port}", f"PORT={port} in its environment"))
        app.logs = [f"{path} ({label}): read_config_or_log, log_summary"
                    for path, label in ((entry.out_log, "output"), (entry.err_log, "error output"),
                                        (posixpath.join(home.path, "pm2.log"), "the PM2 daemon: crashes and restarts"))
                    if path and path != "/dev/null"]
        apps.append(app)
    leftover = [process for process in children if process.pid not in claimed]
    if leftover:
        claimed.update(process.pid for process in leftover)
        apps.append(App("pm2", f"processes of the PM2 daemon of {home.path} that dump.pm2 does not list",
                        user=daemon.user if daemon else "", processes=leftover,
                        notes=["started after the last `pm2 save`: pm2_status lists them by name"]))
    return apps


def passenger_apps(found: Discovery, configuration: Configuration, files: dict[Wanted, File],
                   claimed: set[int]) -> list[App]:
    apps: list[App] = []
    for site in configuration.sites:
        settings, source = passenger_settings(site, files)
        if not passenger_on(settings):
            continue
        root = passenger_root_of(site, settings)
        app_type = settings.get("app_type", "")
        if app_type and app_type != "node" and not settings.get("nodejs"):
            continue
        app = App("passenger", f"Passenger app of {site.label} ({source})", user=settings.get("user", ""),
                  root=root, command=settings.get("startup_file", "app.js (Passenger's default for Node.js)"))
        nodejs = settings.get("nodejs", "")
        app.node = f"{nodejs} {version_of(nodejs, found.runtimes)}".strip() if nodejs else \
            "the node of Passenger's PATH"
        if not app_type:
            app.details.append("type not set: Passenger detects it when the application starts")
        if settings.get("app_env"):
            app.environment = [f"Passenger environment {settings['app_env']}"]
        app.processes = [process for process in found.processes.values()
                         if root and root in process.args and process.pid not in claimed]
        claimed.update(process.pid for process in app.processes)
        app.sites.append(f"{site.label} ({site.source}), through Passenger")
        app.logs.append("the Passenger log file, or by default the web server's error log of the site "
                        "(logs lists both)")
        apps.append(app)
    return apps


def passenger_settings(site: Site, files: dict[Wanted, File]) -> tuple[dict[str, str], str]:
    """The Passenger settings of a site, and where they were read: its web server lines, then for Apache the
    Passenger lines of its docroot's .htaccess, which CloudLinux and cPanel write and which win."""
    settings = dict(site.passenger)
    source = site.passenger_source
    read = files.get(Wanted("docroot", site.docroot or "", ".htaccess"))
    if site.server == "apache" and read and read.body:
        in_file = passenger_lines(read.body)
        if in_file:
            settings.update(in_file)
            source = read.path + (f" and {source}" if source else "")
    return settings, source


def passenger_on(settings: dict[str, str]) -> bool:
    return bool(settings) and settings.get("enabled", "on").lower() != "off"


def passenger_root_of(site: Site, settings: dict[str, str]) -> str | None:
    return webconfig.passenger_root(Site(site.server, site.source, docroot=site.docroot, passenger=settings))


def runs_a_command_line(process: Process) -> bool:
    """A shell that runs a command line (`sh -c`, `bash -lc`), as npm runs a script; not a terminal's shell."""
    return process.program in SHELLS and any(COMMAND_OPTION.match(word) for word in process.args.split()[1:])


def process_apps(found: Discovery, claimed: set[int]) -> list[App]:
    """Node.js processes that no unit, PM2 home or Passenger app above runs, grouped under their topmost Node.js
    ancestor (npm start -> sh -c node server.js -> node server.js). A terminal's shell in between starts a new
    group: what a developer starts in the terminal of an editor written in Node.js is not part of the editor."""
    loose = {pid: process for pid, process in found.processes.items() if process.is_node() and pid not in claimed}

    def parent(process: Process) -> Process | None:
        """The Node.js process that started this one, directly or through a shell that runs a command line."""
        up = found.processes.get(process.ppid)
        if up is not None and up.pid not in loose and runs_a_command_line(up):
            up = found.processes.get(up.ppid)
        return loose.get(up.pid) if up is not None else None

    def top(process: Process) -> Process:
        seen = {process.pid}
        up = parent(process)
        while up is not None and up.pid not in seen:
            seen.add(up.pid)
            process, up = up, parent(up)
        return process

    groups: dict[int, list[Process]] = {}
    for process in loose.values():
        groups.setdefault(top(process).pid, []).append(process)
    apps: list[App] = []
    for pid, members in groups.items():
        head = loose[pid]
        app = App("process", f"Node.js process {pid} of {head.user}", user=head.user, root=head.cwd,
                  command=head.args, processes=sorted(members, key=lambda process: process.pid))
        if head.exe:
            app.node = f"{head.exe} {version_of(head.exe, found.runtimes)}".strip()
        app.details.append(manager_note(found, head.unit))
        apps.append(app)
    return apps


def manager_note(found: Discovery, unit: str | None) -> str:
    if unit is None:
        return "no systemd unit in its cgroup: what started it is not known"
    if unit.startswith("session-") and unit.endswith(".scope"):
        return f"started from a login session ({unit}): it does not restart after a crash or at boot"
    if unit.startswith(("docker-", "cri-containerd-", "libpod-")) or "containerd" in unit:
        return f"inside a container ({unit}): its files are inside the container image"
    if unit.endswith(".service"):
        owner = next((known for known in found.units if known.instance_of(unit)), None)
        if owner is None:
            return (f"in systemd unit {unit}, whose ExecStart does not name node (a wrapper script, or a unit file "
                    "outside the directories read)")
        return f"in systemd unit {unit}"
    return f"in {unit}"


def add_files(app: App, files: dict[Wanted, File]) -> None:
    if not app.root:
        app.files.append("its root directory is not known: package.json not read")
        return
    looked = False
    for name in APP_FILES:
        read = files.get(Wanted("app", posixpath.normpath(app.root), name))
        if read is None:
            continue
        looked = True
        if read.note:
            app.files.append(f"{name}: not read: {read.note}")
        elif read.body is not None and name == "package.json":
            app.files.append(f"{read.path}: {package_summary(read.body)}")
        elif read.body is not None and read.body.strip():
            app.files.append(f"{read.path}: {read.body.strip().splitlines()[0]}")
    if looked and not app.files:
        app.files.append(f"none of {', '.join(APP_FILES)} in {app.root}")


def link_sites(found: Discovery, configuration: Configuration, apps: list[App]) -> None:
    """Join each site's proxy backends to the application listening on that address, or presumed to (its PORT).
    A backend on this host that no application answers goes to `found.unanswered`."""
    listening = {key for socket in found.sockets for key in [address_key(socket.address)] if key}
    for site in configuration.sites:
        for backend in site.backends:
            keys = {key for address in (backend.addresses or (backend.target,)) for key in [address_key(address)]
                    if key}
            if not keys:
                continue
            label = f"{site.label} ({backend.source}) -> {backend.target}"
            answered = False
            for app in apps:
                how = next((how for key, how in app.keys if key in keys), None)
                if how is not None:
                    answered = True
                    app.sites.append(label if how == "listening" else f"{label} (presumed: {how})")
            local = any(key.startswith(("tcp:local:", "unix:")) for key in keys)
            if not answered and local:
                state = ("something listens there that is not a Node.js process of the login user"
                         if keys & listening else "nothing listens there")
                found.unanswered.append(f"{label}: {state}")


# -- replies --------------------------------------------------------------------------------------------------------

def describe_apps(found: Discovery, apps: list[App], configuration: Configuration | None) -> str:
    out = [f"login user {found.login or '(unknown)'}"]
    if found.hidepid():
        out.append("note: only the login user's processes are visible (/proc is mounted with hidepid)")
    if not apps:
        out += ["", "no Node.js application found: no systemd unit starts node, npm, yarn or pm2, no PM2 home, no "
                "Passenger app, no Node.js process"]
    for app in apps:
        out += ["", app.title]
        if app.user:
            out.append(f"  runs as: {app.user}")
        if app.command:
            out.append(f"  start: {app.command}")
        if app.root:
            out.append(f"  root: {app.root}")
        if app.node:
            out.append(f"  node: {app.node}")
        out += [f"  {detail}" for detail in app.details]
        if app.environment:
            out.append("  environment: " + ", ".join(app.environment))
        out += [f"  process: {process.summary()}" for process in app.processes[:10]]
        if len(app.processes) > 10:
            out.append(f"  and {len(app.processes) - 10} more processes")
        listens = sorted({address for process in app.processes for address in process.listens})
        if listens:
            out.append("  listens: " + ", ".join(listens))
        elif app.processes and any(process.user != found.login for process in app.processes):
            out.append(f"  listens: not visible: its processes belong to another user than {found.login}")
        out += [f"  site: {site}" for site in app.sites]
        out += [f"  log: {log}" for log in app.logs]
        out += [f"  file: {file}" for file in app.files]
        out += [f"  note: {note}" for note in app.notes]
    if found.unanswered:
        out += ["", "proxy backends on this host that no Node.js application above answers (another server may):"]
        out += [f"  {line}" for line in found.unanswered]
    if configuration is None:
        out += ["", "the nginx and Apache configuration could not be read: no site is joined to these applications"]
    return "\n".join(out).rstrip() + "\n"


def describe_runtimes(found: Discovery) -> str:
    out = [f"node on the login PATH of {found.login or 'the login user'}: {found.path_node or 'none'}"]
    if not found.runtimes:
        return "\n".join(out + ["no Node.js installation found in the usual places"]) + "\n"
    out.append("installations:")
    for runtime in found.runtimes:
        line = f"  {runtime.path}"
        if runtime.real != runtime.path:
            line += f" -> {runtime.real}"
        line += f"  {runtime.version or 'version not read'}  ({runtime.source}, owner {runtime.owner or 'unknown'}"
        line += ", on the login PATH)" if runtime.on_path else ")"
        out.append(line)
        if runtime.globals:
            out.append("    global packages: " + ", ".join(f"{name} {version}"
                                                          for name, version in sorted(runtime.globals.items())))
    out.append("note: a binary owned by another user than root or the login user is never run: its version comes "
               "from its path. An application may run another installation than the login PATH's: node_apps says "
               "which.")
    return "\n".join(out) + "\n"


def describe_pm2_status(homes: dict[str, str | list[Any]]) -> str:
    """The reply of pm2_status: for each PM2 home, its live applications, or why it was not asked."""
    out: list[str] = []
    for home, answer in homes.items():
        out.append(f"PM2 home {home}")
        if isinstance(answer, str):
            out += [f"  {answer}", ""]
            continue
        apps = [pm2_app(home, entry) for entry in answer if isinstance(entry, dict)]
        if not apps:
            out += ["  no application", ""]
            continue
        for app in apps:
            pieces = [app.status or "no status"]
            if app.pid:
                pieces.append(f"pid {app.pid}")
            if app.since and app.status == "online":
                pieces.append(f"since {datetime.fromtimestamp(app.since / 1000, timezone.utc):%Y-%m-%d %H:%M} UTC")
            pieces.append(f"{app.restarts} restarts ({app.unstable} unstable)")
            if app.memory is not None:
                pieces.append(f"{app.memory / 1048576:.0f} MB")
            if app.cpu is not None:
                pieces.append(f"cpu {app.cpu}%")
            if app.mode:
                pieces.append(f"{app.mode} mode")
            if app.node_version:
                pieces.append(f"node {app.node_version}")
            out.append(f"  {app.name} (id {app.pm_id}): " + ", ".join(pieces))
            out.append(f"    script {app.script}" + (f" {app.args}" if app.args else "") + f", cwd {app.cwd}")
            logs = [path for path in (app.out_log, app.err_log) if path and path != "/dev/null"]
            if logs:
                out.append("    logs " + ", ".join(logs))
            environment = shown_environment(app.environment, inherited=True)
            if environment:
                out.append("    environment: " + ", ".join(environment))
        out.append("")
    return "\n".join(out).rstrip() + "\n"
