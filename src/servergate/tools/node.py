"""Node.js: the installations, the applications and what runs them (systemd, PM2, Passenger, or nothing), their
systemd journal, and the live state of PM2, which is off by default.

Nothing here runs npm, npx, yarn or an application. `node -v` runs only for a binary that root or the login user
owns, NODE_OPTIONS cleared. The pm2 command line runs only in pm2_status, enabled by SERVERGATE_PM2_STATUS=1, and
only against a daemon of the login user that answers.

Files are read in two steps, both in one connection whatever their number: every directory and file is resolved on
the host (SSH.resolve_all), policy.py checks each resolved file against the directory the host declares, then only
the accepted files are read. A unit file, a PM2 dump or a package.json is never a path the agent names.
"""
from __future__ import annotations

import posixpath
from dataclasses import dataclass

from servergate import logparse, nodeconfig, policy, webconfig
from servergate.config import Config
from servergate.nodeconfig import Discovery, File, Wanted
from servergate.output import NotFound, Refused, clip
from servergate.script import Script
from servergate.ssh import new_marker
from servergate.tools import sites
from servergate.tools.registry import Context, tool
from servergate.tools.sites import PARSE_LIMIT

# Braces of shell parameter expansions are doubled: the templates go through str.format (script.py).
PROCESSES = (
    "echo '@@ processes'; ps -ww -eo pid,ppid,etimes,rss,user:32,args 2>&1; "
    "echo '@@ cgroups'; grep -H -m 1 -E '^0::|name=systemd' /proc/[0-9]*/cgroup 2>/dev/null; "
    "echo '@@ links'; ls -l /proc/[0-9]*/cwd /proc/[0-9]*/exe 2>/dev/null; "
    "echo '@@ listening'; ss -tlnp 2>/dev/null || netstat -tlnp 2>/dev/null; ss -xlp 2>/dev/null; ")

# Services whose ExecStart names node, npm, npx, yarn, pnpm or pm2: unit files, the first of a name winning in
# systemd's order (/etc, /run, /lib), then the drop-ins of those units, or of others when a drop-in names node.
UNIT_MATCH = ("grep -q -i -e 'ExecStart.*node' -e 'ExecStart.*npm' -e 'ExecStart.*npx' -e 'ExecStart.*yarn' "
              "-e 'ExecStart.*pnpm' -e 'ExecStart.*pm2' -- \"$f\"")
UNIT_LINES = "grep -H -n -v -E '^[[:space:]]*(;|#|$)' -- \"$f\""
UNIT_FILES = ("/etc/systemd/system/*.service /run/systemd/system/*.service /lib/systemd/system/*.service "
              "/usr/lib/systemd/system/*.service /etc/systemd/user/*.service \"$HOME\"/.config/systemd/user/*.service "
              "/home/*/.config/systemd/user/*.service")
UNIT_DROPINS = ("/etc/systemd/system/*.service.d/*.conf /run/systemd/system/*.service.d/*.conf "
                "\"$HOME\"/.config/systemd/user/*.service.d/*.conf /home/*/.config/systemd/user/*.service.d/*.conf")
UNITS = (
    "echo '@@ units'; s=' '; m=' '; "
    "for f in " + UNIT_FILES + "; do [ -f \"$f\" ] && [ -r \"$f\" ] || continue; "
    "case \"$f\" in */systemd/user/*) k=$f;; *) k=${{f##*/}};; esac; "
    "case \"$s\" in *\" $k \"*) continue;; esac; s=\"$s$k \"; "
    + UNIT_MATCH + " || continue; m=\"$m$k \"; " + UNIT_LINES + "; done; "
    "for f in " + UNIT_DROPINS + "; do [ -f \"$f\" ] && [ -r \"$f\" ] || continue; "
    "d=${{f%/*}}; u=${{d%.d}}; case \"$f\" in */systemd/user/*) k=$u;; *) k=${{u##*/}};; esac; "
    "case \"$m\" in *\" $k \"*) ;; *) " + UNIT_MATCH + " || continue;; esac; " + UNIT_LINES + "; done; ")

# Node.js installations: the login PATH, the distribution, n, nvm, volta, fnm, asdf, Plesk, CloudLinux, cPanel.
# `-v` runs only when the binary and its directory belong to root or to the login user; the global packages of each
# are read from their package.json.
NODE_PLACES = ("/usr/bin/node /usr/bin/nodejs /usr/local/bin/node /usr/local/n/versions/node/*/bin/node "
               "/usr/local/nvm/versions/node/*/bin/node /opt/nvm/versions/node/*/bin/node "
               "\"$HOME\"/.nvm/versions/node/*/bin/node /home/*/.nvm/versions/node/*/bin/node "
               "\"$HOME\"/.volta/tools/image/node/*/bin/node /home/*/.volta/tools/image/node/*/bin/node "
               "\"$HOME\"/.local/share/fnm/node-versions/*/installation/bin/node "
               "/home/*/.local/share/fnm/node-versions/*/installation/bin/node "
               "\"$HOME\"/.asdf/installs/nodejs/*/bin/node /home/*/.asdf/installs/nodejs/*/bin/node "
               "/opt/plesk/node/*/bin/node /opt/alt/alt-nodejs*/root/usr/bin/node /opt/cpanel/ea-nodejs*/bin/node")
VERSION_LINE = "grep -H -m 1 -E '^[[:space:]]*\"version\"[[:space:]]*:' -- "
RUNTIMES = (
    "echo '@@ runtimes'; echo \"user $(id -un)|$(id -u)|$HOME\"; echo \"path $(command -v node 2>/dev/null)\"; "
    "me=$(id -u); seen=' '; "
    "for b in $(command -v node 2>/dev/null) $(command -v nodejs 2>/dev/null) " + NODE_PLACES + "; do "
    "[ -f \"$b\" ] && [ -x \"$b\" ] || continue; r=$(readlink -f -- \"$b\") || continue; "
    "case \"$seen\" in *\" $r \"*) continue;; esac; seen=\"$seen$r \"; "
    "ok=1; for x in \"$r\" \"${{r%/*}}\"; do u=$(stat -c %u -- \"$x\" 2>/dev/null); "
    "[ \"$u\" = 0 ] || [ \"$u\" = \"$me\" ] || ok=0; done; "
    "v=''; [ \"$ok\" = 1 ] && v=$(NODE_OPTIONS= \"$r\" -v 2>/dev/null); "
    "echo \"runtime $b|$r|$(stat -c %U -- \"$r\" 2>/dev/null)|$v\"; echo \"globals $r\"; p=${{r%/bin/*}}; "
    + VERSION_LINE + "\"$p\"/lib/node_modules/*/package.json \"$p\"/lib/node_modules/@*/*/package.json "
    "\"$p\"/share/nodejs/npm/package.json 2>/dev/null; "
    "[ \"$p\" = /usr ] && " + VERSION_LINE + "/usr/local/lib/node_modules/*/package.json "
    "/usr/local/lib/node_modules/@*/*/package.json 2>/dev/null; done; ")

# PM2 homes: those of the running daemons (their process title), and the .pm2 directories of the usual homes.
PM2_HOMES = (
    "echo '@@ pm2'; ps -eo args= 2>/dev/null | sed -n 's/^PM2 v[0-9.]*: God Daemon (\\(.*\\))$/daemon \\1/p'; "
    "for h in \"$HOME\"/.pm2 /home/*/.pm2 /root/.pm2 /var/www/*/.pm2 /var/www/vhosts/*/.pm2 /srv/*/.pm2 /opt/*/.pm2; "
    "do [ -d \"$h\" ] && echo \"home $h\"; done; ")

DISCOVERY = Script(PROCESSES + UNITS + RUNTIMES + PM2_HOMES + "true")
RUNTIME = Script(RUNTIMES + "true")
NODE_UNITS = Script(UNITS + "true")
LOG_SOURCES = Script(UNITS + PM2_HOMES + "true")

# The files policy.py accepted, one path per line, each after a line `<marker> <last write> <path>`: the Passenger
# lines of a .htaccess, the first 256 KiB of the others. A path that is not a regular file is not opened.
READ_FILES = Script(
    "printf '%s\\n' {paths} | while IFS= read -r p; do "
    "printf '%s %s %s\\n' {marker} \"$(stat -c %Y -- \"$p\" 2>/dev/null)\" \"$p\"; [ -f \"$p\" ] || continue; "
    "case \"$p\" in */.htaccess) grep -n -i -E '^[[:space:]]*Passenger' -- \"$p\";; "
    "*) head -c 262144 -- \"$p\"; echo;; esac; done; true")

# The journal of one unit: system services, or user services (`systemctl --user`). The server's clock first.
JOURNAL = {
    ("system", False): Script("date '+%s %z'; journalctl --no-pager --output=short-iso --unit={unit} "
                              "--lines={lines} 2>&1"),
    ("system", True): Script("date '+%s %z'; journalctl --no-pager --output=short-iso --unit={unit} "
                             "--since='{minutes} min ago' --lines={lines} 2>&1"),
    ("user", False): Script("date '+%s %z'; journalctl --no-pager --output=short-iso --user-unit={unit} "
                            "--lines={lines} 2>&1"),
    ("user", True): Script("date '+%s %z'; journalctl --no-pager --output=short-iso --user-unit={unit} "
                           "--since='{minutes} min ago' --lines={lines} 2>&1"),
}

# `pm2 jlist` for each PM2 home of the login user whose daemon runs and listens: the pm2 command line would start
# a daemon, and create the home, where none answers. It runs with the node binary of that daemon first on PATH.
PM2_STATUS = Script(
    "seen='|'; "
    "{{ ps -eo args= 2>/dev/null | sed -n 's/^PM2 v[0-9.]*: God Daemon (\\(.*\\))$/\\1/p'; "
    "printf '%s\\n' \"$HOME/.pm2\"; }} | while IFS= read -r h; do "
    "case \"$seen\" in *\"|$h|\"*) continue;; esac; seen=\"$seen$h|\"; "
    "[ -d \"$h\" ] || continue; printf '%s %s\\n' {marker} \"$h\"; "
    "if [ ! -O \"$h\" ]; then echo 'not asked: this PM2 home belongs to another user than the login user'; "
    "continue; fi; "
    "p=$(cat -- \"$h/pm2.pid\" 2>/dev/null); "
    "case \"$p\" in ''|*[!0-9]*) echo 'not asked: no PM2 daemon runs from this home (no pid file)'; continue;; esac; "
    "if [ ! -O \"/proc/$p\" ] || [ ! -S \"$h/rpc.sock\" ]; then "
    "echo 'not asked: no PM2 daemon of the login user answers there'; continue; fi; "
    "b=$(readlink \"/proc/$p/exe\"); PATH=\"${{b%/*}}:$PATH\" PM2_HOME=\"$h\" NODE_OPTIONS= pm2 jlist 2>&1; "
    "done; true")

MAX_LINES = 2000
MAX_SINCE_MINUTES = 7 * 24 * 60
SCAN_LINES = 20_000


# -- reading the files the host declares ------------------------------------------------------------------------

def documents(text: str, marker: str) -> list[tuple[str, str]]:
    """(header, body) of each document printed after a line `<marker> <header>`."""
    found: list[tuple[str, str]] = []
    header: str | None = None
    body: list[str] = []
    for line in text.splitlines(keepends=True):
        if line.startswith(marker + " "):
            if header is not None:
                found.append((header, "".join(body)))
            header, body = line[len(marker) + 1:].rstrip("\n"), []
        elif header is not None:
            body.append(line)
    if header is not None:
        found.append((header, "".join(body)))
    return found


def fetch(ctx: Context, host: str, wanted: list[Wanted], declared: dict[str, set[str]]) -> dict[Wanted, File]:
    """Read the wanted files in two connections: resolve every directory and file, check each file with policy.py
    against `declared` (kind -> the directories the host's configuration declares), read the accepted ones."""
    results: dict[Wanted, File] = {}
    if not wanted:
        return results
    paths = {item: posixpath.join(item.directory, item.name) for item in wanted}
    resolved = ctx.ssh.resolve_all(host, [*(item.directory for item in wanted), *paths.values()])
    accepted: dict[str, list[Wanted]] = {}
    for item in wanted:
        real_directory, real = resolved.get(item.directory), resolved.get(paths[item])
        if real_directory is None or real is None:
            results[item] = File(paths[item])
            continue
        try:
            if item.kind == "app":
                policy.check_app_file(declared.get("app", set()), item.directory, real_directory, item.name, real)
            elif item.kind == "pm2":
                policy.check_pm2_file(declared.get("pm2", set()), item.directory, real_directory, item.name, real)
            else:
                policy.check_per_directory_file(declared.get("docroot", set()), item.directory, real_directory,
                                                item.name, real)
        except Refused as refusal:
            results[item] = File(real, note=str(refusal))
            continue
        accepted.setdefault(real, []).append(item)
    if not accepted:
        return results
    marker = new_marker()
    text = ctx.ssh.text(host, READ_FILES.render(paths="\n".join(accepted), marker=marker), limit=PARSE_LIMIT,
                        documents=marker)
    if text.startswith("exit "):
        failed = " ".join(text.splitlines()[:2])
        return {**results, **{item: File(real, note=failed) for real, items in accepted.items() for item in items}}
    for header, body in documents(text, marker):
        written, _, path = header.partition(" ")
        for item in accepted.get(path, []):
            results[item] = File(path, body if written.isdigit() else None, int(written) if written.isdigit() else None)
    return results


@dataclass
class NodeHost:
    found: Discovery
    configuration: webconfig.Configuration | None
    files: dict[Wanted, File]


def inspect(ctx: Context, host: str) -> NodeHost | str:
    """Everything node_apps joins, or the reply to return when the host could not be read."""
    text = ctx.ssh.text(host, DISCOVERY.render(), limit=PARSE_LIMIT)
    if text.startswith("exit "):
        return clip(text)
    found = nodeconfig.parse_discovery(text)
    web = ctx.ssh.text(host, sites.CONFIGURATION.render(), limit=PARSE_LIMIT)
    configuration = None if web.startswith("exit ") else webconfig.parse(web)
    roots = nodeconfig.app_roots(found, configuration)
    declared = {"app": set(roots), "pm2": set(found.pm2_homes),
                "docroot": configuration.docroots() if configuration else set()}
    files = fetch(ctx, host, nodeconfig.wanted_files(found, configuration, roots), declared)
    nodeconfig.read_dumps(found, files)
    later = [root for root in nodeconfig.later_roots(found, configuration, files) if root not in declared["app"]]
    if later:
        declared["app"] |= set(later)
        files.update(fetch(ctx, host, nodeconfig.wanted_app_files(later), declared))
    return NodeHost(found, configuration, files)


@dataclass
class NodeLogs:
    logs: list[webconfig.DeclaredLog]
    journal_units: list[str]


def log_sources(ctx: Context, host: str) -> NodeLogs:
    """The log files the Node.js applications declare (systemd units, PM2 dumps) and the units that log to the
    journal: for `logs`, and for the rule that lets a declared log outside the readable roots be read."""
    text = ctx.ssh.text(host, LOG_SOURCES.render(), limit=PARSE_LIMIT)
    if text.startswith("exit "):
        return NodeLogs([], [])
    found = nodeconfig.parse_discovery(text)
    if found.pm2_homes:
        files = fetch(ctx, host, nodeconfig.wanted_dumps(found), {"pm2": set(found.pm2_homes)})
        nodeconfig.read_dumps(found, files)
    journal = [nodeconfig.journal_name(unit.name) for unit in found.node_units() if nodeconfig.logs_to_journal(unit)]
    return NodeLogs(nodeconfig.declared_logs(found), journal)


def bounded(value: int, low: int, high: int) -> int:
    return max(low, min(int(value), high))


# -- tools ----------------------------------------------------------------------------------------------------------

@tool
def node_runtime(ctx: Context, host: str) -> str:
    """Node.js installed on the host: the node of the login PATH, and every installation found in the usual places
    (distribution, n, nvm, volta, fnm, asdf, Plesk, CloudLinux, cPanel) with its version and its global packages
    (npm, pm2, yarn...). Which installation an application really runs is in node_apps."""
    text = ctx.ssh.text(host, RUNTIME.render(), limit=PARSE_LIMIT)
    if text.startswith("exit "):
        return clip(text)
    return clip(nodeconfig.describe_runtimes(nodeconfig.parse_discovery(text)))


@tool
def node_apps(ctx: Context, host: str) -> str:
    """Every Node.js application of the host and what runs it: systemd units that start node, npm, yarn or pm2,
    PM2 apps (from dump.pm2, the state of the last `pm2 save`), Passenger apps (Plesk, cPanel), and Node.js processes
    no service manager runs. For each: user, start command, root directory, node binary and version, environment
    variable names (values of NODE_ENV, PORT and a few others only), processes with uptime and memory, listening
    addresses, the nginx or Apache sites that send it requests, its logs, and its package.json (engines,
    start script, dependencies), .nvmrc or .node-version. Call it after host_overview."""
    inspected = inspect(ctx, host)
    if isinstance(inspected, str):
        return inspected
    apps = nodeconfig.applications(inspected.found, inspected.configuration, inspected.files)
    return clip(nodeconfig.describe_apps(inspected.found, apps, inspected.configuration))


@tool
def journal(ctx: Context, host: str, unit: str, lines: int = 200, since_minutes: int = 0, grep: str = "") -> str:
    """The systemd journal of a Node.js service, as node_apps names it (unit="acme-api.service"): its last `lines`
    lines (1 to 2000), or those of the last `since_minutes` minutes (up to 10080). `grep` keeps the lines that
    contain it, case-insensitive, among the last 20000. Only the services that start Node.js are readable, and
    only if the login user may read the journal (groups adm or systemd-journal). A name that is both a system and a
    user service gets the journal of each, one after the other."""
    text = ctx.ssh.text(host, NODE_UNITS.render(), limit=PARSE_LIMIT)
    if text.startswith("exit "):
        return clip(text)
    scopes: dict[str, set[str]] = {}
    for found in nodeconfig.parse_units(nodeconfig.section_lines(text).get("units", [])):
        if nodeconfig.runs_node(found.command or ""):
            scopes.setdefault(found.name, set()).add(found.scope)
    policy.check_journal_unit(scopes, unit)
    wanted = scopes.get(unit, set()) | scopes.get(policy.unit_template(unit), set())
    shown = bounded(lines, 1, MAX_LINES)
    minutes = bounded(since_minutes, 0, MAX_SINCE_MINUTES)
    sections = [(scope, *journal_section(ctx, host, unit, scope, shown, minutes, grep))
                for scope in ("system", "user") if scope in wanted]
    if len(sections) == 1 or not any(read for _, read, _ in sections):
        return clip(sections[0][2])
    parts = [section if read else f"journal of {unit} ({scope} unit) not read:\n{section.rstrip()}\n"
             for scope, read, section in sections]
    return clip(f"{unit} is both a system and a user service: the journal of each follows\n\n" + "\n".join(parts))


def journal_section(ctx: Context, host: str, unit: str, scope: str, shown: int, minutes: int,
                    grep: str) -> tuple[bool, str]:
    """(True, the journal of `unit` in `scope` with its header), or (False, the reply of the read that failed)."""
    values: dict[str, str | int] = {"unit": unit, "lines": SCAN_LINES if grep else shown}
    if minutes:
        values["minutes"] = minutes
    out = ctx.ssh.text(host, JOURNAL[(scope, bool(minutes))].render(**values), limit=PARSE_LIMIT)
    clock, rest = logparse.read_clock(out)
    if clock is None:
        return False, out
    header = [f"journal of {unit} ({scope} unit), server time {clock.show(clock.now)} (UTC{clock.offset()})"
              + (f", the last {minutes} minutes" if minutes else "")]
    body = rest.splitlines()
    if grep:
        kept = [body[index] for index in logparse.matching(body, grep, 0)]
        if not kept:
            return True, "\n".join(header + [f"no line of the last {len(body)} lines contains {grep!r}"]) + "\n"
        if len(kept) > shown:
            header.append(f"the newest {shown} of {len(kept)} lines that contain {grep!r}")
        body = kept[-shown:]
    return True, "\n".join(header + [""] + body) + "\n"


def pm2_enabled(config: Config) -> bool:
    return config.pm2_status


@tool(enabled=pm2_enabled)
def pm2_status(ctx: Context, host: str) -> str:
    """Live state of the PM2 applications of the login user: status, pid, uptime, restarts, memory, cpu, node
    version, script, logs, environment variable names. Runs `pm2 jlist`, only against a PM2 daemon of the login
    user that answers. Enabled by SERVERGATE_PM2_STATUS=1. Without it, node_apps shows the state of the last
    `pm2 save`."""
    marker = new_marker()
    text = ctx.ssh.text(host, PM2_STATUS.render(marker=marker), limit=PARSE_LIMIT, documents=marker)
    if text.startswith("exit "):
        return clip(text)
    homes: dict[str, str | list] = {}
    for home, body in documents(text, marker):
        entries = nodeconfig.json_list(body)
        if entries is not None:
            homes[home] = entries
        else:
            first = next((line for line in body.splitlines() if line.strip()), "no output")
            homes[home] = first if first.startswith("not asked") else f"pm2 jlist printed no list: {first}"
    if not homes:
        raise NotFound("no PM2 home: no PM2 daemon runs, and the login user has no ~/.pm2")
    return clip(nodeconfig.describe_pm2_status(homes))
