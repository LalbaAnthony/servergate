"""Node.js: the installations, the applications and what runs them (systemd, PM2, Passenger, or nothing), their
systemd journal and that of the services behind the websites, and the live state of PM2, which is off by default.

Nothing here runs npm, npx, yarn or an application. `node -v` runs only for a binary that root or the login user
owns, NODE_OPTIONS cleared. The pm2 command line runs only in pm2_status, enabled by SERVERGATE_PM2_STATUS=1, and
only against a daemon of the login user that answers.

The files the host declares (unit files, PM2 dumps, package.json) are read by declared.fetch, never by a path the
agent names.
"""
from __future__ import annotations

import re

from servergate import confparse, logparse, nodeconfig, pm2, policy, systemd
from servergate.config import Config
from servergate.output import Failed, NotFound, clip
from servergate.script import Script
from servergate.ssh import new_marker
from servergate.tools.declared import DISCOVERY, RUNTIMES, UNITS, documents, inspect  # noqa: F401  DISCOVERY: tests
from servergate.tools.reading import MAX_LINES, MAX_SINCE_MINUTES, SCAN_LINES, bounded
from servergate.tools.registry import Context, tool

# RUNTIMES and UNITS: the Node.js installations and the systemd units of declared.py, which DISCOVERY reads too.
RUNTIME = Script(RUNTIMES + "true")

# The unit files of the services behind the websites (policy.SITE_SERVICES), in systemd's order, the first of a name
# winning, each with where its file resolves: an alias (mysql.service -> mariadb.service) or a masked unit
# (/dev/null) shows there. The globs of policy.py are constants, each spliced after a directory as a file glob.
SERVICE_DIRS = "/etc/systemd/system /run/systemd/system /lib/systemd/system /usr/lib/systemd/system"
if not all(re.fullmatch(r"[\w.@*-]+", pattern) for pattern in policy.SITE_SERVICES):
    raise ValueError("policy.SITE_SERVICES holds a pattern that is not a plain unit name glob")
SERVICES = (
    "echo '@@ services'; s=' '; for d in " + SERVICE_DIRS + "; do for f in "
    + " ".join(f"\"$d\"/{pattern}" for pattern in policy.SITE_SERVICES) + "; do "
    "[ -e \"$f\" ] || [ -L \"$f\" ] || continue; n=${{f##*/}}; "
    "case \"$s\" in *\" $n \"*) continue;; esac; s=\"$s$n \"; "
    "printf '%s|%s\\n' \"$n\" \"$(readlink -f -- \"$f\")\"; done; done; ")
# What `journal` may read: the units that start Node.js, and the services behind the websites.
JOURNAL_UNITS = Script(UNITS + SERVICES + "true")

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


# -- tools ----------------------------------------------------------------------------------------------------------

@tool
def node_runtime(ctx: Context, host: str) -> str:
    """Node.js installed on the host: the node of the login PATH, and every installation found in the usual places
    (distribution, n, nvm, volta, fnm, asdf, Plesk, CloudLinux, cPanel) with its version and its global packages
    (npm, pm2, yarn...). Which installation an application really runs is in node_apps."""
    return clip(nodeconfig.describe_runtimes(nodeconfig.parse_discovery(ctx.ssh.read(host, RUNTIME.render()))))


@tool
def node_apps(ctx: Context, host: str) -> str:
    """Every Node.js application of the host and what runs it: systemd units that start node, npm, yarn or pm2,
    PM2 apps (from dump.pm2, the state of the last `pm2 save`), Passenger apps (Plesk, cPanel), and Node.js processes
    no service manager runs. For each: user, start command, root directory, node binary and version, environment
    variable names (values of NODE_ENV, PORT and a few others only), processes with uptime and memory, listening
    addresses, the nginx or Apache sites that send it requests, its logs, and its package.json (engines,
    start script, dependencies), .nvmrc or .node-version. Call it after host_overview."""
    inspected = inspect(ctx, host)
    apps = nodeconfig.applications(inspected.found, inspected.configuration, inspected.files)
    return clip(nodeconfig.describe_apps(inspected.found, apps, inspected.configuration))


@tool
def journal(ctx: Context, host: str, unit: str, lines: int = 200, since_minutes: int = 0, grep: str = "") -> str:
    """The systemd journal of a service: a Node.js service as node_apps names it (unit="acme-api.service"), or a
    service behind the websites, to see why it failed to start or restarted: PHP-FPM (php8.3-fpm.service,
    php-fpm.service), nginx, Apache (apache2, httpd), MariaDB or MySQL, Redis, Memcached, Varnish, Postfix,
    Supervisor, cron. An alias such as mysql.service is followed to the unit it names. Its last `lines` lines (1 to
    2000), or those of the last `since_minutes` minutes (up to 10080). `grep` keeps the lines that contain it,
    case-insensitive, among the last 20000. Any other unit is refused, and the unit must exist on the host; the login
    user must be allowed to read the journal (groups adm or systemd-journal). A name that is both a system and a user
    service gets the journal of each, one after the other."""
    found = confparse.sections(ctx.ssh.read(host, JOURNAL_UNITS.render()))
    scopes: dict[str, set[str]] = {}
    for unit_file in systemd.parse_units(found.get("units", [])):
        if nodeconfig.runs_node(unit_file.command or ""):
            scopes.setdefault(unit_file.name, set()).add(unit_file.scope)
    read = policy.check_journal_unit(scopes, unit, systemd.service_files(found.get("services", [])))
    wanted = scopes.get(read, set()) | scopes.get(policy.unit_template(read), set()) or {"system"}
    shown = bounded(lines, 1, MAX_LINES)
    minutes = bounded(since_minutes, 0, MAX_SINCE_MINUTES)
    sections = [(scope, *journal_section(ctx, host, read, scope, shown, minutes, grep))
                for scope in ("system", "user") if scope in wanted]
    alias = f"{unit} is an alias of {read}: the journal of {read} follows\n\n" if read != unit else ""
    if len(sections) == 1 or not any(ok for _, ok, _ in sections):
        scope, ok, section = sections[0]
        return clip(alias + section if ok else section)
    parts = [section if ok else f"journal of {read} ({scope} unit) not read:\n{section.rstrip()}\n"
             for scope, ok, section in sections]
    return clip(f"{read} is both a system and a user service: the journal of each follows\n\n" + "\n".join(parts))


def journal_section(ctx: Context, host: str, unit: str, scope: str, shown: int, minutes: int,
                    grep: str) -> tuple[bool, str]:
    """(True, the journal of `unit` in `scope` with its header), or (False, the reply of the read that failed)."""
    values: dict[str, str | int] = {"unit": unit, "lines": SCAN_LINES if grep else shown}
    if minutes:
        values["minutes"] = minutes
    try:
        out = ctx.ssh.read(host, JOURNAL[(scope, bool(minutes))].render(**values))
    except Failed as failure:
        return False, str(failure)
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
    text = ctx.ssh.read(host, PM2_STATUS.render(marker=marker), documents=marker)
    homes: dict[str, str | list] = {}
    for home, body in documents(text, marker):
        entries = pm2.json_list(body)
        if entries is not None:
            homes[home] = entries
        else:
            first = next((line for line in body.splitlines() if line.strip()), "no output")
            homes[home] = first if first.startswith("not asked") else f"pm2 jlist printed no list: {first}"
    if not homes:
        raise NotFound("no PM2 home: no PM2 daemon runs, and the login user has no ~/.pm2")
    return clip(nodeconfig.describe_pm2_status(homes))
