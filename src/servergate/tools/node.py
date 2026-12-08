"""Node.js: the installations, the applications and what runs them (systemd, PM2, Passenger, or nothing), their
systemd journal, and the live state of PM2, which is off by default.

Nothing here runs npm, npx, yarn or an application. `node -v` runs only for a binary that root or the login user
owns, NODE_OPTIONS cleared. The pm2 command line runs only in pm2_status, enabled by SERVERGATE_PM2_STATUS=1, and
only against a daemon of the login user that answers.

The files the host declares (unit files, PM2 dumps, package.json) are read by declared.fetch, never by a path the
agent names.
"""
from __future__ import annotations

from dataclasses import dataclass

from servergate import confparse, logparse, nodeconfig, pm2, policy, systemd, webconfig
from servergate.config import Config
from servergate.nodeconfig import Discovery, File, Wanted
from servergate.output import Failed, NotFound, clip
from servergate.script import Script
from servergate.ssh import new_marker
from servergate.tools.declared import PM2_HOMES, UNITS, documents, fetch, web_configuration_if_readable
from servergate.tools.reading import MAX_LINES, MAX_SINCE_MINUTES, SCAN_LINES, bounded
from servergate.tools.registry import Context, tool

# Braces of shell parameter expansions are doubled: the templates go through str.format (script.py).
PROCESSES = (
    "echo '@@ processes'; ps -ww -eo pid,ppid,etimes,rss,user:32,args 2>&1; "
    "echo '@@ cgroups'; grep -H -m 1 -E '^0::|name=systemd' /proc/[0-9]*/cgroup 2>/dev/null; "
    "echo '@@ links'; ls -l /proc/[0-9]*/cwd /proc/[0-9]*/exe 2>/dev/null; "
    "echo '@@ listening'; ss -tlnp 2>/dev/null || netstat -tlnp 2>/dev/null; ss -xlp 2>/dev/null; ")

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

# UNITS and PM2_HOMES: the systemd units and PM2 homes of declared.py, which `logs` reads too.
DISCOVERY = Script(PROCESSES + UNITS + RUNTIMES + PM2_HOMES + "true")
RUNTIME = Script(RUNTIMES + "true")
NODE_UNITS = Script(UNITS + "true")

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


@dataclass
class NodeHost:
    found: Discovery
    configuration: webconfig.Configuration | None
    files: dict[Wanted, File]


def inspect(ctx: Context, host: str) -> NodeHost:
    """Everything node_apps joins. A failed discovery raises Failed; without the web configuration, no site is
    joined."""
    found = nodeconfig.parse_discovery(ctx.ssh.read(host, DISCOVERY.render()))
    configuration = web_configuration_if_readable(ctx, host)
    roots = nodeconfig.app_roots(found, configuration)
    declared: dict[policy.DeclaredKind, set[str]] = {
        "app": set(roots), "pm2": set(found.pm2_homes),
        "docroot": configuration.docroots() if configuration else set()}
    files = fetch(ctx, host, nodeconfig.wanted_files(found, configuration, roots), declared)
    nodeconfig.read_dumps(found, files)
    later = [root for root in nodeconfig.later_roots(found, configuration, files) if root not in declared["app"]]
    if later:
        declared["app"] |= set(later)
        files.update(fetch(ctx, host, nodeconfig.wanted_app_files(later), declared))
    return NodeHost(found, configuration, files)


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
    """The systemd journal of a Node.js service, as node_apps names it (unit="acme-api.service"): its last `lines`
    lines (1 to 2000), or those of the last `since_minutes` minutes (up to 10080). `grep` keeps the lines that
    contain it, case-insensitive, among the last 20000. Only the services that start Node.js are readable, and
    only if the login user may read the journal (groups adm or systemd-journal). A name that is both a system and a
    user service gets the journal of each, one after the other."""
    text = ctx.ssh.read(host, NODE_UNITS.render())
    scopes: dict[str, set[str]] = {}
    for found in systemd.parse_units(confparse.sections(text).get("units", [])):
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
