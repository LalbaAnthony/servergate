"""What the host declares, read by more than one tool: the web server and PHP configuration, the systemd units and PM2
homes of the Node.js applications and the processes that join them, the files they name, and the log files that let
the file tools read outside the readable roots.

A module without tools: the tool modules import it and tools/reading.py, never one another (tests/test_structure.py).

Declared files are read in two steps, both in one connection whatever their number: every directory and file is
resolved on the host (SSH.resolve_all, or a `matching` script when a pattern of policy.py names them), policy.py
checks each resolved file against the directory the host declares, then only the accepted files are read. A unit
file, a PM2 dump, a package.json or a plugin's header is never a path the agent names.
"""
from __future__ import annotations

import posixpath
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Iterable

from servergate import confparse, logsource, nodeconfig, policy, systemd, webconfig
from servergate.nodeconfig import File, Wanted
from servergate.output import Failed, Refused
from servergate.script import Script
from servergate.ssh import new_marker
from servergate.tools.active_lines import active_lines
from servergate.tools.registry import Context

# -- the web server and PHP configuration --------------------------------------------------------------------------

# Files shared with tools/web_server.py and tools/php.py, which read them one family at a time.
NGINX_FILES = "/etc/nginx/nginx.conf /etc/nginx/conf.d/*.conf /etc/nginx/sites-enabled/*"
NO_NGINX = "no readable nginx configuration under /etc/nginx on this host"
APACHE_FILES = ("/etc/apache2/apache2.conf /etc/apache2/ports.conf /etc/apache2/conf-enabled/*.conf "
                "/etc/apache2/sites-enabled/*.conf /etc/httpd/conf/httpd.conf /etc/httpd/conf.d/*.conf")
NO_APACHE = "no readable Apache configuration under /etc/apache2 or /etc/httpd on this host"
APACHE_MODULES = ("for d in /etc/apache2/mods-enabled /etc/httpd/conf.modules.d; do "
                  "[ -d \"$d\" ] && echo \"# modules in $d: $(ls \"$d\" | tr '\\n' ' ')\"; done; ")
PHP_INI_FILES = {
    "cli": "/etc/php/*/cli/php.ini /etc/php/*/cli/conf.d/*.ini /etc/php.ini /etc/php.d/*.ini",
    "apache": "/etc/php/*/apache2/php.ini /etc/php/*/apache2/conf.d/*.ini /etc/php.ini /etc/php.d/*.ini",
    "fpm": ("/etc/php/*/fpm/php.ini /etc/php/*/fpm/conf.d/*.ini /etc/php/*/fpm/php-fpm.conf "
            "/etc/php/*/fpm/pool.d/*.conf /etc/php.ini /etc/php.d/*.ini /etc/php-fpm.conf /etc/php-fpm.d/*.conf"),
}
# The files of the SAPIs a website runs under, without repeats.
PHP_SITE_FILES = " ".join(dict.fromkeys(f"{PHP_INI_FILES['fpm']} {PHP_INI_FILES['apache']}".split()))

# The active lines of the web server, PHP ini and PHP-FPM files, in one call; webconfig.py joins them here.
CONFIGURATION = Script(
    f"echo '{confparse.SECTION}nginx'; " + active_lines(NGINX_FILES, NO_NGINX) + "; "
    f"echo '{confparse.SECTION}apache'; " + APACHE_MODULES + active_lines(APACHE_FILES, NO_APACHE) + "; "
    f"echo '{confparse.SECTION}php'; "
    + active_lines(PHP_SITE_FILES, "no readable PHP ini or PHP-FPM file on this host"))


def web_configuration(ctx: Context, host: str) -> webconfig.Configuration:
    """The sites, pools and declared logs of the nginx, Apache, PHP ini and PHP-FPM files. A failed read raises
    Failed."""
    return webconfig.parse(ctx.ssh.read(host, CONFIGURATION.render()))


def web_configuration_if_readable(ctx: Context, host: str) -> webconfig.Configuration | None:
    """The same, for a reader that goes on without it: None when the read fails."""
    try:
        return web_configuration(ctx, host)
    except Failed:
        return None


# -- the Node.js applications: systemd units and PM2 homes ---------------------------------------------------------

# Braces of shell parameter expansions are doubled: the templates go through str.format (script.py).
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

# PM2 homes: those of the running daemons (their process title), and the .pm2 directories of the usual homes.
PM2_HOMES = (
    "echo '@@ pm2'; ps -eo args= 2>/dev/null | sed -n 's/^PM2 v[0-9.]*: God Daemon (\\(.*\\))$/daemon \\1/p'; "
    "for h in \"$HOME\"/.pm2 /home/*/.pm2 /root/.pm2 /var/www/*/.pm2 /var/www/vhosts/*/.pm2 /srv/*/.pm2 /opt/*/.pm2; "
    "do [ -d \"$h\" ] && echo \"home $h\"; done; ")

LOG_SOURCES = Script(UNITS + PM2_HOMES + "true")

# Processes, with their systemd unit, working directory, binary and listening sockets.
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

# What node_apps joins, and node_lockfiles and permissions after it: processes, units, installations, PM2 homes.
DISCOVERY = Script(PROCESSES + UNITS + RUNTIMES + PM2_HOMES + "true")


# -- the files the host declares -----------------------------------------------------------------------------------

# The files policy.py accepted, one path per line, each after a line `<marker> <last write> <path>`: the Passenger
# lines of a .htaccess, the first 256 KiB of the others. A path that is not a regular file is not opened.
READ_FILES = Script(
    "printf '%s\\n' {paths} | while IFS= read -r p; do "
    "printf '%s %s %s\\n' {marker} \"$(stat -c %Y -- \"$p\" 2>/dev/null)\" \"$p\"; [ -f \"$p\" ] || continue; "
    "case \"$p\" in */.htaccess) grep -n -i -E '^[[:space:]]*Passenger' -- \"$p\";; "
    "*) head -c 262144 -- \"$p\"; echo;; esac; done; true")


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


def fetch(ctx: Context, host: str, wanted: list[Wanted], declared: dict[policy.DeclaredKind, set[str]],
          reader: Script = READ_FILES) -> dict[Wanted, File]:
    """Read the wanted files in two connections: resolve every directory and file, check each file with policy.py
    against `declared` (kind -> the directories the host's configuration declares), read the accepted ones with
    `reader`, a script that prints them as READ_FILES does."""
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
        checked = check(item, declared, real_directory, real)
        if isinstance(checked, File):
            results[item] = checked
        else:
            accepted.setdefault(real, []).append(item)
    return {**results, **read_accepted(ctx, host, accepted, reader)}


def check(item: Wanted, declared: dict[policy.DeclaredKind, set[str]], real_directory: str, real: str) -> File | None:
    """None when policy.py lets `item`, resolved to `real` in `real_directory`, be read; else the File that says why
    not."""
    try:
        policy.check_declared_file(item.kind, declared.get(item.kind, set()), item.directory, real_directory,
                                   item.name, real)
    except Refused as refusal:
        return File(real, note=str(refusal))
    return None


def read_accepted(ctx: Context, host: str, accepted: dict[str, list[Wanted]], reader: Script) -> dict[Wanted, File]:
    """Read the files policy.py accepted (resolved path -> what asked for it) in one connection with `reader`. A failed
    read is the note of each file."""
    if not accepted:
        return {}
    marker = new_marker()
    try:
        text = ctx.ssh.read(host, reader.render(paths="\n".join(accepted), marker=marker), documents=marker)
    except Failed as failure:   # each accepted file says why it was not read
        failed = " ".join(str(failure).splitlines()[:2])
        return {item: File(real, note=failed) for real, items in accepted.items() for item in items}
    results: dict[Wanted, File] = {}
    for header, body in documents(text, marker):
        written, _, path = header.partition(" ")
        for item in accepted.get(path, []):
            results[item] = File(path, body if written.isdigit() else None, int(written) if written.isdigit() else None)
    return results


# -- paths that a fixed pattern finds under a declared directory --------------------------------------------------

# A relative pattern spliced into a script: path components of letters, digits, `.`, `_`, `-` and `*`.
SAFE_PATTERN = re.compile(r"[\w.*-]+(?:/[\w.*-]+)*")


def matching(patterns: tuple[str, ...]) -> str:
    """The template of a Script constant, placeholders {directories} and {marker}: for each directory of
    {directories} (one per line) that exists, a line `<marker> dir <directory>`, then a line `<marker> match <path>`
    for each existing path that one of `patterns` expands to inside it, each followed by the line `readlink -f` prints
    for it; every line ends with confparse.SEAL. `patterns` are the relative shell globs of a policy.py table:
    constants, never a value a tool receives."""
    for pattern in patterns:
        if not SAFE_PATTERN.fullmatch(pattern) or any(part in (".", "..") for part in pattern.split("/")):
            raise ValueError(f"{pattern!r} is not a relative pattern of plain path components")
    globs = " ".join('"$d"/' + pattern for pattern in patterns)
    seal = confparse.SEAL
    return ("printf '%s\\n' {directories} | while IFS= read -r d; do [ -d \"$d\" ] || continue; "
            f"printf '%s dir %s{seal}\\n' {{marker}} \"$d\"; printf '%s{seal}\\n' \"$(readlink -f -- \"$d\")\"; "
            "for p in " + globs + "; do [ -e \"$p\" ] || continue; "
            f"printf '%s match %s{seal}\\n' {{marker}} \"$p\"; printf '%s{seal}\\n' \"$(readlink -f -- \"$p\")\"; "
            "done; done; true")


@dataclass
class Expansion:
    """A declared directory as the host sees it: where it resolves, and what the patterns found inside it."""

    real: str | None = None                                 # None: it is not a directory of the host
    found: dict[str, str] = field(default_factory=dict)     # path relative to the directory -> where it resolves
    masked: int = 0                                         # paths found that redaction masked: not read


def expand(ctx: Context, host: str, script: Script, directories: Iterable[str]) -> dict[str, Expansion]:
    """Run a `matching` script over `directories` in one connection. A directory or a path that does not resolve to
    exactly one absolute line is left out; so is a directory holding a line break, which is never sent. A failed read
    raises Failed."""
    asked = [directory for directory in dict.fromkeys(directories)
             if directory.startswith("/") and "\n" not in directory and "\r" not in directory]
    if not asked:
        return {}
    marker = new_marker()
    text = ctx.ssh.read(host, script.render(directories="\n".join(asked), marker=marker))
    return parse_expansions(text, marker, asked)


def parse_expansions(text: str, marker: str, asked: list[str]) -> dict[str, Expansion]:
    """The output of a `matching` script: each answer is the one line after its marker line. A path whose marker
    line shows twice, or whose answer is not one absolute line, is left out; so is a line that redaction masked, which its directory counts."""
    answers: dict[tuple[str, str], list[str]] = {}
    seen: Counter[tuple[str, str]] = Counter()
    masked: Counter[str] = Counter()
    current: tuple[str, str] | None = None
    directory: str | None = None
    for raw in text.split("\n"):
        line, sealed = confparse.unseal(raw)
        if not sealed:
            if raw.startswith(marker + " "):   # a masked marker line: what follows belongs to nothing asked
                if raw.startswith(marker + " match ") and directory in asked:
                    masked[directory] += 1
                current = None
                directory = None if raw.startswith(marker + " dir ") else directory
            elif current is not None and raw:
                answers[current].append("")   # a masked answer: not an absolute path, left out below
                if current[1]:
                    masked[current[0]] += 1
            continue
        if line.startswith(marker + " dir "):
            directory = line[len(marker) + len(" dir "):]
            current = (directory, "") if directory in asked else None
        elif line.startswith(marker + " match "):
            path = line[len(marker) + len(" match "):]
            prefix = directory.rstrip("/") + "/" if directory in asked and directory else ""
            inside = prefix and path.startswith(prefix) and len(path) > len(prefix)
            current = (directory, path[len(prefix):]) if inside and directory else None
        elif current is not None and line:
            answers[current].append(line)
            continue
        else:
            continue
        if current is not None:
            seen[current] += 1
            answers[current] = []
    found: dict[str, Expansion] = {}
    for (directory, relative), lines in answers.items():
        if seen[(directory, relative)] != 1 or len(lines) != 1 or not lines[0].startswith("/"):
            continue
        expansion = found.setdefault(directory, Expansion())
        if relative:
            expansion.found[relative] = lines[0]
        else:
            expansion.real = lines[0]
    for directory, expansion in found.items():
        expansion.masked = masked[directory]
    return {directory: expansion for directory, expansion in found.items() if expansion.real is not None}


def accept(kind: policy.DeclaredKind, declared: set[str],
           expansions: dict[str, Expansion]) -> tuple[dict[str, list[Wanted]], dict[Wanted, File]]:
    """Each path the patterns found, checked with policy.py: (resolved path -> what asks for it) for those that may
    be read, and the File that says why for the others."""
    accepted: dict[str, list[Wanted]] = {}
    refused: dict[Wanted, File] = {}
    for directory, expansion in expansions.items():
        for relative, real in expansion.found.items():
            item = Wanted(kind, directory, relative)
            checked = check(item, {kind: declared}, expansion.real or "", real)
            if checked is None:
                accepted.setdefault(real, []).append(item)
            else:
                refused[item] = checked
    return accepted, refused


# -- the Node.js applications, as node_apps joins them --------------------------------------------------------------

@dataclass
class NodeHost:
    found: nodeconfig.Discovery
    configuration: webconfig.Configuration | None
    files: dict[Wanted, File]
    roots: set[str]              # the application roots the host declares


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
    return NodeHost(found, configuration, files, declared["app"])


@dataclass
class NodeLogs:
    logs: list[logsource.DeclaredLog]
    journal_units: list[str]


def node_log_sources(ctx: Context, host: str) -> NodeLogs:
    """The log files the Node.js applications declare (systemd units, PM2 dumps) and the units that log to the
    journal: for `logs`, and for the rule that lets a declared log outside the readable roots be read."""
    try:
        text = ctx.ssh.read(host, LOG_SOURCES.render())
    except Failed:   # units and PM2 homes that cannot be read declare nothing
        return NodeLogs([], [])
    found = nodeconfig.parse_discovery(text)
    if found.pm2_homes:
        files = fetch(ctx, host, nodeconfig.wanted_dumps(found), {"pm2": set(found.pm2_homes)})
        nodeconfig.read_dumps(found, files)
    journal = [systemd.journal_name(unit.name) for unit in found.node_units() if systemd.logs_to_journal(unit)]
    return NodeLogs(nodeconfig.declared_logs(found), journal)


# -- the path rule of the file tools -------------------------------------------------------------------------------

def readable(ctx: Context, host: str, path: str, declared_logs: bool = False) -> str:
    """Resolve `path` on the target ('..' and symlinks), apply the path policy, return the resolved path. With
    `declared_logs`, a file outside the readable roots is checked against the log files the configuration
    declares, which costs a read of the configuration."""
    real = ctx.ssh.resolve(host, path)
    declared: list[tuple[str, str]] = []
    if declared_logs and not policy.path_readable(ctx.config, real) and not policy.is_secret_file(real):
        declared = declared_log_directories(ctx, host, real)
    policy.check_readable(ctx.config, path, real, declared)
    return real


def declared_log_directories(ctx: Context, host: str, real: str) -> list[tuple[str, str]]:
    """The log files the configuration declares under the name of `real` or a name `real` is a rotation of, each
    with its directory resolved on the host, all in one connection: nginx, Apache and PHP, then the Node.js
    applications (systemd units, PM2 dumps), read only when the first declare no log of that name, then those an
    application writes next to a docroot. A configuration that cannot be read declares no log; a directory that does
    not resolve declares none either."""
    name = posixpath.basename(real)

    def named(logs: list[logsource.DeclaredLog]) -> list[str]:
        return [log.path for log in logs if log.path and policy.is_rotation(posixpath.basename(log.path), name)]

    configuration = web_configuration_if_readable(ctx, host)
    web = webconfig.declared_logs(configuration) if configuration is not None else []
    paths = named([log for log in web if not log.presumed])
    if not paths:   # a `*.log` presumed next to a docroot matches most names: it does not count here
        paths = named(node_log_sources(ctx, host).logs)
    paths += named([log for log in web if log.presumed])
    directories = ctx.ssh.resolve_all(host, [posixpath.dirname(path) for path in paths])
    return [(path, directories[posixpath.dirname(path)]) for path in paths if posixpath.dirname(path) in directories]
