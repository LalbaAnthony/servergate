"""What the host declares, read by more than one tool: the web server and PHP configuration, the systemd units and PM2
homes of the Node.js applications, the files they name, and the log files that let the file tools read outside the
readable roots.

A module without tools: the tool modules import it and tools/reading.py, never one another (tests/test_structure.py).

Declared files are read in two steps, both in one connection whatever their number: every directory and file is
resolved on the host (SSH.resolve_all), policy.py checks each resolved file against the directory the host declares,
then only the accepted files are read. A unit file, a PM2 dump or a package.json is never a path the agent names.
"""
from __future__ import annotations

import posixpath
from dataclasses import dataclass

from servergate import nodeconfig, policy, webconfig
from servergate.nodeconfig import File, Wanted
from servergate.output import Failed, NotFound, Refused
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
    f"echo '{webconfig.SECTION}nginx'; " + active_lines(NGINX_FILES, NO_NGINX) + "; "
    f"echo '{webconfig.SECTION}apache'; " + APACHE_MODULES + active_lines(APACHE_FILES, NO_APACHE) + "; "
    f"echo '{webconfig.SECTION}php'; "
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
    try:
        text = ctx.ssh.read(host, READ_FILES.render(paths="\n".join(accepted), marker=marker), documents=marker)
    except Failed as failure:   # each accepted file says why it was not read
        failed = " ".join(str(failure).splitlines()[:2])
        return {**results, **{item: File(real, note=failed) for real, items in accepted.items() for item in items}}
    for header, body in documents(text, marker):
        written, _, path = header.partition(" ")
        for item in accepted.get(path, []):
            results[item] = File(path, body if written.isdigit() else None, int(written) if written.isdigit() else None)
    return results


@dataclass
class NodeLogs:
    logs: list[webconfig.DeclaredLog]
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
    journal = [nodeconfig.journal_name(unit.name) for unit in found.node_units() if nodeconfig.logs_to_journal(unit)]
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
    with its directory resolved on the host: nginx, Apache and PHP, then the Node.js applications (systemd units,
    PM2 dumps), read only when the first declare no log of that name. A configuration that cannot be read declares
    no log."""
    name = posixpath.basename(real)

    def named(logs: list[webconfig.DeclaredLog]) -> list[str]:
        return [log.path for log in logs if log.path and policy.is_rotation(posixpath.basename(log.path), name)]

    configuration = web_configuration_if_readable(ctx, host)
    paths = named(webconfig.declared_logs(configuration)) if configuration is not None else []
    if not paths:
        paths = named(node_log_sources(ctx, host).logs)
    directories: dict[str, str | None] = {}
    found: list[tuple[str, str]] = []
    for path in paths:
        directory = posixpath.dirname(path)
        if directory not in directories:
            try:
                directories[directory] = ctx.ssh.resolve(host, directory)
            except NotFound:
                directories[directory] = None
        resolved = directories[directory]
        if resolved:
            found.append((path, resolved))
    return found
