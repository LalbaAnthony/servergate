"""What servergate refuses. Every rule that decides whether a host, a path or a docroot may be used lives here:
the readable roots (those of the hosting panels included), the files an include line of the web server configuration
leads to, the log files the configuration declares outside them or an application writes next to a
docroot, the per-directory PHP settings files that php_effective reads in a docroot, the files node_apps and
node_lockfiles read in an application root or a PM2 home, the WordPress, uploads and Composer paths under a
docroot, the directories drift compares, and the systemd units whose journal may be read: those that start Node.js
and the services behind the websites.

The facts come from elsewhere: the inventory (aliases, `ssh -G`) and paths already resolved on the host. A refusal
is raised as `Refused` and reaches the agent as `REFUSED: ...`. docs/security.md lists the invariants.
"""
from __future__ import annotations

import fnmatch
import posixpath
import re
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Iterable, Literal, Mapping

from servergate import command
from servergate.config import Config
from servergate.inventory import ALIAS, Inventory
from servergate.output import NotFound, Refused

# Directories (trailing slash) and exact files the read tools may open on a target.
DEFAULT_ROOTS = ("/etc/nginx/", "/etc/apache2/", "/etc/httpd/", "/etc/php/", "/etc/php.d/", "/etc/php-fpm.d/",
                 "/var/log/")
DEFAULT_FILES = ("/etc/php.ini", "/etc/php-fpm.conf")
# Where Plesk and cPanel keep the web server and PHP configuration: Plesk in the `conf` and `etc` directories of each
# domain under /var/www/vhosts/system, never the domain's own directory, which holds the site, and its PHP builds in
# /opt/plesk/php; cPanel's EasyApache 4 its PHP builds in /opt/cpanel. A `*` stands for one path component: a domain,
# a PHP version. They match nothing on a host without the panel.
PANEL_ROOTS = ("/var/www/vhosts/system/*/conf/", "/var/www/vhosts/system/*/etc/", "/opt/plesk/php/*/etc/",
               "/opt/cpanel/ea-php*/root/etc/")

# Files refused by name wherever they live, even under a readable root.
SECRET_FILE = re.compile(
    r"""(?ix) (?:^|/) (?:
        \.env[^/]* | wp-config[^/]*\.php | \.htpasswd | \.my\.cnf | \.pgpass | \.netrc | auth\.json
        | \.npmrc | \.yarnrc (?:\.yml)?
        | id_(?:rsa|dsa|ecdsa|ed25519)[^/]* | [^/]*\.(?:pem|key|p12|pfx|kdbx) | g?shadow-?
    ) $"""
)
# The same names as shell globs, for a walk on the host that must skip them before it opens anything
# (tools/deployed.MANIFEST, case-insensitive there too). tests/test_policy.py keeps both lists in step.
SECRET_GLOBS = (".env*", "wp-config*.php", ".htpasswd", ".my.cnf", ".pgpass", ".netrc", "auth.json", ".npmrc",
                ".yarnrc", ".yarnrc.yml", "id_rsa*", "id_dsa*", "id_ecdsa*", "id_ed25519*", "*.pem", "*.key", "*.p12",
                "*.pfx", "*.kdbx", "shadow", "shadow-", "gshadow", "gshadow-")


# -- hosts ---------------------------------------------------------------------------------------------------

def host_allowed(config: Config, alias: str) -> bool:
    """`alias` matches SERVERGATE_HOSTS (exact aliases or case-sensitive glob patterns)."""
    return any(fnmatch.fnmatchcase(alias, pattern) for pattern in config.host_patterns)


def allowed_hosts(config: Config, inventory: Inventory) -> list[str]:
    """Aliases that exist in ~/.ssh/config AND match SERVERGATE_HOSTS."""
    return [alias for alias in inventory.aliases() if host_allowed(config, alias)]


def check_host(config: Config, inventory: Inventory, host: str) -> None:
    """Raise Refused unless `host` may be reached. Runs before any connection."""
    if not config.host_patterns:
        raise Refused("no host is allowed. SERVERGATE_HOSTS is empty; "
                      f"run `{command('install --hosts <alias>')}` in the repository")
    if not ALIAS.match(host) or host not in allowed_hosts(config, inventory):
        raise Refused(f"host {host!r} is not allowed here; call list_hosts")
    if not config.allow_root:
        info = inventory.describe(host)
        if not info.resolved:
            raise Refused(f"cannot determine the login user of {host!r} (`ssh -G` failed)")
        if info.is_root:
            raise Refused(f"{host!r} logs in as root. Use a non-root alias, "
                          f"or set SERVERGATE_ALLOW_ROOT=1 (`{command('install --hosts <alias> --allow-root')}`)")


def usable_hosts(config: Config, inventory: Inventory) -> list[str]:
    """The allowed aliases a tool call would actually accept (root logins left out unless allowed)."""
    usable = []
    for alias in allowed_hosts(config, inventory):
        try:
            check_host(config, inventory, alias)
        except Refused:
            continue
        usable.append(alias)
    return usable


# -- paths ---------------------------------------------------------------------------------------------------

def readable_roots(config: Config) -> tuple[str, ...]:
    return DEFAULT_ROOTS + PANEL_ROOTS + config.extra_roots


def is_secret_file(path: str) -> bool:
    return bool(SECRET_FILE.search(path))


def root_pattern(root: str) -> re.Pattern[str]:
    """A readable root as a regular expression of the paths under it, the root itself included. A `*` stands for one
    path component, or for the rest of one (`ea-php*`), never a `/`, `.` or `..`; anything else is literal."""
    parts = []
    for part in root.strip("/").split("/"):
        if part == "*":
            parts.append(r"(?!\.\.?(?:/|$))[^/]+")
        else:
            parts.append("[^/]*".join(re.escape(piece) for piece in part.split("*")))
    return re.compile("/" + "/".join(parts) + "(?:/|$)")


def under_root(real: str, root: str) -> bool:
    """`real`, a path resolved on the host, is the directory `root` or lies under it."""
    if "*" in root:
        return root_pattern(root).match(real) is not None
    return real.startswith(root) or real + "/" == root


def path_readable(config: Config, real: str) -> bool:
    """`real` is a path already resolved on the target (no '..', no symlink)."""
    return real in DEFAULT_FILES or any(under_root(real, root) for root in readable_roots(config))


def check_readable(config: Config, asked: str, real: str, declared: Iterable[tuple[str, str]] = ()) -> None:
    """Raise Refused unless the resolved path `real` (asked as `asked`) may be read: it sits under a readable root,
    or it is a log file that the web server or PHP configuration, a systemd unit of a Node.js application or a PM2
    dump declares, or that an application writes next to a docroot (DOCROOT_LOGS). `declared` holds (log path as the
    configuration writes it, its directory resolved on the host)."""
    if is_secret_file(real):
        raise Refused(f"{asked!r} is a secrets file by name; it is never read")
    if not path_readable(config, real) and not any(is_declared_log(log, directory, real) for log, directory in declared):
        allowed = ", ".join(readable_roots(config) + DEFAULT_FILES)
        raise Refused(f"{asked!r} is outside the readable roots ({allowed}) and is not a log file that the web "
                      "server or PHP configuration, a systemd unit of a Node.js application or a PM2 dump declares, "
                      "or that an application writes next to a docroot")


# -- files an include line of the web server configuration names --------------------------------------------------

def check_included_file(config: Config, match: str, real: str) -> None:
    """Raise Refused unless `real`, where a file that an nginx `include` or Apache `Include` line matches resolves on
    the host, may be read with the configuration: under a readable root, and no secrets file by name. A target
    outside the roots stays named, never read."""
    if is_secret_file(real):
        raise Refused(f"{match} is a secrets file by name; it is never read")
    if not path_readable(config, real):
        where = "" if real == match else f" resolves to {real}, which"
        raise Refused(f"{match}{where} is outside the readable roots")


# -- declared log files --------------------------------------------------------------------------------------

# What logrotate appends to a log file name: name.1, name.2.gz, name.gz, name-20261205, name-2026120512.gz.
LOG_ROTATION = r"(?:\.\d+|-\d{8}(?:\d{2})?)?(?:\.gz)?"
# What pm2-logrotate makes of app-out.log: app-out__2026-12-05_00-00-00.log, gzipped or not.
PM2_ROTATION = r"__\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}\.log(?:\.gz)?"


def name_pattern(declared_name: str) -> str:
    """A declared file name as a regular expression: a `*`, which only DOCROOT_LOGS writes (logsource.log_path leaves
    out a configuration line with one), stands for any part of a name; anything else is literal."""
    return "[^/]*".join(re.escape(part) for part in declared_name.split("*"))


def is_rotation(declared_name: str, name: str) -> bool:
    """`name` is the file name `declared_name` or the name of one of its rotations."""
    if re.fullmatch(name_pattern(declared_name) + LOG_ROTATION, name):
        return True
    return (declared_name.endswith(".log")
            and re.fullmatch(name_pattern(declared_name[:-len(".log")]) + PM2_ROTATION, name) is not None)


def is_declared_log(declared: str, real_directory: str, real: str) -> bool:
    """`real`, resolved on the host, is the log file `declared` by the nginx, Apache or PHP configuration, or one of
    its rotations, directly inside `real_directory`, where the declared directory resolves to. A declared file name
    without `log` in it does not count: a configuration such as `error_log = /etc/passwd` opens nothing."""
    name = posixpath.basename(declared)
    return (declared.startswith("/") and "log" in name.lower() and posixpath.dirname(real) == real_directory
            and is_rotation(name, posixpath.basename(real)))


def check_docroot(config: Config, asked: str, real: str | None) -> None:
    """Raise Refused unless the resolved path `real` is a configured WordPress docroot. None: it did not resolve."""
    if real is None or real + "/" not in config.wp_docroots:
        raise Refused(f"{asked!r} is not a WordPress docroot configured for this repository")


# -- per-directory PHP settings ------------------------------------------------------------------------------

# The files in which PHP takes settings from a website's directory: .user.ini (PHP-FPM, CGI) and .htaccess (the
# Apache PHP module). Only these names, only directly inside a docroot that the web server configuration declares.
PER_DIRECTORY_FILES = (".user.ini", ".htaccess")


# -- Node.js applications ------------------------------------------------------------------------------------

# The files read in the root directory of a Node.js application, and in a PM2 home. Only these names, only directly
# inside a directory that the host's own configuration declares: never a path the agent names. node_apps reads the
# manifests; node_lockfiles reads the lockfiles, `node_modules/.package-lock.json` being what npm really installed.
APP_MANIFESTS = ("package.json", ".nvmrc", ".node-version")
NODE_LOCKFILES = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
                  "node_modules/.package-lock.json")
APP_FILES = APP_MANIFESTS + NODE_LOCKFILES
PM2_FILES = ("dump.pm2",)


# -- the code deployed in a docroot --------------------------------------------------------------------------

# Where WordPress lives in a docroot that the web server configuration declares, at fixed paths relative to it: its
# core (the directory of wp-includes) is the docroot itself, or `wp` (WordPress in its own directory, Bedrock); its
# content directory is `wp-content`, `app` (Bedrock) or `wp/wp-content` (WordPress moved whole into `wp`).
WORDPRESS_CORES = ("", "wp")
WORDPRESS_CONTENTS = ("wp-content", "app", "wp/wp-content")
WORDPRESS_DROP_INS = ("object-cache.php", "advanced-cache.php", "db.php", "sunrise.php")
# The files wordpress_inventory reads, as WordPress finds them: the version of its core, the PHP files of the plugins
# directory and of its subdirectories, the PHP files of mu-plugins, the style.css of each theme, the drop-ins. A `*`
# stands for one path component, expanded on the host.
WORDPRESS_FILES = (
    *(posixpath.join(core, "wp-includes/version.php") for core in WORDPRESS_CORES),
    *(f"{content}/{pattern}" for content in WORDPRESS_CONTENTS
      for pattern in ("plugins/*.php", "plugins/*/*.php", "mu-plugins/*.php", "themes/*/style.css",
                      *WORDPRESS_DROP_INS)),
)
# The uploads directories uploads_php walks, listing names and sizes only.
WORDPRESS_UPLOADS = tuple(f"{content}/uploads" for content in WORDPRESS_CONTENTS)
# Composer's files, in a docroot and in its parent (Laravel, Symfony, Bedrock): `name` and `version` lines only.
COMPOSER_FILES = ("composer.lock", "vendor/composer/installed.json")


def project_directory(docroot: str) -> str:
    """The directory of the application a docroot serves: the parent of a docroot named `public` (Laravel, Symfony),
    else the docroot itself."""
    clean = posixpath.normpath(docroot)
    return posixpath.dirname(clean) if posixpath.basename(clean) == "public" else clean


# Log files that an application writes next to a docroot, at fixed paths relative to the docroot or to its project
# directory: WordPress's debug.log in its content directory, Laravel's storage/logs and Symfony's var/log. `*.log`
# stands for every file of that directory whose name ends in .log, with its rotations.
DOCROOT_LOGS = (
    ("docroot", "wp-content/debug.log", "WordPress debug.log"),
    ("docroot", "app/debug.log", "WordPress debug.log (Bedrock layout)"),
    ("docroot", "wp/wp-content/debug.log", "WordPress debug.log (WordPress in wp/)"),
    ("project", "storage/logs/*.log", "Laravel log"),
    ("project", "var/log/*.log", "Symfony log"),
)


def docroot_logs(docroot: str) -> list[tuple[str, str]]:
    """(absolute path, label) of each log file an application may write next to `docroot`, an absolute docroot that
    the web server configuration declares. The files are found and resolved on the host; is_declared_log decides."""
    base = {"docroot": posixpath.normpath(docroot), "project": project_directory(docroot)}
    return [(posixpath.join(base[where], relative), label) for where, relative, label in DOCROOT_LOGS]


# -- files read in a directory the host declares -------------------------------------------------------------

# What declares a directory in which servergate reads a file the agent never names.
DeclaredKind = Literal["app", "pm2", "docroot", "wordpress", "uploads", "composer"]


@dataclass(frozen=True)
class DeclaredDirectory:
    names: tuple[str, ...]       # the only paths read, relative to the directory; `*` is one component, never a `/`
    undeclared: str              # the refusal of a directory the host does not declare, after "'<directory>' is not"
    label: str                   # the directory in the refusal of a file: "only <listed> ... <label>"
    listed: str = ""             # how the refusal names the paths, when not one by one
    shared: bool = False         # the path may lead elsewhere, to a directory of the same name: a release's link to
                                 # the uploads it shares with the others


DECLARED_DIRECTORIES: dict[DeclaredKind, DeclaredDirectory] = {
    # The WorkingDirectory of a systemd unit, the cwd of a PM2 app, a Passenger app root, the working directory of a
    # running Node.js process.
    "app": DeclaredDirectory(APP_FILES, "an application root declared on this host", "the application root",
                             "package.json, .nvmrc, .node-version and the lockfiles of npm, yarn and pnpm"),
    # The home of a running PM2 daemon, the PM2_HOME of a systemd unit, a `.pm2` directory of a home directory.
    "pm2": DeclaredDirectory(PM2_FILES, "a PM2 home declared on this host", "the PM2 home"),
    # A docroot that the nginx or Apache configuration declares.
    "docroot": DeclaredDirectory(PER_DIRECTORY_FILES, "a docroot declared by the web server configuration",
                                 "the docroot"),
    "wordpress": DeclaredDirectory(WORDPRESS_FILES, "a docroot declared by the web server configuration",
                                   "the docroot", "the version.php of WordPress, the headers of its plugins, themes "
                                   "and drop-ins"),
    "uploads": DeclaredDirectory(WORDPRESS_UPLOADS, "a docroot declared by the web server configuration",
                                 "the docroot, or a directory named uploads that they lead to", shared=True),
    # A docroot, or its parent: the project of a Laravel, Symfony or Bedrock site.
    "composer": DeclaredDirectory(COMPOSER_FILES, "a docroot declared by the web server configuration, or its "
                                  "parent", "that directory"),
}


def relative_match(pattern: str, name: str) -> bool:
    """`name`, a path relative to a declared directory, is what `pattern` expands to: as many components, each
    matching its own, a `*` never crossing a `/`, and no empty, `.` or `..` component."""
    parts, wanted = name.split("/"), pattern.split("/")
    return (len(parts) == len(wanted) and all(part not in ("", ".", "..") for part in parts)
            and all(fnmatch.fnmatchcase(part, glob) for part, glob in zip(parts, wanted)))


def check_declared_file(kind: DeclaredKind, declared: Iterable[str], directory: str, real_directory: str, name: str,
                        real: str) -> None:
    """Raise Refused unless `real`, resolved on the host, is the path `name`, one of the kind's names, at its place
    inside `real_directory`, the resolved form of `directory`, and `directory` is one the host declares as that kind
    (`declared`). The agent never names this path: it comes from the host's own configuration. A directory of a
    `shared` kind may also lead to a directory of the same name elsewhere."""
    rule = DECLARED_DIRECTORIES[kind]
    if directory not in declared:
        raise Refused(f"{directory!r} is not {rule.undeclared}")
    in_place = real == posixpath.join(real_directory, name)
    elsewhere = rule.shared and posixpath.basename(real) == posixpath.basename(name) and real != "/"
    if not any(relative_match(pattern, name) for pattern in rule.names) or not (in_place or elsewhere) \
            or is_secret_file(real):
        where = "directly inside" if all("/" not in pattern for pattern in rule.names) else "at their place under"
        raise Refused(f"{name!r} of {directory!r} resolves to {real!r}: only {rule.listed or ', '.join(rule.names)} "
                      f"{where} {rule.label} are read")


# -- the directory drift compares ----------------------------------------------------------------------------

def check_drift_root(declared: Iterable[str], root: str) -> None:
    """Raise Refused unless `root` is a directory the host declares: a docroot, the project directory of a `public`
    docroot (project_directory), an application root (`declared`, normalized)."""
    if not root.startswith("/") or posixpath.normpath(root) not in declared:
        raise Refused(f"{root!r} is not a docroot, the project directory of a public docroot or an application root "
                      "declared on this host; call sites or node_apps")


def check_drift_real(root: str, real: str) -> None:
    """Raise Refused when the declared `root` resolves on the host to `/`: the whole file system is never walked."""
    if real == "/":
        raise Refused(f"{root!r} resolves to /: the whole file system is never walked")


def check_repository_path(repository: Path, path: str) -> Path:
    """The local directory `path` names, relative to `repository`, the repository whose .mcp.json starts this server.
    Raise Refused unless `repository` holds that .mcp.json and `path` is relative and leads, links resolved, to a
    directory inside it. Nothing of it reaches a host."""
    if not (repository / ".mcp.json").is_file():
        raise Refused(f"this server does not run in a repository: no .mcp.json in {repository}")
    if not path or path.startswith(("/", "\\")) or PurePosixPath(path).is_absolute() or PureWindowsPath(path).drive:
        raise Refused(f"{path!r} must be a directory relative to the repository, such as . or web/app/themes/acme")
    root = repository.resolve()
    target = (root / path).resolve()
    if target != root and root not in target.parents:
        raise Refused(f"{path!r} leads out of the repository {root}")
    if not target.is_dir():
        raise NotFound(f"{path!r} is not a directory of the repository {root}")
    return target


# -- journal units -------------------------------------------------------------------------------------------

# A systemd service name, template instances included. No leading '-': never an option.
UNIT_NAME = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9@._:\\-]*\.service$")
# The services behind the websites whose journal `journal` reads, besides those that start Node.js, as shell globs of
# unit names: PHP-FPM (Debian, RHEL, Plesk, cPanel), the web servers, MariaDB and MySQL, Redis, Memcached, Varnish,
# Postfix, Supervisor and cron. Never any unit: the journal of sshd, sudo or systemd-logind carries logins and
# addresses. A `*` never crosses a `/`: a unit name holds none. tools/node.py splices them into a `case` pattern.
SITE_SERVICES = ("php*-fpm.service", "plesk-php*-fpm.service", "ea-php*-php-fpm.service",
                 "nginx.service", "apache2.service", "apache2@*.service", "httpd.service", "httpd@*.service",
                 "mariadb.service", "mariadb@*.service", "mysql.service", "mysqld.service", "mysql@*.service",
                 "redis.service", "redis-server.service", "redis@*.service", "redis-server@*.service",
                 "memcached.service", "memcached@*.service", "varnish.service", "varnishncsa.service",
                 "postfix.service", "postfix@*.service", "supervisor.service", "supervisord.service",
                 "cron.service", "crond.service")
SITE_SERVICES_LABEL = ("PHP-FPM, nginx, Apache, MariaDB or MySQL, Redis, Memcached, Varnish, Postfix, Supervisor "
                       "or cron")
MASKED = "/dev/null"
MAX_UNITS_NAMED = 40


def site_service(unit: str) -> bool:
    """`unit` is, by its name, a service behind the websites (SITE_SERVICES)."""
    return any(fnmatch.fnmatchcase(unit, pattern) for pattern in SITE_SERVICES)


def check_journal_unit(units: Iterable[str], unit: str, services: Mapping[str, str] | None = None) -> str:
    """The unit whose journal is read for `unit`, or raise Refused. `unit` must be a systemd service name, and that
    service, or the template it is an instance of (app@1.service of app@.service), one of `units`, the services
    that start Node.js on this host, or one of `services`: the unit files of this host whose name SITE_SERVICES
    lists, each with the name of the unit file it resolves to. That is its own name, the name of another unit for an
    alias (mysql.service of mariadb.service), whose journal is read in its place when that name is on the list too,
    or /dev/null for a masked unit, which raises NotFound."""
    if not UNIT_NAME.fullmatch(unit):
        raise Refused(f"{unit!r} is not a systemd service name such as app.service")
    if unit.endswith("@.service"):
        raise Refused(f"{unit!r} is a template, which logs nothing itself: name one of its instances, "
                      f"{unit[:-len('@.service')]}@<instance>.service")
    units = set(units)
    if unit in units or unit_template(unit) in units:
        return unit
    services = dict(services or {})
    name = unit if unit in services else unit_template(unit)
    if not site_service(unit) or name not in services:
        readable = sorted({*units, *(service for service, target in services.items() if target != MASKED)})
        named = ", ".join(readable[:MAX_UNITS_NAMED]) + (" and more" if len(readable) > MAX_UNITS_NAMED else "")
        raise Refused(f"{unit!r} is neither a systemd service that starts Node.js (node_apps lists them) nor a "
                      f"service behind the websites ({SITE_SERVICES_LABEL}) on this host"
                      + (f"; the units whose journal is readable here: {named}" if named else ""))
    target = services[name]
    if target == MASKED:
        raise NotFound(f"{unit!r} is masked on this host (its unit file is a link to /dev/null): it never runs")
    if target == name:
        return unit
    if name != unit:   # an instance of a template that is an alias of another template
        if not target.endswith("@.service"):
            raise Refused(f"{name!r} is an alias of {target!r}, which is not a template: {unit!r} has no journal")
        target = target[:-len(".service")] + unit[len(name) - len(".service"):]
    if not site_service(target):
        raise Refused(f"{unit!r} is an alias of {target!r}, which is not a service behind the websites "
                      f"({SITE_SERVICES_LABEL})")
    return target


def unit_template(unit: str) -> str:
    """The template a service is an instance of (app@.service for app@1.service), or the service itself."""
    return re.sub(r"@[^@]*\.service\Z", "@.service", unit)
