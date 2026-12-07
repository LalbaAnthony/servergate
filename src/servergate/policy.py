"""What servergate refuses. Every rule that decides whether a host, a path or a docroot may be used lives here:
the readable roots, the log files the configuration declares outside them, the per-directory PHP settings files
that php_effective reads in a docroot, the files node_apps reads in an application root or a PM2 home, and the
systemd units whose journal may be read.

The facts come from elsewhere: the inventory (aliases, `ssh -G`) and paths already resolved on the host. A refusal
is raised as `Refused` and reaches the agent as `REFUSED: ...`. docs/security.md lists the invariants.
"""
from __future__ import annotations

import fnmatch
import posixpath
import re
from typing import Iterable

from servergate import command
from servergate.config import Config
from servergate.inventory import ALIAS, Inventory
from servergate.output import Refused

# Directories (trailing slash) and exact files the read tools may open on a target.
DEFAULT_ROOTS = ("/etc/nginx/", "/etc/apache2/", "/etc/httpd/", "/etc/php/", "/etc/php.d/", "/etc/php-fpm.d/",
                 "/var/log/")
DEFAULT_FILES = ("/etc/php.ini", "/etc/php-fpm.conf")

# Files refused by name wherever they live, even under a readable root.
SECRET_FILE = re.compile(
    r"""(?ix) (?:^|/) (?:
        \.env[^/]* | wp-config[^/]*\.php | \.htpasswd | \.my\.cnf | \.pgpass | \.netrc | auth\.json
        | id_(?:rsa|dsa|ecdsa|ed25519)[^/]* | [^/]*\.(?:pem|key|p12|pfx|kdbx) | g?shadow-?
    ) $"""
)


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
    return DEFAULT_ROOTS + config.extra_roots


def is_secret_file(path: str) -> bool:
    return bool(SECRET_FILE.search(path))


def path_readable(config: Config, real: str) -> bool:
    """`real` is a path already resolved on the target (no '..', no symlink)."""
    return real in DEFAULT_FILES or any(real.startswith(root) or real + "/" == root
                                        for root in readable_roots(config))


def check_readable(config: Config, asked: str, real: str, declared: Iterable[tuple[str, str]] = ()) -> None:
    """Raise Refused unless the resolved path `real` (asked as `asked`) may be read: it sits under a readable root,
    or it is a log file that the web server or PHP configuration, a systemd unit of a Node.js application or a PM2
    dump declares. `declared` holds (log path as the configuration writes it, its directory resolved on the host)."""
    if is_secret_file(real):
        raise Refused(f"{asked!r} is a secrets file by name; it is never read")
    if not path_readable(config, real) and not any(is_declared_log(log, directory, real) for log, directory in declared):
        allowed = ", ".join(readable_roots(config) + DEFAULT_FILES)
        raise Refused(f"{asked!r} is outside the readable roots ({allowed}) and is not a log file that the web "
                      "server or PHP configuration, a systemd unit of a Node.js application or a PM2 dump declares")


# -- declared log files --------------------------------------------------------------------------------------

# What logrotate appends to a log file name: name.1, name.2.gz, name.gz, name-20261205, name-2026120512.gz.
LOG_ROTATION = r"(?:\.\d+|-\d{8}(?:\d{2})?)?(?:\.gz)?"
# What pm2-logrotate makes of app-out.log: app-out__2026-12-05_00-00-00.log, gzipped or not.
PM2_ROTATION = r"__\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}\.log(?:\.gz)?"


def is_rotation(declared_name: str, name: str) -> bool:
    """`name` is the file name `declared_name` or the name of one of its rotations."""
    if re.fullmatch(re.escape(declared_name) + LOG_ROTATION, name):
        return True
    return (declared_name.endswith(".log")
            and re.fullmatch(re.escape(declared_name[:-len(".log")]) + PM2_ROTATION, name) is not None)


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


def check_per_directory_file(declared: Iterable[str], docroot: str, real_docroot: str, name: str, real: str) -> None:
    """Raise Refused unless `real`, resolved on the host, is the file `name` of PER_DIRECTORY_FILES directly inside
    `real_docroot`, the resolved form of `docroot`, and `docroot` is one of the docroots the web server
    configuration declares (`declared`). The agent never names this path: it comes from the configuration."""
    if docroot not in declared:
        raise Refused(f"{docroot!r} is not a docroot declared by the web server configuration")
    if name not in PER_DIRECTORY_FILES or real != posixpath.join(real_docroot, name) or is_secret_file(real):
        raise Refused(f"{name!r} of {docroot!r} resolves to {real!r}: only {', '.join(PER_DIRECTORY_FILES)} "
                      "directly inside the docroot are read")


# -- Node.js applications ------------------------------------------------------------------------------------

# The files read in the root directory of a Node.js application, and in a PM2 home. Only these names, only directly
# inside a directory that the host's own configuration declares: never a path the agent names.
APP_FILES = ("package.json", ".nvmrc", ".node-version")
PM2_FILES = ("dump.pm2",)
# A systemd service name, template instances included. No leading '-': never an option.
UNIT_NAME = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9@._:\\-]*\.service$")


def check_app_file(declared: Iterable[str], root: str, real_root: str, name: str, real: str) -> None:
    """Raise Refused unless `real`, resolved on the host, is the file `name` of APP_FILES directly inside
    `real_root`, the resolved form of `root`, and `root` is an application root that the host declares (`declared`):
    the WorkingDirectory of a systemd unit, the cwd of a PM2 app, a Passenger app root, the working directory of a
    running Node.js process."""
    _check_declared_file(declared, root, real_root, name, real, APP_FILES, "application root")


def check_pm2_file(declared: Iterable[str], home: str, real_home: str, name: str, real: str) -> None:
    """Raise Refused unless `real` is the file `name` of PM2_FILES directly inside the resolved PM2 home `real_home`,
    and `home` is a PM2 home the host declares (`declared`): the home of a running PM2 daemon, the PM2_HOME of a
    systemd unit, or a `.pm2` directory of a home directory."""
    _check_declared_file(declared, home, real_home, name, real, PM2_FILES, "PM2 home")


def _check_declared_file(declared: Iterable[str], directory: str, real_directory: str, name: str, real: str,
                         names: tuple[str, ...], what: str) -> None:
    if directory not in declared:
        article = "an" if what[0] in "aeiou" else "a"
        raise Refused(f"{directory!r} is not {article} {what} declared on this host")
    if name not in names or real != posixpath.join(real_directory, name) or is_secret_file(real):
        raise Refused(f"{name!r} of {directory!r} resolves to {real!r}: only {', '.join(names)} directly inside "
                      f"the {what} are read")


def check_journal_unit(units: Iterable[str], unit: str) -> None:
    """Raise Refused unless `unit` is a systemd service name, and that service, or the template it is an instance
    of (app@1.service of app@.service), is one of `units`: the services that start Node.js on this host."""
    if not UNIT_NAME.fullmatch(unit):
        raise Refused(f"{unit!r} is not a systemd service name such as app.service")
    if unit.endswith("@.service"):
        raise Refused(f"{unit!r} is a template, which logs nothing itself: name one of its instances, "
                      f"{unit[:-len('@.service')]}@<instance>.service")
    if unit not in units and unit_template(unit) not in units:
        raise Refused(f"{unit!r} is not a systemd service that starts Node.js on this host; call node_apps")


def unit_template(unit: str) -> str:
    """The template a service is an instance of (app@.service for app@1.service), or the service itself."""
    return re.sub(r"@[^@]*\.service\Z", "@.service", unit)
