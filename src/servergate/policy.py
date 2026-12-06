"""What servergate refuses. Every rule that decides whether a host, a path or a docroot may be used lives here:
the readable roots, the log files the configuration declares outside them, and the per-directory PHP settings files
that php_effective reads in a docroot.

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
    or it is a log file that the web server or PHP configuration declares. `declared` holds (log path as the
    configuration writes it, its directory resolved on the host)."""
    if is_secret_file(real):
        raise Refused(f"{asked!r} is a secrets file by name; it is never read")
    if not path_readable(config, real) and not any(is_declared_log(log, directory, real) for log, directory in declared):
        allowed = ", ".join(readable_roots(config) + DEFAULT_FILES)
        raise Refused(f"{asked!r} is outside the readable roots ({allowed}) and is not a log file that the web "
                      "server or PHP configuration declares")


# -- declared log files --------------------------------------------------------------------------------------

# What logrotate appends to a log file name: name.1, name.2.gz, name.gz, name-20261205, name-2026120512.gz.
LOG_ROTATION = r"(?:\.\d+|-\d{8}(?:\d{2})?)?(?:\.gz)?"


def is_rotation(declared_name: str, name: str) -> bool:
    """`name` is the file name `declared_name` or the name of one of its rotations."""
    return re.fullmatch(re.escape(declared_name) + LOG_ROTATION, name) is not None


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
