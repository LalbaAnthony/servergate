"""PHP: the command-line binary, and the ini files each SAPI runs with."""
from __future__ import annotations

from typing import Literal

from servergate.output import keep
from servergate.script import Script
from servergate.tools.active_lines import active_lines
from servergate.tools.registry import Context, tool

PhpCliQuery = Literal["version", "modules", "ini_files", "info"]
Sapi = Literal["fpm", "apache", "cli"]

PHP_CLI = {"version": Script("php -v"), "modules": Script("php -m"), "ini_files": Script("php --ini"),
           "info": Script("php -i")}

PHP_INI_FILES = {
    "cli": "/etc/php/*/cli/php.ini /etc/php/*/cli/conf.d/*.ini /etc/php.ini /etc/php.d/*.ini",
    "apache": "/etc/php/*/apache2/php.ini /etc/php/*/apache2/conf.d/*.ini /etc/php.ini /etc/php.d/*.ini",
    "fpm": ("/etc/php/*/fpm/php.ini /etc/php/*/fpm/conf.d/*.ini /etc/php/*/fpm/php-fpm.conf "
            "/etc/php/*/fpm/pool.d/*.conf /etc/php.ini /etc/php.d/*.ini /etc/php-fpm.conf /etc/php-fpm.d/*.conf"),
}
PHP_INI = {sapi: Script(active_lines(files, f"no readable PHP {sapi} ini file on this host"))
           for sapi, files in PHP_INI_FILES.items()}
# The files of the SAPIs a website runs under, without repeats: what tools/sites.py reads.
PHP_SITE_FILES = " ".join(dict.fromkeys(f"{PHP_INI_FILES['fpm']} {PHP_INI_FILES['apache']}".split()))


@tool
def php_cli(ctx: Context, host: str, what: PhpCliQuery, grep: str = "") -> str:
    """Command-line PHP only: php -v | -m | --ini | -i. `grep` keeps the lines that contain it.

    The website does NOT use these settings. For the values the site runs with, call php_ini with
    sapi "fpm" or "apache".
    """
    return keep(ctx.ssh.text(host, PHP_CLI[what].render()), grep)


@tool
def php_ini(ctx: Context, host: str, sapi: Sapi, grep: str = "") -> str:
    """Active directives of the PHP ini files of one SAPI, as file:line:directive. Includes conf.d and,
    for fpm, the pool files (php_admin_value overrides). `grep` keeps the lines that contain it,
    for example grep="memory_limit". The last matching line of the last file wins."""
    return keep(ctx.ssh.text(host, PHP_INI[sapi].render()), grep)
