"""Which hosts this repository may reach, and what runs on one of them."""
from __future__ import annotations

from servergate import policy
from servergate.script import Script
from servergate.tools.registry import Context, tool

OVERVIEW = Script("""\
echo "os: $(sed -n 's/^PRETTY_NAME=//p' /etc/os-release 2>/dev/null | tr -d '"')"
echo "kernel: $(uname -r)"
echo "login user: $(id -un)"
for d in /etc/nginx /etc/apache2 /etc/httpd; do [ -d "$d" ] && echo "web server config dir: $d"; done
for d in /etc/php/*/cli/ /etc/php/*/fpm/ /etc/php/*/apache2/ /etc/php/*/cgi/; do [ -d "$d" ] && echo "php ini dir: $d"; done
[ -f /etc/php.ini ] && echo "php ini file: /etc/php.ini"
if command -v php >/dev/null 2>&1; then echo "php cli: $(php -v 2>/dev/null | head -n 1)"; else echo "php cli: not found"; fi
if command -v wp >/dev/null 2>&1; then echo "wp-cli: found"; else echo "wp-cli: not found"; fi
true""")


@tool
def list_hosts(ctx: Context) -> list[str]:
    """Host aliases this server may reach. Every other tool takes one of them as `host`."""
    return policy.usable_hosts(ctx.config, ctx.ssh.inventory)


@tool
def host_overview(ctx: Context, host: str) -> str:
    """Start here. OS, login user, web servers and PHP versions found on the host, and where their
    configuration lives."""
    return ctx.ssh.text(host, OVERVIEW.render())
