"""Which hosts this repository may reach, and what runs on one of them."""
from __future__ import annotations

from servergate import policy
from servergate.script import Script
from servergate.tools.registry import Context, tool

# Hosting panels, by a directory each one installs. A panel moves the configuration of the sites, often outside the
# paths the tools read; the overview says so.
PANELS = ("plesk:/usr/local/psa cpanel:/usr/local/cpanel directadmin:/usr/local/directadmin "
          "ispconfig:/usr/local/ispconfig hestia:/usr/local/hestia vesta:/usr/local/vesta "
          "cyberpanel:/usr/local/CyberCP aapanel:/www/server/panel webmin:/etc/webmin runcloud:/etc/nginx-rc "
          "serverpilot:/etc/nginx-sp cloudpanel:/home/clp forge:/home/forge ploi:/home/ploi")

# Braces of shell parameter expansions are doubled: the template goes through str.format (script.py).
OVERVIEW = Script("""\
echo "os: $(sed -n 's/^PRETTY_NAME=//p' /etc/os-release 2>/dev/null | tr -d '"')"
echo "hostname: $(uname -n)"
echo "kernel: $(uname -r)"
echo "uptime: $(uptime 2>/dev/null | sed 's/^ *//')"
echo "cpus: $(nproc 2>/dev/null)"
echo "memory: $(sed -n 's/^MemTotal: *//p' /proc/meminfo 2>/dev/null)"
echo "time: $(date '+%Y-%m-%d %H:%M:%S %Z (UTC%z)')"
tz=$(cat /etc/timezone 2>/dev/null)
[ -n "$tz" ] || tz=$(readlink /etc/localtime 2>/dev/null | sed 's|^.*zoneinfo/||')
echo "timezone: ${{tz:-unknown}}"
echo "login user: $(id -un)"
for p in """ + PANELS + """; do
  d=${{p#*:}}; [ -e "$d" ] && echo "panel: ${{p%%:*}} ($d exists): site configuration may live outside the paths read"
done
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
    """Start here. OS, hostname, uptime and load, CPUs, memory, server time and timezone (to read log
    timestamps), login user, a hosting panel when one is installed, web servers and PHP versions found on the
    host, and where their configuration lives. Then call `sites`."""
    return ctx.ssh.text(host, OVERVIEW.render())
