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
m=''; case $(cat /sys/fs/selinux/enforce 2>/dev/null) in 1) m='SELinux enforcing';; 0) m='SELinux permissive';; esac
[ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" = Y ] && m="${{m:+$m, }}AppArmor enabled"
if [ -n "$m" ]; then echo "security modules: $m: they can deny access that the Unix permissions allow; their \
denials (the audit log, aa-status) are root's only"; else echo "security modules: no SELinux or AppArmor enabled"; fi
for p in """ + PANELS + """; do
  d=${{p#*:}}; [ -e "$d" ] && echo "panel: ${{p%%:*}} ($d exists): site configuration may live outside the paths read"
done
for d in /etc/nginx /etc/apache2 /etc/httpd; do [ -d "$d" ] && echo "web server config dir: $d"; done
for d in /etc/php/*/cli/ /etc/php/*/fpm/ /etc/php/*/apache2/ /etc/php/*/cgi/; do [ -d "$d" ] && echo "php ini dir: $d"; done
[ -f /etc/php.ini ] && echo "php ini file: /etc/php.ini"
if command -v php >/dev/null 2>&1; then echo "php cli: $(php -v 2>/dev/null | head -n 1)"; else echo "php cli: not found"; fi
if command -v wp >/dev/null 2>&1; then echo "wp-cli: found"; else echo "wp-cli: not found"; fi
b=$(command -v node 2>/dev/null)
if [ -n "$b" ] && r=$(readlink -f -- "$b"); then
  ok=1; for x in "$r" "${{r%/*}}"; do u=$(stat -c %u -- "$x" 2>/dev/null); [ "$u" = 0 ] || [ "$u" = "$(id -u)" ] || ok=0; done
  v="version not read: the binary belongs to another user"; [ "$ok" = 1 ] && v=$(NODE_OPTIONS= "$r" -v 2>/dev/null)
  echo "node: $v ($b)"
else echo "node: not on the login PATH (node_runtime looks in the usual places)"; fi
n=$(ps -eo args= 2>/dev/null | grep -c '^PM2 v.*God Daemon'); [ "$n" -gt 0 ] && echo "pm2 daemons running: $n"
command -v passenger-config >/dev/null 2>&1 && echo "passenger: found"
true""")


@tool
def list_hosts(ctx: Context) -> list[str]:
    """Host aliases this server may reach. Every other tool takes one of them as `host`."""
    return policy.usable_hosts(ctx.config, ctx.ssh.inventory)


@tool
def host_overview(ctx: Context, host: str) -> str:
    """Start here. OS, hostname, uptime and load, CPUs, memory, server time and timezone (to read log
    timestamps), login user, SELinux or AppArmor when enabled, a hosting panel when one is installed, web servers,
    PHP versions, the node of the login PATH, running PM2 daemons and Passenger found on the host, and where their
    configuration lives. Then call
    `sites` for the websites, `node_apps` for the Node.js applications."""
    return ctx.ssh.text(host, OVERVIEW.render())
