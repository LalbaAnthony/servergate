"""The host system: basic facts, the packages of the web stack and what a restart or a reboot would change, and the
scheduled tasks (cron and systemd timers) with the website each one works for.

`packages` and `scheduled_tasks` read files outside the readable roots by fixed scripts: the dpkg or rpm database
through their query commands, /var/run/reboot-required, /etc/crontab, /etc/cron.d, the run-parts directories, the
timer units and the services they start. The agent names none of these paths. rpm runs only for a login user other
than root: run by root, it may write the environment of its database.
"""
from __future__ import annotations

from typing import Literal

from servergate import ospackages, schedule
from servergate.output import clip
from servergate.script import Script
from servergate.tools.declared import PROCESS_LIST, web_configuration_if_readable
from servergate.tools.registry import Context, tool

SystemFact = Literal["os", "disk", "inodes", "memory", "crontab", "listening_ports", "processes"]

SYSTEM = {
    "os": Script("cat /etc/os-release; uname -r"),
    "disk": Script("df -h"),
    "inodes": Script("df -i"),
    "memory": Script("free -m"),
    "crontab": Script("crontab -l 2>&1"),
    "listening_ports": Script("ss -tln 2>/dev/null || netstat -tln"),
    "processes": Script("ps -eo user,pid,pcpu,pmem,args --sort=-pmem | head -n 31"),
}

# The packages of the web stack, as dpkg-query and rpm take name patterns. Constants: never a value from the agent.
DPKG_NAMES = ("php*", "libapache2-mod-php*", "plesk-php*", "ea-php*", "nginx*", "libnginx-mod-*", "apache2",
              "apache2-bin", "mariadb-server*", "mysql-server*", "percona-server-server*", "redis-server", "redis",
              "nodejs", "openssl", "libssl*", "linux-image-*")
RPM_NAMES = ("php*", "plesk-php*", "ea-php*", "nginx*", "httpd", "httpd-core", "mod_ssl", "mod_http2",
             "mariadb-server*", "mysql-server*", "mysql-community-server*", "percona-server-server*", "redis*",
             "nodejs*", "openssl", "openssl-libs", "kernel", "kernel-core")
# When dpkg last unpacked each of them: the last write of its file list.
DPKG_LISTS = " ".join(f"/var/lib/dpkg/info/{name.rstrip('*')}*.list" for name in DPKG_NAMES)
# The server's clock, the running kernel and those in /boot; the packages with dpkg-query, or with rpm for a login
# user other than root; Debian's and Ubuntu's reboot flag and update count; every process, for the services started
# before an upgrade. dpkg-query takes no lock; rpm run by root may write /var/lib/rpm/__db.*.
PACKAGES = Script(
    "date '+%s %z'; echo '@@ kernel'; uname -r; echo '@@ boot'; ls -1 /boot 2>/dev/null; "
    "if command -v dpkg-query >/dev/null 2>&1; then echo '@@ dpkg'; "
    "dpkg-query -W -f='${{db:Status-Abbrev}}|${{Package}}|${{Version}}\\n' "
    + " ".join(f"'{name}'" for name in DPKG_NAMES) + " 2>/dev/null; "
    "echo '@@ installed'; stat -c '%Y %n' -- " + DPKG_LISTS + " 2>/dev/null; "
    "elif command -v rpm >/dev/null 2>&1; then "
    "if [ \"$(id -u)\" = 0 ]; then echo '@@ rpm-root'; else echo '@@ rpm'; "
    "rpm -qa --qf '%{{NAME}}|%{{VERSION}}-%{{RELEASE}}|%{{INSTALLTIME}}\\n' "
    + " ".join(f"'{name}'" for name in RPM_NAMES) + " 2>/dev/null; fi; fi; "
    "echo '@@ reboot'; if [ -e /var/run/reboot-required ]; then "
    "echo \"required $(stat -c %Y -- /var/run/reboot-required 2>/dev/null)\"; "
    "cat /var/run/reboot-required.pkgs 2>/dev/null; fi; "
    "echo '@@ updates'; cat /var/lib/update-notifier/updates-available 2>/dev/null; "
    + PROCESS_LIST + "true")

# Scheduled tasks: the active lines of /etc/crontab and of each file of /etc/cron.d (with its mode, owner and whether
# it ends with a line break, which cron needs), the login user's crontab, the scripts of the run-parts directories,
# the systemd timers (the first of a name winning, in systemd's order) with the lines of the service each one starts
# that say what runs and as whom, the enabled timers, the stamps of the persistent ones, then the CMD lines of the
# journal of cron over the last 24 hours.
CRON_LINES = "grep -H -n -v -E '^[[:space:]]*(#|$)' -- "
SYSTEM_UNIT_DIRS = "/etc/systemd/system /run/systemd/system /lib/systemd/system /usr/lib/systemd/system"
TIMER_FILES = ("/etc/systemd/system/*.timer /run/systemd/system/*.timer /lib/systemd/system/*.timer "
               "/usr/lib/systemd/system/*.timer /etc/systemd/user/*.timer \"$HOME\"/.config/systemd/user/*.timer "
               "/home/*/.config/systemd/user/*.timer")
SERVICE_LINES = "grep -H -n -E '^[[:space:]]*(\\[|ExecStart|User|Group|WorkingDirectory)' -- "
SCHEDULE = Script(
    "date '+%s %z'; echo '@@ login'; id -un; echo '@@ layout'; [ -f /etc/debian_version ] && echo debian; "
    "echo '@@ crontab'; if [ -r /etc/crontab ]; then " + CRON_LINES + "/etc/crontab; "
    "elif [ -e /etc/crontab ]; then echo 'unreadable /etc/crontab'; fi; "
    "echo '@@ crond'; for f in /etc/cron.d/*; do [ -f \"$f\" ] || continue; "
    "if [ ! -r \"$f\" ]; then echo \"unreadable $f\"; continue; fi; "
    "e=1; [ -n \"$(tail -c 1 -- \"$f\")\" ] && e=0; "
    "echo \"file $(stat -c '%a|%U' -- \"$f\")|$e|$f\"; " + CRON_LINES + "\"$f\"; done; "
    "echo '@@ user'; crontab -l 2>&1 | grep -v -E '^[[:space:]]*(#|$)'; "
    "echo '@@ periodic'; for d in /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do "
    "[ -d \"$d\" ] || continue; for f in \"$d\"/*; do [ -e \"$f\" ] || continue; x=-; [ -x \"$f\" ] && x=x; "
    "echo \"$d|$x|${{f##*/}}\"; done; done; "
    "echo '@@ timers'; s=' '; for f in " + TIMER_FILES + "; do [ -e \"$f\" ] || [ -L \"$f\" ] || continue; "
    "case \"$f\" in */systemd/user/*) k=$f;; *) k=${{f##*/}};; esac; "
    "case \"$s\" in *\" $k \"*) continue;; esac; s=\"$s$k \"; "
    "if [ \"$(readlink -f -- \"$f\")\" = /dev/null ]; then echo \"masked $f\"; continue; fi; "
    "if [ ! -r \"$f\" ]; then echo \"unreadable $f\"; continue; fi; "
    "grep -H -n -v -E '^[[:space:]]*(;|#|$)' -- \"$f\"; "
    "u=$(sed -n 's/^[[:space:]]*Unit[[:space:]]*=[[:space:]]*//p' \"$f\" | tail -n 1); n=${{f##*/}}; "
    "[ -n \"$u\" ] || u=${{n%.timer}}.service; "
    "case \"$f\" in */systemd/user/*) set -- \"${{f%/*}}\";; *) set -- " + SYSTEM_UNIT_DIRS + ";; esac; "
    "for d in \"$@\"; do "
    "if [ -f \"$d/$u\" ] && [ -r \"$d/$u\" ]; then " + SERVICE_LINES + "\"$d/$u\"; break; fi; done; done; "
    "echo '@@ enabled'; for l in /etc/systemd/system/*.wants/*.timer /lib/systemd/system/*.wants/*.timer "
    "/usr/lib/systemd/system/*.wants/*.timer; do [ -e \"$l\" ] && echo \"${{l##*/}}\"; done; "
    "echo '@@ stamps'; for f in /var/lib/systemd/timers/stamp-*.timer; do [ -e \"$f\" ] && "
    "stat -c '%Y %n' -- \"$f\"; done; "
    "echo '@@ runs'; if command -v journalctl >/dev/null 2>&1; then journalctl --no-pager --output=short-iso "
    f"--unit=cron.service --unit=crond.service --since='{schedule.RUN_MINUTES} min ago' 2>&1 | "
    "grep -E 'CMD \\(|not seeing messages|insufficient permissions|No journal files' | tail -n 5000; "
    "else echo 'journalctl not found'; fi; true")


@tool
def system(ctx: Context, host: str, what: SystemFact) -> str:
    """Basic system facts: OS release, disk usage, inode usage (a file system out of inodes refuses every new
    file, sessions, cache and uploads, while `disk` still shows free space), memory, the login user's crontab,
    listening TCP ports, or the 30 processes using the most memory."""
    return ctx.ssh.text(host, SYSTEM[what].render())


@tool
def packages(ctx: Context, host: str) -> str:
    """Which patch level runs, and whether a restart or a reboot is pending: the versions of the PHP, nginx, Apache,
    MariaDB or MySQL, Redis, Node.js and OpenSSL packages (dpkg or rpm), grouped by PHP version, with packages left
    at different versions; the running kernel against the newest one installed; Debian's and Ubuntu's
    reboot-required flag and the packages behind it; the services (PHP-FPM, nginx, Apache, MariaDB, Redis) started
    before an upgrade of their packages or of OpenSSL, which still run the old code. rpm is not run for a root
    login."""
    found = ospackages.parse(ctx.ssh.read(host, PACKAGES.render()))
    if found is None:
        return clip(ctx.ssh.text(host, PACKAGES.render()))
    return clip(ospackages.describe(found))


@tool
def scheduled_tasks(ctx: Context, host: str) -> str:
    """Which scheduled tasks run, for which website, and whether they ran: the lines of /etc/crontab, /etc/cron.d
    and the login user's crontab, each with the site whose URL, docroot or project directory it names (WordPress
    wp-cron.php or WP-CLI cron, Laravel schedule:run, Symfony bin/console) and its runs over the last 24 hours from
    the journal of cron; cron files cron ignores (name, owner, mode, a last line without a line break); the scripts
    of /etc/cron.hourly to monthly and those run-parts skips; the systemd timers with their schedule, the service
    and command each one starts, whether it is enabled, its last trigger. The crontabs of other users are root's
    only and are not read."""
    configuration = web_configuration_if_readable(ctx, host)
    text = ctx.ssh.read(host, SCHEDULE.render())
    found = schedule.parse(text, configuration)
    if found is None:
        return clip(text)
    return clip(schedule.describe(found, configuration))
