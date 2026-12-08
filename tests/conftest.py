"""Offline test support. No test opens a network connection.

Every test runs with an empty home directory (no ~/.ssh/config) and fails if it starts a real ssh, scp, sftp or
rsync. The `host` fixture adds the aliases of ALIASES to that home and answers every `ssh` with FakeHost; the tools
receive it as their runner, and the command line reaches it through `subprocess.run`. Its clock reads
2026-12-05 10:00:00 +0100 (SERVER_CLOCK). It recognises ssh.RESOLVE_ALL and tools.declared.READ_FILES by their
template and answers them from `links`, `missing` and `files`, and it fails every script that holds a part listed in
`failing`.

`site_configuration` and `apache_configuration` are what tools.declared.CONFIGURATION prints on a small nginx and
PHP-FPM host, and on an Apache host with the PHP module. `node_host` plays a Node.js host (NODE_DISCOVERY,
NODE_CONFIGURATION, NODE_FILES).
"""
from __future__ import annotations

import posixpath
import re
import shlex
import string
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import PurePath

import pytest

from servergate import systemd
from servergate.config import Config
from servergate.inventory import Inventory
from servergate.script import Script
from servergate.ssh import PREAMBLE, RESOLVE_ALL, SSH
from servergate.tools import Context, registered
from servergate.tools.declared import CONFIGURATION, READ_FILES
from servergate.tools.node import DISCOVERY

ALIASES = ["acme-preprod", "acme-prod", "acme-root", "other-prod"]
NETWORK_CLIENTS = {"ssh", "scp", "sftp", "rsync"}
# What `date '+%s %z'` prints on the fake host: 2026-12-05 10:00:00, UTC+01:00.
CLOCK_SCRIPT = "date '+%s %z'; "
SERVER_CLOCK = f"{int(datetime(2026, 12, 5, 10, tzinfo=timezone(timedelta(hours=1))).timestamp())} +0100"
# Every file that tools.declared.READ_FILES reads was last written at FILE_MTIME, 2026-12-04 18:00:00 UTC.
FILE_MTIME = int(datetime(2026, 12, 4, 18, tzinfo=timezone.utc).timestamp())
# A value as Script.render() writes it: a word shlex.quote leaves as is, or a single-quoted one.
QUOTED = r"""(?:[\w@%+=:,./-]+|'[^']*'(?:"'"'[^']*')*)"""


def rendered(script: Script) -> re.Pattern[str]:
    """Every text that `script` renders to, each placeholder captured as the quoted value it was given."""
    parts = [re.escape(literal) + (f"(?P<{name}>{QUOTED})" if name else "")
             for literal, name, _, _ in string.Formatter().parse(script.template)]
    return re.compile("".join(parts))


def value(quoted: str) -> str:
    """The value that Script.render() quoted."""
    return shlex.split(quoted)[0]


# The two scripts that send a list of paths, one per line, and print each answer after a marker line.
RESOLVE_ALL_TEXT = rendered(RESOLVE_ALL)
READ_FILES_TEXT = rendered(READ_FILES)


class Toolbox:
    """Every registered tool, enabled or not, bound to one context and called as the MCP server calls it."""

    def __init__(self, context: Context) -> None:
        self.config = context.config
        self.ssh = context.ssh
        for spec in registered():
            setattr(self, spec.name, spec.bind(context))


class FakeHost:
    """Answers `ssh -G` locally and plays a very small Linux host for the scripts sent over 'ssh'."""

    def __init__(self) -> None:
        self.users = {"acme-prod": "deploy", "acme-preprod": "deploy", "acme-root": "root", "other-prod": "deploy"}
        self.links: dict[str, str] = {}          # path -> where a symlink really points
        self.files: dict[str, str] = {}          # resolved path -> content
        self.scripts: dict[str, tuple[int, str]] = {}   # exact script -> (exit code, output)
        self.failing: dict[str, tuple[int, str]] = {}   # part of a script -> (exit code, output) of every script with it
        self.missing: set[str] = set()           # paths `readlink -f` cannot resolve
        self.calls: list[str] = []               # scripts that reached the host
        self.argv: list[list[str]] = []          # every ssh command line
        self.env: list[dict] = []

    def run(self, argv, **kwargs):
        self.argv.append(argv)
        self.env.append(kwargs.get("env") or {})
        if argv[1] == "-G":
            user = self.users.get(argv[-1])
            if user is None:
                return subprocess.CompletedProcess(argv, 255, stdout="", stderr="no such host")
            return subprocess.CompletedProcess(argv, 0, stdout=f"user {user}\nhostname 203.0.113.10\n", stderr="")
        wrapper = shlex.split(argv[-1])
        assert wrapper[:2] == ["sh", "-c"] and wrapper[2].startswith(PREAMBLE)
        script = wrapper[2][len(PREAMBLE):]
        self.calls.append(script)
        rc, out = self.answer(script)
        return subprocess.CompletedProcess(argv, rc, stdout=out, stderr="")

    def answer(self, script: str) -> tuple[int, str]:
        if script in self.scripts:
            return self.scripts[script]
        failed = next((answer for part, answer in self.failing.items() if part in script), None)
        if failed is not None:
            return failed
        for batch, reads in ((RESOLVE_ALL_TEXT, False), (READ_FILES_TEXT, True)):
            match = batch.fullmatch(script)
            if match:
                return self.batch(value(match["paths"]).split("\n"), value(match["marker"]), reads)
        if script.startswith(CLOCK_SCRIPT):
            rc, out = self.answer(script[len(CLOCK_SCRIPT):])
            return rc, f"{SERVER_CLOCK}\n{out}"
        if script.startswith("gzip -t -- "):
            check, _, rest = script.partition(" || exit 1; ")
            path = shlex.split(check)[-1]
            return self.answer(rest) if path in self.files else (1, f"gzip: {path}: not in gzip format")
        try:
            words = shlex.split(script)
        except ValueError:   # multi-line scripts such as OVERVIEW: only answered through `scripts`
            return 127, "command not found"
        if words[:3] == ["readlink", "-f", "--"]:
            path = words[3]
            if path in self.missing:
                return 1, ""
            return 0, self.links.get(path, posixpath.normpath(path)) + "\n"
        if words[0] in ("tail", "grep", "gzip"):
            return self.pipeline(words)
        if words[0] == "ls":
            return 0, "total 0\n-rw-r--r-- 1 root root 0 error.log\n"
        return 127, "command not found"

    def pipeline(self, words: list[str]) -> tuple[int, str]:
        """tail, head, grep -e and gzip -dc, piped, over `files`; `|| echo 'no match'` after a grep."""
        words = words[:words.index("||")] if "||" in words else words
        stages: list[list[str]] = [[]]
        for word in words:
            if word == "|":
                stages.append([])
            else:
                stages[-1].append(word)
        lines: list[str] | None = None
        for stage in stages:
            if "--" in stage:
                content = self.files.get(stage[stage.index("--") + 1])
                if content is None:
                    return 1, "No such file"
                lines = content.splitlines()
            if stage[0] == "tail" and stage[2].startswith("+"):
                lines = lines[int(stage[2]) - 1:]
            elif stage[0] == "tail":
                lines = lines[-int(stage[2]):]
            elif stage[0] == "head":
                lines = lines[:int(stage[2])]
            elif stage[0] == "grep":
                needle = stage[stage.index("-e") + 1].lower()
                lines = [f"{n}:{line}" for n, line in enumerate(lines, 1) if needle in line.lower()]
                if not lines:
                    return 0, "no match"
        return 0, "".join(line + "\n" for line in lines)

    def batch(self, paths: list[str], marker: str, reads: bool) -> tuple[int, str]:
        """ssh.RESOLVE_ALL, or tools.declared.READ_FILES when `reads`: each answer after a line that starts with the
        marker the script carries."""
        out: list[str] = []
        for path in paths:
            if not reads:
                out.append(f"{marker} {path}\n")
                if path not in self.missing:
                    out.append(self.links.get(path, posixpath.normpath(path)) + "\n")
                continue
            content = self.files.get(path)
            out.append(f"{marker} {FILE_MTIME if content is not None else ''} {path}\n")
            if content is None:
                continue
            if path.endswith("/.htaccess"):
                out += [f"{number}:{line}\n" for number, line in enumerate(content.splitlines(), 1)
                        if line.strip().lower().startswith("passenger")]
            else:
                out.append(content[:262144] + "\n")
        return 0, "".join(out)

    def commands(self) -> list[str]:
        return [script.split()[0] for script in self.calls]


@pytest.fixture(autouse=True)
def home(monkeypatch, tmp_path_factory):
    """An empty home directory, and no real network client, for every test."""
    directory = tmp_path_factory.mktemp("home")
    monkeypatch.setenv("HOME", str(directory))          # Path.home() on POSIX
    monkeypatch.setenv("USERPROFILE", str(directory))   # Path.home() on Windows
    real_run = subprocess.run

    def guarded_run(argv, *args, **kwargs):
        program = PurePath(str(argv[0])).name.lower().removesuffix(".exe") if argv else ""
        if program in NETWORK_CLIENTS:
            raise AssertionError(f"a test tried to start a real {program!r}: {argv}")
        return real_run(argv, *args, **kwargs)

    monkeypatch.setattr(subprocess, "run", guarded_run)
    return directory


@pytest.fixture
def host(monkeypatch, home):
    fake = FakeHost()
    (home / ".ssh").mkdir()
    (home / ".ssh" / "config").write_text("".join(f"Host {alias}\n  HostName 203.0.113.10\n" for alias in ALIASES))
    monkeypatch.setattr(subprocess, "run", fake.run)   # for code that builds its own Inventory (the CLI)
    monkeypatch.delenv("SSH_ASKPASS", raising=False)
    return fake


@pytest.fixture
def make_tools(host, home, tmp_path):
    def build(**overrides) -> Toolbox:
        settings = {"host_patterns": ("acme-*",), "audit_path": tmp_path / "audit.jsonl", **overrides}
        config = Config(**settings)
        return Toolbox(Context(config, SSH(config, Inventory(home, run=host.run), run=host.run)))
    return build


@pytest.fixture
def tools(make_tools):
    return make_tools()


# nginx in front of PHP-FPM 8.3: acme.example on its own pool, a redirect server, a site behind an upstream on a
# TCP port, a site whose FastCGI server is another machine, and a pool that no site uses. No Apache.
SITE_CONFIGURATION = r"""@@ nginx
/etc/nginx/nginx.conf:1:user www-data;
/etc/nginx/nginx.conf:3:http {
/etc/nginx/nginx.conf:4:    upstream legacy_php { server 127.0.0.1:9000; }
/etc/nginx/nginx.conf:5:    include /etc/nginx/sites-enabled/*;
/etc/nginx/nginx.conf:6:}
/etc/nginx/sites-enabled/acme:1:server {
/etc/nginx/sites-enabled/acme:2:    listen 443 ssl http2;
/etc/nginx/sites-enabled/acme:3:    server_name acme.example www.acme.example;
/etc/nginx/sites-enabled/acme:4:    root /var/www/acme/current/public;  # deployed by CI
/etc/nginx/sites-enabled/acme:5:    ssl_certificate /etc/letsencrypt/live/acme.example/fullchain.pem;
/etc/nginx/sites-enabled/acme:6:    ssl_certificate_key /etc/letsencrypt/live/acme.example/privkey.pem;
/etc/nginx/sites-enabled/acme:7:    access_log /var/log/nginx/acme.access.log combined;
/etc/nginx/sites-enabled/acme:8:    error_log /var/log/nginx/acme.error.log;
/etc/nginx/sites-enabled/acme:9:    location ~ \.php$ {
/etc/nginx/sites-enabled/acme:10:        include snippets/fastcgi-php.conf;
/etc/nginx/sites-enabled/acme:11:        fastcgi_pass unix:/var/run/php/php8.3-fpm-acme.sock;
/etc/nginx/sites-enabled/acme:12:        fastcgi_param PHP_VALUE "upload_max_filesize=64M\npost_max_size=64M";
/etc/nginx/sites-enabled/acme:13:    }
/etc/nginx/sites-enabled/acme:14:}
/etc/nginx/sites-enabled/acme:16:server {
/etc/nginx/sites-enabled/acme:17:    listen 80;
/etc/nginx/sites-enabled/acme:18:    server_name acme.example .acme.example;
/etc/nginx/sites-enabled/acme:19:    return 301 https://$host$request_uri;
/etc/nginx/sites-enabled/acme:20:}
/etc/nginx/sites-enabled/legacy:1:server {
/etc/nginx/sites-enabled/legacy:2:    server_name legacy.acme.example;
/etc/nginx/sites-enabled/legacy:3:    location / { root /var/www/legacy; }
/etc/nginx/sites-enabled/legacy:4:    location ~ \.php$ { fastcgi_pass legacy_php; }
/etc/nginx/sites-enabled/legacy:5:}
/etc/nginx/sites-enabled/remote:1:server {
/etc/nginx/sites-enabled/remote:2:    server_name remote.acme.example;
/etc/nginx/sites-enabled/remote:3:    root /var/www/remote;
/etc/nginx/sites-enabled/remote:4:    location ~ \.php$ { fastcgi_pass 203.0.113.20:9000; }
/etc/nginx/sites-enabled/remote:5:}
@@ apache
NOT FOUND: no readable Apache configuration under /etc/apache2 or /etc/httpd on this host
@@ php
/etc/php/8.2/fpm/php.ini:409:memory_limit = 64M
/etc/php/8.3/fpm/php.ini:409:memory_limit = 128M
/etc/php/8.3/fpm/php.ini:500:upload_max_filesize = 2M
/etc/php/8.3/fpm/php.ini:700:date.timezone = "Europe/Paris" ; set by ops
/etc/php/8.3/fpm/conf.d/10-opcache.ini:1:zend_extension=opcache.so
/etc/php/8.3/fpm/conf.d/20-mysqli.ini:2:extension=mysqli.so
/etc/php/8.3/fpm/php-fpm.conf:1:[global]
/etc/php/8.3/fpm/php-fpm.conf:2:error_log = /var/log/php8.3-fpm.log
/etc/php/8.3/fpm/pool.d/acme.conf:1:[acme]
/etc/php/8.3/fpm/pool.d/acme.conf:2:user = acme
/etc/php/8.3/fpm/pool.d/acme.conf:3:listen = /run/php/php8.3-fpm-$pool.sock
/etc/php/8.3/fpm/pool.d/acme.conf:4:pm = dynamic
/etc/php/8.3/fpm/pool.d/acme.conf:5:pm.max_children = 10
/etc/php/8.3/fpm/pool.d/acme.conf:6:php_admin_value[memory_limit] = 512M
/etc/php/8.3/fpm/pool.d/acme.conf:7:php_value[memory_limit] = 256M
/etc/php/8.3/fpm/pool.d/acme.conf:8:php_admin_value[error_log] = /var/log/php/$pool.error.log
/etc/php/8.3/fpm/pool.d/legacy.conf:1:[legacy]
/etc/php/8.3/fpm/pool.d/legacy.conf:2:listen = 9000
/etc/php/8.3/fpm/pool.d/www.conf:1:[www]
/etc/php/8.3/fpm/pool.d/www.conf:2:user = www-data
/etc/php/8.3/fpm/pool.d/www.conf:3:listen = /run/php/php8.3-fpm.sock
"""


@pytest.fixture
def site_configuration() -> str:
    return SITE_CONFIGURATION


# Apache with the PHP 8.2 module enabled, and Debian's PHP-FPM conf, which <IfModule !mod_php8.c> then disables.
APACHE_CONFIGURATION = r"""@@ apache
# modules in /etc/apache2/mods-enabled: alias.load php8.2.conf php8.2.load proxy_fcgi.load
/etc/apache2/conf-enabled/php8.3-fpm.conf:2:<IfModule !mod_php8.c>
/etc/apache2/conf-enabled/php8.3-fpm.conf:3:<IfModule proxy_fcgi_module>
/etc/apache2/conf-enabled/php8.3-fpm.conf:8:    <FilesMatch ".+\.ph(?:ar|p|tml)$">
/etc/apache2/conf-enabled/php8.3-fpm.conf:9:        SetHandler "proxy:unix:/run/php/php8.3-fpm.sock|fcgi://localhost"
/etc/apache2/conf-enabled/php8.3-fpm.conf:10:    </FilesMatch>
/etc/apache2/conf-enabled/php8.3-fpm.conf:20:</IfModule>
/etc/apache2/conf-enabled/php8.3-fpm.conf:21:</IfModule>
/etc/apache2/sites-enabled/shop.conf:1:<VirtualHost *:443>
/etc/apache2/sites-enabled/shop.conf:2:    ServerName https://shop.acme.example:443
/etc/apache2/sites-enabled/shop.conf:3:    ServerAlias www.shop.acme.example
/etc/apache2/sites-enabled/shop.conf:4:    DocumentRoot "/var/www/shop"
/etc/apache2/sites-enabled/shop.conf:5:    php_admin_value memory_limit 256M
/etc/apache2/sites-enabled/shop.conf:6:    php_value upload_max_filesize 16M
/etc/apache2/sites-enabled/shop.conf:7:    ErrorLog ${APACHE_LOG_DIR}/shop-error.log
/etc/apache2/sites-enabled/shop.conf:8:    CustomLog ${APACHE_LOG_DIR}/shop-access.log combined
/etc/apache2/sites-enabled/shop.conf:9:    SSLCertificateFile /etc/ssl/certs/shop.crt
/etc/apache2/sites-enabled/shop.conf:10:</VirtualHost>
@@ php
/etc/php/8.2/apache2/php.ini:409:memory_limit = 128M
/etc/php/8.2/apache2/php.ini:500:upload_max_filesize = 2M
/etc/php/8.3/fpm/pool.d/www.conf:1:[www]
/etc/php/8.3/fpm/pool.d/www.conf:3:listen = /run/php/php8.3-fpm.sock
"""


@pytest.fixture
def apache_configuration() -> str:
    return APACHE_CONFIGURATION


# A Node.js host, as tools.node.DISCOVERY prints it for the login user deploy:
# - acme-api.service runs node from nvm in /srv/acme-api, listens on 127.0.0.1:3000 and /run/acme/ws.sock, writes
#   its standard error to a file, and has a drop-in;
# - pm2-deploy.service (`pm2 startup`) starts the PM2 daemon of /home/deploy/.pm2, whose dump.pm2 lists acme-web
#   (127.0.0.1:3001); a second child of the daemon, acme-cron, is not in the dump;
# - `npm start` runs from a login session, through `sh -c`;
# - acme-jobs@.service is a user unit template that runs nothing now;
# - Passenger runs a Node.js app for Apache (CloudLinux: its lines are in the docroot's .htaccess) and one for nginx
#   (Plesk: passenger_* lines);
# - www-data runs a node process of other.service, whose unit file does not name node;
# - something that is not Node.js listens on 127.0.0.1:5000; /home/olduser/.pm2 has no daemon and no dump.
NODE_DISCOVERY = r"""@@ processes
    PID    PPID ELAPSED   RSS USER                             COMMAND
      1       0  864000 12000 root                             /sbin/init
    812       1   86400 81920 deploy                           /home/deploy/.nvm/versions/node/v20.11.1/bin/node server.js
    900       1  172800 61440 deploy                           PM2 v5.3.1: God Daemon (/home/deploy/.pm2)
    901     900  172800 122880 deploy                          node /srv/acme-web/server.js
    950     900    3600 51200 deploy                           node /srv/acme-cron/cron.js
   1200    1100     600 40960 deploy                           npm start
   1201    1200     600  2048 deploy                           sh -c node index.js
   1202    1201     600 46080 deploy                           node index.js
   1500       1   86400 71680 acme                             Passenger NodeApp: /home/acme/nodeapp (production)
   2000       1   86400 92160 www-data                         node /var/www/other/app.js
   3000       1   86400 30720 root                             nginx: master process /usr/sbin/nginx
@@ cgroups
/proc/1/cgroup:0::/init.scope
/proc/812/cgroup:0::/system.slice/acme-api.service
/proc/900/cgroup:0::/system.slice/pm2-deploy.service
/proc/901/cgroup:0::/system.slice/pm2-deploy.service
/proc/950/cgroup:0::/system.slice/pm2-deploy.service
/proc/1200/cgroup:0::/user.slice/user-1000.slice/session-3.scope
/proc/1201/cgroup:0::/user.slice/user-1000.slice/session-3.scope
/proc/1202/cgroup:0::/user.slice/user-1000.slice/session-3.scope
/proc/1500/cgroup:0::/system.slice/apache2.service
/proc/2000/cgroup:0::/system.slice/other.service
@@ links
lrwxrwxrwx 1 deploy deploy 0 Dec  5 09:00 /proc/812/cwd -> /srv/acme-api
lrwxrwxrwx 1 deploy deploy 0 Dec  5 09:00 /proc/812/exe -> /home/deploy/.nvm/versions/node/v20.11.1/bin/node
lrwxrwxrwx 1 deploy deploy 0 Dec  5 09:00 /proc/901/cwd -> /srv/acme-web
lrwxrwxrwx 1 deploy deploy 0 Dec  5 09:00 /proc/950/cwd -> /srv/acme-cron
lrwxrwxrwx 1 deploy deploy 0 Dec  5 09:00 /proc/1200/cwd -> /home/deploy/scratch
lrwxrwxrwx 1 deploy deploy 0 Dec  5 09:00 /proc/1202/cwd -> /home/deploy/scratch
lrwxrwxrwx 1 deploy deploy 0 Dec  5 09:00 /proc/1202/exe -> /usr/bin/node
@@ listening
State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
LISTEN 0      511        127.0.0.1:3000      0.0.0.0:*    users:(("node",pid=812,fd=20))
LISTEN 0      511        127.0.0.1:3001      0.0.0.0:*    users:(("node",pid=901,fd=21))
LISTEN 0      511        127.0.0.1:5000      0.0.0.0:*
LISTEN 0      128          0.0.0.0:22        0.0.0.0:*
Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process
u_str LISTEN 0      511    /run/acme/ws.sock 40123            * 0     users:(("node",pid=812,fd=22))
@@ units
/etc/systemd/system/acme-api.service:1:[Unit]
/etc/systemd/system/acme-api.service:2:Description=Acme API
/etc/systemd/system/acme-api.service:4:[Service]
/etc/systemd/system/acme-api.service:5:User=deploy
/etc/systemd/system/acme-api.service:6:WorkingDirectory=/srv/acme-api
/etc/systemd/system/acme-api.service:7:Environment=NODE_ENV=production PORT=3000
/etc/systemd/system/acme-api.service:8:Environment="DB_PASSWORD=hunter2"
/etc/systemd/system/acme-api.service:9:EnvironmentFile=-/srv/acme-api/.env
/etc/systemd/system/acme-api.service:10:ExecStart=/home/deploy/.nvm/versions/node/v20.11.1/bin/node \
/etc/systemd/system/acme-api.service:11:    server.js
/etc/systemd/system/acme-api.service:12:Restart=always
/etc/systemd/system/acme-api.service:13:StandardError=append:/var/log/acme/api.err.log
/etc/systemd/system/pm2-deploy.service:1:[Service]
/etc/systemd/system/pm2-deploy.service:2:Type=forking
/etc/systemd/system/pm2-deploy.service:3:User=deploy
/etc/systemd/system/pm2-deploy.service:4:Environment=PM2_HOME=/home/deploy/.pm2
/etc/systemd/system/pm2-deploy.service:5:ExecStart=/usr/lib/node_modules/pm2/bin/pm2 resurrect
/home/deploy/.config/systemd/user/acme-jobs@.service:1:[Service]
/home/deploy/.config/systemd/user/acme-jobs@.service:2:ExecStart=/usr/bin/npm run jobs -- %i
/etc/systemd/system/acme-api.service.d/override.conf:1:[Service]
/etc/systemd/system/acme-api.service.d/override.conf:2:Environment=LOG_LEVEL=info
@@ runtimes
user deploy|1000|/home/deploy
path /home/deploy/.nvm/versions/node/v20.11.1/bin/node
runtime /home/deploy/.nvm/versions/node/v20.11.1/bin/node|/home/deploy/.nvm/versions/node/v20.11.1/bin/node|deploy|v20.11.1
globals /home/deploy/.nvm/versions/node/v20.11.1/bin/node
/home/deploy/.nvm/versions/node/v20.11.1/lib/node_modules/npm/package.json:  "version": "10.2.4",
/home/deploy/.nvm/versions/node/v20.11.1/lib/node_modules/@acme/cli/package.json:  "version": "1.0.0",
runtime /usr/bin/node|/usr/bin/node|root|v18.19.0
globals /usr/bin/node
/usr/share/nodejs/npm/package.json:  "version": "9.2.0",
/usr/lib/node_modules/pm2/package.json:  "version": "5.3.1",
runtime /home/olduser/.nvm/versions/node/v16.20.2/bin/node|/home/olduser/.nvm/versions/node/v16.20.2/bin/node|olduser|
globals /home/olduser/.nvm/versions/node/v16.20.2/bin/node
@@ pm2
daemon /home/deploy/.pm2
home /home/deploy/.pm2
home /home/olduser/.pm2
"""

# The web servers of the Node.js host: nginx proxies to the API (a port and a socket), to PM2's acme-web through an
# upstream, to a port that something else answers and to one where nothing listens; Plesk's Passenger runs one site.
# Apache serves a CloudLinux Node.js site whose Passenger lines are in its .htaccess (NODE_FILES).
NODE_CONFIGURATION = r"""@@ nginx
/etc/nginx/nginx.conf:1:http {
/etc/nginx/nginx.conf:2:    upstream acme_web { server 127.0.0.1:3001; }
/etc/nginx/nginx.conf:3:    include /etc/nginx/sites-enabled/*;
/etc/nginx/nginx.conf:4:}
/etc/nginx/sites-enabled/api:1:server {
/etc/nginx/sites-enabled/api:2:    server_name api.acme.example;
/etc/nginx/sites-enabled/api:3:    location / { proxy_pass http://127.0.0.1:3000; }
/etc/nginx/sites-enabled/api:4:    location /ws { proxy_pass http://unix:/run/acme/ws.sock:/; }
/etc/nginx/sites-enabled/api:5:}
/etc/nginx/sites-enabled/web:1:server {
/etc/nginx/sites-enabled/web:2:    server_name www.acme.example;
/etc/nginx/sites-enabled/web:3:    location / { proxy_pass http://acme_web; }
/etc/nginx/sites-enabled/web:4:    location /admin { proxy_pass http://127.0.0.1:5000; }
/etc/nginx/sites-enabled/web:5:    location /old { proxy_pass http://127.0.0.1:6000; }
/etc/nginx/sites-enabled/web:6:}
/etc/nginx/sites-enabled/plesk:1:server {
/etc/nginx/sites-enabled/plesk:2:    server_name panel.acme.example;
/etc/nginx/sites-enabled/plesk:3:    root /var/www/vhosts/acme.example/httpdocs;
/etc/nginx/sites-enabled/plesk:4:    passenger_enabled on;
/etc/nginx/sites-enabled/plesk:5:    passenger_app_type node;
/etc/nginx/sites-enabled/plesk:6:    passenger_startup_file app.js;
/etc/nginx/sites-enabled/plesk:7:    passenger_nodejs /opt/plesk/node/20/bin/node;
/etc/nginx/sites-enabled/plesk:8:}
@@ apache
# modules in /etc/apache2/mods-enabled: passenger.load proxy.load
/etc/apache2/sites-enabled/shop.conf:1:<VirtualHost *:8080>
/etc/apache2/sites-enabled/shop.conf:2:    ServerName shop.acme.example
/etc/apache2/sites-enabled/shop.conf:3:    DocumentRoot /home/acme/app/public
/etc/apache2/sites-enabled/shop.conf:4:</VirtualHost>
@@ php
NOT FOUND: no readable PHP ini or PHP-FPM file on this host
"""

# The files of the Node.js host that node_apps reads: the PM2 dump, with a secret in its environment, the
# package.json and .nvmrc of the applications, and the CloudLinux .htaccess.
NODE_FILES = {
    "/home/deploy/.pm2/dump.pm2": (
        '[{"name": "acme-web", "pm_id": 0, "exec_mode": "fork_mode", "instances": 1, '
        '"pm_exec_path": "/srv/acme-web/server.js", "pm_cwd": "/srv/acme-web", "exec_interpreter": "node", '
        '"node_version": "20.11.1", "args": [], '
        '"pm_out_log_path": "/home/deploy/.pm2/logs/acme-web-out.log", '
        '"pm_err_log_path": "/home/deploy/.pm2/logs/acme-web-error.log", "status": "online", "restart_time": 3, '
        '"unstable_restarts": 0, "pm_uptime": 1764900000000, "API_TOKEN": "s3cr3t-value", '
        '"env": {"NODE_ENV": "production", "PORT": "3001", "API_TOKEN": "s3cr3t-value", "PATH": "/usr/bin", '
        '"REDIS_URL": "redis://:r3dis-pw@203.0.113.7:6379"}}]\n'),
    "/srv/acme-api/package.json": (
        '{\n  "name": "acme-api",\n  "version": "1.4.0",\n  "engines": {"node": ">=20"},\n'
        '  "scripts": {"start": "node server.js"},\n  "main": "server.js",\n'
        '  "dependencies": {"express": "^4.19.2", "pg": "^8.11.0"}\n}\n'),
    "/srv/acme-api/.nvmrc": "20\n",
    "/srv/acme-web/package.json": '{"name": "acme-web", "dependencies": {"next": "14.2.3"}}\n',
    "/home/acme/app/public/.htaccess": (
        "RewriteEngine On\nPassengerAppRoot \"/home/acme/nodeapp\"\nPassengerBaseURI \"/\"\n"
        "PassengerNodejs \"/opt/alt/alt-nodejs20/root/usr/bin/node\"\nPassengerAppType node\n"
        "PassengerStartupFile app.js\nSetEnv DB_PASSWORD hunter2\n"),
    "/home/acme/nodeapp/package.json": '{"name": "shop", "scripts": {"start": "node app.js"}}\n',
}


@pytest.fixture
def node_host(host):
    """`host` playing the Node.js host: discovery, web configuration and files."""
    host.scripts[DISCOVERY.render().text] = (0, NODE_DISCOVERY)
    host.scripts[CONFIGURATION.render().text] = (0, NODE_CONFIGURATION)
    host.files.update(NODE_FILES)
    return host


# A unit that starts node and logs to a file, for the rules on its standard streams (test_systemd.py) and what
# node_apps says of them (test_nodeconfig.py).
WORKER_LOG = "append:/var/log/acme/worker.log"


def worker_unit(*lines: str) -> systemd.Unit:
    """The system unit acme-worker.service, which starts node, with `lines` in its [Service] section from line 3."""
    file = "/etc/systemd/system/acme-worker.service"
    raws = [f"{file}:1:[Service]", f"{file}:2:ExecStart=/usr/bin/node worker.js"]
    return systemd.parse_units(raws + [f"{file}:{number}:{line}" for number, line in enumerate(lines, 3)])[0]
