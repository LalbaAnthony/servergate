"""Offline test support. No test opens a network connection.

Every test runs with an empty home directory (no ~/.ssh/config) and fails if it starts a real ssh, scp, sftp or
rsync. The `host` fixture adds the aliases of ALIASES to that home and answers every `ssh` with FakeHost; the tools
receive it as their runner, and the command line reaches it through `subprocess.run`. Its clock reads
2026-12-05 10:00:00 +0100 (SERVER_CLOCK). `site_configuration` and
`apache_configuration` are what tools.sites.CONFIGURATION prints on a small nginx and PHP-FPM host, and on an Apache
host with the PHP module.
"""
from __future__ import annotations

import posixpath
import shlex
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import PurePath

import pytest

from servergate.config import Config
from servergate.inventory import Inventory
from servergate.ssh import PREAMBLE, SSH
from servergate.tools import Context, registered

ALIASES = ["acme-preprod", "acme-prod", "acme-root", "other-prod"]
NETWORK_CLIENTS = {"ssh", "scp", "sftp", "rsync"}
# What `date '+%s %z'` prints on the fake host: 2026-12-05 10:00:00, UTC+01:00.
CLOCK_SCRIPT = "date '+%s %z'; "
SERVER_CLOCK = f"{int(datetime(2026, 12, 5, 10, tzinfo=timezone(timedelta(hours=1))).timestamp())} +0100"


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
