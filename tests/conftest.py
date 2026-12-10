"""Offline test support. No test opens a network connection.

Every test runs with an empty home directory (no ~/.ssh/config) and fails if it starts a real ssh, scp, sftp or
rsync. The `host` fixture adds the aliases of ALIASES to that home and answers every `ssh` with FakeHost; the tools
receive it as their runner, and the command line reaches it through `subprocess.run`. Its clock reads
2026-12-05 10:00:00 +0100 (SERVER_CLOCK). It recognises ssh.RESOLVE_ALL, tools.declared.READ_FILES and the include
scripts tools.declared.INCLUDE_MATCHES and INCLUDED_LINES by their template and answers them from `links`, `missing`
and `files`; tools.sites.TLS_HANDSHAKES from `openssl` and `handshakes`. It fails every script that holds a part
listed in `failing`.

The sample outputs live in tests/samples/. `site_configuration` and `apache_configuration` are what
tools.declared.CONFIGURATION prints on a small nginx and PHP-FPM host, and on an Apache host with the PHP module.
`node_host` plays a Node.js host (NODE_DISCOVERY, NODE_CONFIGURATION, NODE_FILES).
"""
from __future__ import annotations

import fnmatch
import json
import posixpath
import re
import shlex
import string
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path, PurePath

import pytest

from servergate import systemd
from servergate.config import Config
from servergate.inventory import Inventory
from servergate.script import Script
from servergate.ssh import PREAMBLE, RESOLVE_ALL, SSH
from servergate.tools import Context, registered
from servergate.tools.declared import CONFIGURATION, INCLUDE_MATCHES, INCLUDED_LINES, READ_FILES
from servergate.tools.node import DISCOVERY
from servergate.tools.sites import TLS_HANDSHAKES

ALIASES = ["acme-preprod", "acme-prod", "acme-root", "other-prod"]
NETWORK_CLIENTS = {"ssh", "scp", "sftp", "rsync"}
# What `date '+%s %z'` prints on the fake host: 2026-12-05 10:00:00, UTC+01:00.
CLOCK_SCRIPT = "date '+%s %z'; "
SERVER_CLOCK = f"{int(datetime(2026, 12, 5, 10, tzinfo=timezone(timedelta(hours=1))).timestamp())} +0100"
# A failed connection, with a secret in its message, and the reply of a tool whose parsed read meets it.
FAILURE = (255, "ssh: connect to host 203.0.113.10 port 22: timed out, token=abc123")
FAILED_REPLY = "exit 255\nssh: connect to host 203.0.113.10 port 22: timed out, token=[REDACTED]"
# Every file that tools.declared.READ_FILES reads was last written at FILE_MTIME, 2026-12-04 18:00:00 UTC.
FILE_MTIME = int(datetime(2026, 12, 4, 18, tzinfo=timezone.utc).timestamp())
# A value as Script.render() writes it: a word shlex.quote leaves as is, or a single-quoted one.
QUOTED = r"""(?:[\w@%+=:,./-]+|'[^']*'(?:"'"'[^']*')*)"""
# The sample outputs of the fake host, beside this file.
SAMPLES = Path(__file__).parent / "samples"


def rendered(script: Script) -> re.Pattern[str]:
    """Every text that `script` renders to, each placeholder captured as the quoted value it was given; a placeholder
    written twice holds the same value both times."""
    parts: list[str] = []
    seen: set[str] = set()
    for literal, name, _, _ in string.Formatter().parse(script.template):
        parts.append(re.escape(literal))
        if name:
            parts.append(f"(?P={name})" if name in seen else f"(?P<{name}>{QUOTED})")
            seen.add(name)
    return re.compile("".join(parts))


def value(quoted: str) -> str:
    """The value that Script.render() quoted."""
    return shlex.split(quoted)[0]


def sample(name: str) -> str:
    return (SAMPLES / name).read_text(encoding="utf-8")


# The scripts that send a list of paths, patterns or targets, one per line, and print each answer after a marker line.
RESOLVE_ALL_TEXT = rendered(RESOLVE_ALL)
READ_FILES_TEXT = rendered(READ_FILES)
INCLUDE_MATCHES_TEXT = rendered(INCLUDE_MATCHES)
INCLUDED_LINES_TEXT = rendered(INCLUDED_LINES)
TLS_HANDSHAKES_TEXT = rendered(TLS_HANDSHAKES)
# What `openssl s_client` and `openssl x509` print, as TLS_HANDSHAKES keeps them, for acme.example: Let's Encrypt's
# R3 after the site's certificate, which expires on 2027-03-01, 86 days after SERVER_CLOCK.
HANDSHAKE = ("{marker} rc 0\n 0 s:CN = acme.example\n   i:C = US, O = Let's Encrypt, CN = R3\n"
             " 1 s:C = US, O = Let's Encrypt, CN = R3\n   i:C = US, O = Internet Security Research Group, "
             "CN = ISRG Root X1\nVerify return code: 0 (ok)\nsubject=CN = acme.example\n"
             "issuer=C = US, O = Let's Encrypt, CN = R3\nnotBefore=Dec  1 12:00:00 2026 GMT\n"
             "notAfter=Mar  1 12:00:00 2027 GMT\nX509v3 Subject Alternative Name: \n"
             "    DNS:acme.example, DNS:www.acme.example\n")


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
        self.openssl = "OpenSSL 3.0.13 30 Jan 2024"   # what `openssl version` prints
        self.handshakes: dict[str, str] = {}     # target `name|address|port` -> what TLS_HANDSHAKES prints for it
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
        match = INCLUDE_MATCHES_TEXT.fullmatch(script)
        if match:
            return self.include_matches(value(match["patterns"]).split("\n"), value(match["marker"]))
        match = INCLUDED_LINES_TEXT.fullmatch(script)
        if match:
            return self.included_lines(value(match["paths"]).split("\n"), value(match["marker"]))
        match = TLS_HANDSHAKES_TEXT.fullmatch(script)
        if match:
            return self.tls(value(match["targets"]).split("\n"), value(match["marker"]))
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

    def glob(self, pattern: str) -> list[str]:
        """The paths of `files` and `links` that a shell glob expands `pattern` to, sorted: `*` never crosses a `/`."""
        wanted = pattern.split("/")
        return sorted(path for path in {*self.files, *self.links}
                      if len(path.split("/")) == len(wanted)
                      and all(fnmatch.fnmatchcase(part, glob) for part, glob in zip(path.split("/"), wanted)))

    def include_matches(self, patterns: list[str], marker: str) -> tuple[int, str]:
        """tools.declared.INCLUDE_MATCHES: each pattern, then each path it expands to and where it resolves."""
        out: list[str] = []
        for pattern in patterns:
            out.append(f"{marker} pattern {pattern}|\n")
            for path in self.glob(pattern):
                out.append(f"{marker} match {path}|\n{self.links.get(path, posixpath.normpath(path))}|\n")
        return 0, "".join(out)

    def included_lines(self, paths: list[str], marker: str) -> tuple[int, str]:
        """tools.declared.INCLUDED_LINES: the active lines of each file, as file:line:content."""
        out: list[str] = []
        for path in paths:
            content = self.files.get(path)
            if content is None:
                out.append(f"{marker} other {path}\n")
                continue
            out += [f"{path}:{number}:{line}\n" for number, line in enumerate(content.splitlines(), 1)
                    if line.strip() and not line.strip().startswith(("#", ";"))]
        return 0, "".join(out)

    def tls(self, targets: list[str], marker: str) -> tuple[int, str]:
        """tools.sites.TLS_HANDSHAKES: the clock, the OpenSSL version, then each handshake of `handshakes`; a target
        it does not hold is refused, as a port where nothing listens."""
        out = [f"{SERVER_CLOCK}\n@@ openssl {self.openssl}\n"]
        if not self.openssl.startswith(("OpenSSL 1.1.1", "OpenSSL 3")):
            return 0, "".join(out)
        for target in targets:
            out.append(f"{marker} target {target}\n")
            out.append(self.handshakes.get(target, "{marker} rc 1\nconnect:errno=111\n").format(marker=marker))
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
SITE_CONFIGURATION = sample("site_configuration.txt")


@pytest.fixture
def site_configuration() -> str:
    return SITE_CONFIGURATION


# Apache with the PHP 8.2 module enabled, and Debian's PHP-FPM conf, which <IfModule !mod_php8.c> then disables.
APACHE_CONFIGURATION = sample("apache_configuration.txt")


@pytest.fixture
def apache_configuration() -> str:
    return APACHE_CONFIGURATION


# A Node.js host, as tools.declared.DISCOVERY prints it for the login user deploy:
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
NODE_DISCOVERY = sample("node_discovery.txt")


def section(name: str) -> str:
    """A section of NODE_DISCOVERY, with its `@@` line."""
    return f"@@ {name}\n" + NODE_DISCOVERY.split(f"@@ {name}\n", 1)[1].split("\n@@ ", 1)[0] + "\n"


# The web servers of the Node.js host: nginx proxies to the API (a port and a socket), to PM2's acme-web through an
# upstream, to a port that something else answers and to one where nothing listens; Plesk's Passenger runs one site.
# Apache serves a CloudLinux Node.js site whose Passenger lines are in its .htaccess (NODE_FILES).
NODE_CONFIGURATION = sample("node_configuration.txt")

# The files of the Node.js host that node_apps reads, by path: the PM2 dump, with a secret in its environment, the
# package.json and .nvmrc of the applications, and the CloudLinux .htaccess. A JSON document rather than a tree of
# files: a package.json in the repository would be taken for a manifest by dependency scanners.
NODE_FILES: dict[str, str] = json.loads(sample("node_files.json"))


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
