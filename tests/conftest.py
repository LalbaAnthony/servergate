"""Offline test support. No test opens a network connection.

Every test runs with an empty home directory (no ~/.ssh/config) and fails if it starts a real ssh, scp, sftp or
rsync. The `host` fixture adds the aliases of ALIASES to that home and answers every `ssh` with FakeHost; the tools
receive it as their runner, and the command line reaches it through `subprocess.run`.
"""
from __future__ import annotations

import posixpath
import shlex
import subprocess
from pathlib import PurePath

import pytest

from servergate.config import Config
from servergate.inventory import Inventory
from servergate.ssh import PREAMBLE, SSH
from servergate.tools import Context, registered

ALIASES = ["acme-preprod", "acme-prod", "acme-root", "other-prod"]
NETWORK_CLIENTS = {"ssh", "scp", "sftp", "rsync"}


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
        try:
            words = shlex.split(script)
        except ValueError:   # multi-line scripts such as OVERVIEW: only answered through `scripts`
            return 127, "command not found"
        if words[:3] == ["readlink", "-f", "--"]:
            path = words[3]
            if path in self.missing:
                return 1, ""
            return 0, self.links.get(path, posixpath.normpath(path)) + "\n"
        if words[0] == "tail":
            content = self.files.get(words[-1])
            return (1, "No such file") if content is None else (0, content)
        if words[0] == "grep":
            needle, path = words[words.index("-e") + 1], words[words.index("--") + 1]
            hits = [f"{n}:{line}" for n, line in enumerate(self.files.get(path, "").splitlines(), 1)
                    if needle.lower() in line.lower()]
            return 0, "\n".join(hits) or "no match"
        if words[0] == "ls":
            return 0, "total 0\n-rw-r--r-- 1 root root 0 error.log\n"
        return 127, "command not found"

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
