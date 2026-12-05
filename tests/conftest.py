"""Offline test support: the ssh client is replaced by FakeHost. No test opens a network connection."""
from __future__ import annotations

import posixpath
import shlex
import subprocess

import pytest

import servergate.install
import servergate.ssh
from servergate.config import Config
from servergate.ssh import PREAMBLE
from servergate.tools import Tools

ALIASES = ["acme-preprod", "acme-prod", "acme-root", "other-prod"]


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
        words = shlex.split(script)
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
        return [shlex.split(script)[0] for script in self.calls]


@pytest.fixture
def host(monkeypatch, tmp_path):
    fake = FakeHost()
    monkeypatch.setattr(servergate.ssh.subprocess, "run", fake.run)
    monkeypatch.setattr(servergate.ssh, "ssh_config_aliases", lambda home=None: list(ALIASES))
    monkeypatch.setattr(servergate.install, "ssh_config_aliases", lambda home=None: list(ALIASES))
    monkeypatch.delenv("SSH_ASKPASS", raising=False)
    return fake


@pytest.fixture
def make_tools(host, tmp_path):
    def build(**overrides) -> Tools:
        settings = {"host_patterns": ("acme-*",), "audit_path": tmp_path / "audit.jsonl", **overrides}
        return Tools(Config(**settings))
    return build


@pytest.fixture
def tools(make_tools):
    return make_tools()
