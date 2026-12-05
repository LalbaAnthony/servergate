"""The hosts this machine knows: the aliases of ~/.ssh/config, and what `ssh -G` resolves them to.

Nothing here connects to a host. Whether a host may be reached is decided in policy.py.
"""
from __future__ import annotations

import glob
import re
import shlex
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

ALIAS = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")
MAX_INCLUDE_DEPTH = 5
SSH_G_TIMEOUT = 10

Runner = Callable[..., "subprocess.CompletedProcess[str]"]


def _config_lines(path: Path, ssh_dir: Path, depth: int = 0) -> list[str]:
    """Lines of an ssh_config file, with `Include` directives expanded (relative to ~/.ssh)."""
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    out: list[str] = []
    for line in lines:
        match = re.match(r"(?i)^\s*Include\s+(.+)$", line)
        if match and depth < MAX_INCLUDE_DEPTH:
            for pattern in shlex.split(match.group(1)):
                target = Path(pattern).expanduser()
                target = target if target.is_absolute() else ssh_dir / target
                for found in sorted(glob.glob(str(target))):
                    out += _config_lines(Path(found), ssh_dir, depth + 1)
        else:
            out.append(line)
    return out


def ssh_config_aliases(home: Path | None = None) -> list[str]:
    """Concrete host aliases declared in ~/.ssh/config. Wildcard and negated patterns are skipped."""
    ssh_dir = (home or Path.home()) / ".ssh"
    names: set[str] = set()
    for line in _config_lines(ssh_dir / "config", ssh_dir):
        match = re.match(r"(?i)^\s*Host\s+(.+)$", line)
        if match:
            names.update(name for name in match.group(1).split() if ALIAS.match(name))
    return sorted(names)


@dataclass(frozen=True)
class HostInfo:
    """What the ssh client would use for an alias. `user` is None when `ssh -G` failed."""

    alias: str
    user: str | None = None
    hostname: str | None = None

    @property
    def resolved(self) -> bool:
        return self.user is not None

    @property
    def is_root(self) -> bool:
        return self.user == "root"

    @property
    def where(self) -> str:
        return f"{self.user or '?'}@{self.hostname or '?'}"


class Inventory:
    """~/.ssh/config of `home` (default: the user's), and `ssh -G` through `run` (default: subprocess.run)."""

    def __init__(self, home: Path | None = None, run: Runner | None = None) -> None:
        self.home = home
        self._runner = run
        self._described: dict[str, HostInfo] = {}

    def aliases(self) -> list[str]:
        return ssh_config_aliases(self.home)

    def describe(self, alias: str) -> HostInfo:
        """`ssh -G <alias>`, once per alias: no connection is made."""
        if alias not in self._described:
            self._described[alias] = self._ssh_g(alias)
        return self._described[alias]

    def _ssh_g(self, alias: str) -> HostInfo:
        run = self._runner or subprocess.run
        options: dict[str, Any] = {"stdin": subprocess.DEVNULL, "capture_output": True, "encoding": "utf-8",
                                   "errors": "replace", "timeout": SSH_G_TIMEOUT}
        try:
            process = run(["ssh", "-G", "--", alias], **options)
        except (OSError, subprocess.TimeoutExpired):
            return HostInfo(alias)
        if process.returncode != 0:
            return HostInfo(alias)
        settings = dict(line.split(" ", 1) for line in process.stdout.splitlines() if " " in line)
        return HostInfo(alias, settings.get("user"), settings.get("hostname"))
