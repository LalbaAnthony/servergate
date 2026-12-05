"""Host inventory and the single place where a remote command is executed.

The SSH account keeps all its rights on the target. Everything that reaches `SSH.run` must be a script built
from constants of this package, with every variable part passed through shlex.quote.
"""
from __future__ import annotations

import glob
import json
import os
import re
import shlex
import subprocess
import time
from pathlib import Path

from servergate import command
from servergate.config import Config
from servergate.redact import clip, redact

ALIAS = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")
# Admin binaries live in /usr/sbin, which is not on a non-root PATH on Debian. C locale: stable messages.
PREAMBLE = "PATH=$PATH:/usr/sbin:/sbin; LC_ALL=C; export PATH LC_ALL; "
TIMEOUT = 30
MAX_INCLUDE_DEPTH = 5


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


class SSH:
    def __init__(self, config: Config) -> None:
        self.config = config
        self._users: dict[str, str | None] = {}

    def hosts(self) -> list[str]:
        """Aliases that exist in ~/.ssh/config AND match SERVERGATE_HOSTS."""
        return [alias for alias in ssh_config_aliases() if self.config.host_allowed(alias)]

    def usable_hosts(self) -> list[str]:
        """The allowed aliases a tool call would actually accept (root logins left out unless allowed)."""
        return [alias for alias in self.hosts() if self.refusal(alias) is None]

    def effective(self, host: str) -> dict[str, str]:
        """What the ssh client would use for this alias (`ssh -G`): no connection is made."""
        try:
            p = subprocess.run(["ssh", "-G", "--", host], stdin=subprocess.DEVNULL, capture_output=True,
                               encoding="utf-8", errors="replace", timeout=10)
        except (OSError, subprocess.TimeoutExpired):
            return {}
        if p.returncode != 0:
            return {}
        return dict(line.split(" ", 1) for line in p.stdout.splitlines() if " " in line)

    def login_user(self, host: str) -> str | None:
        if host not in self._users:
            self._users[host] = self.effective(host).get("user")
        return self._users[host]

    def refusal(self, host: str) -> str | None:
        """Why this host may not be reached, or None. Runs before any connection."""
        if not self.config.host_patterns:
            return ("REFUSED: no host is allowed. SERVERGATE_HOSTS is empty; "
                    f"run `{command('install --hosts <alias>')}` in the repository")
        if not ALIAS.match(host) or host not in self.hosts():
            return f"REFUSED: host {host!r} is not allowed here; call list_hosts"
        if not self.config.allow_root:
            user = self.login_user(host)
            if user is None:
                return f"REFUSED: cannot determine the login user of {host!r} (`ssh -G` failed)"
            if user == "root":
                return (f"REFUSED: {host!r} logs in as root. Use a non-root alias, "
                        f"or set SERVERGATE_ALLOW_ROOT=1 (`{command('install --hosts <alias> --allow-root')}`)")
        return None

    def run(self, host: str, script: str) -> tuple[int, str]:
        """Run one POSIX sh script on the target. Returns (exit code, raw output)."""
        refusal = self.refusal(host)
        if refusal:
            self._audit(host, script, 255, refused=True)
            return 255, refusal
        env = dict(os.environ)
        batch = "yes"  # key-based hosts: fail fast instead of waiting on a prompt
        if "SSH_ASKPASS" in env:  # password-only hosts: the askpass program reads the vault
            env.update(SSH_ASKPASS_REQUIRE="force", SSH_VAULT_ENTRY=host)
            batch = "no"
        argv = ["ssh", "-T", "-o", f"BatchMode={batch}", "-o", "ConnectTimeout=8", "--", host,
                "sh -c " + shlex.quote(PREAMBLE + script)]
        try:
            p = subprocess.run(argv, env=env, stdin=subprocess.DEVNULL, capture_output=True,
                               encoding="utf-8", errors="replace", timeout=TIMEOUT)
            rc, out = p.returncode, (p.stdout if p.returncode == 0 else p.stdout + p.stderr)
        except subprocess.TimeoutExpired:
            rc, out = 124, f"timeout after {TIMEOUT} s"
        except FileNotFoundError:
            rc, out = 127, "ssh client not found in PATH"
        self._audit(host, script, rc)
        return rc, out

    def text(self, host: str, script: str) -> str:
        """Run a script and return what a tool may hand to the model: redacted, clipped, `exit N` on failure."""
        rc, out = self.run(host, script)
        if rc != 0 and not out.startswith("REFUSED"):
            out = f"exit {rc}\n{out}"
        return clip(redact(out))

    def _audit(self, host: str, script: str, rc: int, refused: bool = False) -> None:
        record = {"ts": int(time.time()), "host": host, "rc": rc, "cmd": script}
        if refused:
            record["refused"] = True
        try:
            self.config.audit_path.parent.mkdir(parents=True, exist_ok=True)
            with self.config.audit_path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(record) + "\n")
        except OSError:
            pass  # an unwritable audit log must not take the server down
