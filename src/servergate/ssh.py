"""The single place where a remote command is executed.

The SSH account keeps all its rights on the target. Only `SSH.text` and `SSH.resolve` reach a host, only with a
`Rendered` script (a `Script` constant of this package whose variable parts went through `Script.render`), and only
after policy.check_host accepted the host.
"""
from __future__ import annotations

import json
import os
import shlex
import subprocess
import time

from servergate import policy
from servergate.config import Config
from servergate.inventory import Inventory, Runner
from servergate.output import MAX_OUTPUT, NotFound, Refused, clip, failure, redact
from servergate.script import Rendered, Script

# Admin binaries live in /usr/sbin, which is not on a non-root PATH on Debian. C locale: stable messages.
PREAMBLE = "PATH=$PATH:/usr/sbin:/sbin; LC_ALL=C; export PATH LC_ALL; "
TIMEOUT = 30
RESOLVE = Script("readlink -f -- {path}")


class SSH:
    """Runs scripts on the hosts of `inventory` that `config` allows, through `run` (default: subprocess.run)."""

    def __init__(self, config: Config, inventory: Inventory | None = None, run: Runner | None = None) -> None:
        self.config = config
        self.inventory = inventory or Inventory(run=run)
        self._runner = run

    def text(self, host: str, script: Rendered, limit: int = MAX_OUTPUT) -> str:
        """Run a script and return what a tool may hand to the model: redacted, clipped, `exit N` on failure.

        A tool that parses the output and returns a summary passes a larger `limit`, then clips its own reply."""
        rc, out = self._run(host, script)
        return clip(redact(out if rc == 0 else failure(rc, out)), limit)

    def resolve(self, host: str, path: str) -> str:
        """Where `path` leads on the target, '..' and symbolic links resolved. The output never reaches the agent."""
        rc, out = self._run(host, RESOLVE.render(path=path))
        if rc != 0:
            raise NotFound(f"{path!r} cannot be resolved on the host (does its folder exist?)")
        return out.strip()

    def _run(self, host: str, script: Rendered) -> tuple[int, str]:
        """Run one POSIX sh script on the target. Returns (exit code, raw output); raises Refused before any
        connection when the host may not be reached."""
        if not isinstance(script, Rendered):
            raise TypeError(f"SSH runs a Rendered script, not {type(script).__name__}")
        try:
            policy.check_host(self.config, self.inventory, host)
        except Refused:
            self._audit(host, script.text, 255, refused=True)
            raise
        env = dict(os.environ)
        batch = "yes"  # key-based hosts: fail fast instead of waiting on a prompt
        if "SSH_ASKPASS" in env:  # password-only hosts: the askpass program reads the vault
            env.update(SSH_ASKPASS_REQUIRE="force", SSH_VAULT_ENTRY=host)
            batch = "no"
        argv = ["ssh", "-T", "-o", f"BatchMode={batch}", "-o", "ConnectTimeout=8", "--", host,
                "sh -c " + shlex.quote(PREAMBLE + script.text)]
        run = self._runner or subprocess.run
        try:
            p = run(argv, env=env, stdin=subprocess.DEVNULL, capture_output=True,
                    encoding="utf-8", errors="replace", timeout=TIMEOUT)
            rc, out = p.returncode, (p.stdout if p.returncode == 0 else p.stdout + p.stderr)
        except subprocess.TimeoutExpired:
            rc, out = 124, f"timeout after {TIMEOUT} s"
        except FileNotFoundError:
            rc, out = 127, "ssh client not found in PATH"
        self._audit(host, script.text, rc)
        return rc, out

    def _audit(self, host: str, script: str, rc: int, refused: bool = False) -> None:
        record = {"ts": int(time.time()), "host": host, "rc": rc, "cmd": script}
        if refused:
            record["refused"] = True
        try:
            self.config.audit_path.parent.mkdir(parents=True, exist_ok=True)
            with self.config.audit_path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(record) + "\n")
        except OSError:
            pass  # an unwritable audit log must not take the server down (docs/security.md, known limits)
