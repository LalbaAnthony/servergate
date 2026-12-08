"""The single place where a remote command is executed.

The SSH account keeps all its rights on the target. Only `SSH.text`, `SSH.read`, `SSH.resolve` and `SSH.resolve_all`
reach a host, only with a `Rendered` script (a `Script` constant of this package whose variable parts went through
`Script.render`), and only after policy.check_host accepted the host.
"""
from __future__ import annotations

import json
import os
import secrets
import shlex
import subprocess
import time
from collections import Counter
from typing import Iterable

from servergate import policy
from servergate.config import Config
from servergate.inventory import Inventory, Runner
from servergate.output import (MAX_OUTPUT, PARSE_LIMIT, Failed, NotFound, Refused, clip, failure, redact,
                               redact_documents)
from servergate.script import Rendered, Script

# Admin binaries live in /usr/sbin, which is not on a non-root PATH on Debian. C locale: stable messages.
PREAMBLE = "PATH=$PATH:/usr/sbin:/sbin; LC_ALL=C; export PATH LC_ALL; "
TIMEOUT = 30
RESOLVE = Script("readlink -f -- {path}")
# One path per line; each answer follows a line `<marker> <path>`.
RESOLVE_ALL = Script("printf '%s\\n' {paths} | while IFS= read -r p; do printf '%s %s\\n' {marker} \"$p\"; "
                     "readlink -f -- \"$p\"; done; true")


def new_marker() -> str:
    """A line prefix that the files a script reads cannot forge: a new random value for each call."""
    return "@@" + secrets.token_hex(8)


def filtered(out: str, limit: int, documents: str | None) -> str:
    """The output of a script that succeeded, redacted and clipped at `limit`. A script that prints several files, each
    after a line starting with the marker `documents`, has each file redacted on its own, a JSON file as JSON
    (output.redact_documents)."""
    return clip(redact_documents(out, documents) if documents else redact(out), limit)


class SSH:
    """Runs scripts on the hosts of `inventory` that `config` allows, through `run` (default: subprocess.run)."""

    def __init__(self, config: Config, inventory: Inventory | None = None, run: Runner | None = None) -> None:
        self.config = config
        self.inventory = inventory or Inventory(run=run)
        self._runner = run

    def text(self, host: str, script: Rendered, limit: int = MAX_OUTPUT, documents: str | None = None) -> str:
        """Run a script and return what a tool may hand to the model: redacted, clipped, `exit N` on failure. A tool
        that parses the output reads it with `read` instead."""
        rc, out = self._run(host, script)
        if rc != 0:
            return clip(redact(failure(rc, out)), limit)
        return filtered(out, limit, documents)

    def read(self, host: str, script: Rendered, limit: int = PARSE_LIMIT, documents: str | None = None) -> str:
        """Run a script whose output the tool parses: redacted, by document with `documents` as by `text`, and clipped
        at `limit`, beyond the reply limit by default; the tool clips its own reply. A failure is raised as `Failed`,
        whose text is the reply `text` would return, never returned: a line the script prints, such as a log line that
        starts with `exit `, cannot pass for one."""
        rc, out = self._run(host, script)
        if rc != 0:
            raise Failed(clip(redact(failure(rc, out))))
        return filtered(out, limit, documents)

    def resolve(self, host: str, path: str) -> str:
        """Where `path` leads on the target, '..' and symbolic links resolved. The output never reaches the agent."""
        rc, out = self._run(host, RESOLVE.render(path=path))
        if rc != 0:
            raise NotFound(f"{path!r} cannot be resolved on the host (does its folder exist?)")
        return out.strip()

    def resolve_all(self, host: str, paths: Iterable[str]) -> dict[str, str]:
        """Where each path leads on the target, in one connection. A path that does not resolve is left out, and so
        is one whose answer is not exactly one line. A path holding a line break is never sent. The output never
        reaches the agent: each resolved path is checked by policy.py before anything is read there."""
        asked = [path for path in dict.fromkeys(paths) if path and "\n" not in path and "\r" not in path]
        if not asked:
            return {}
        marker = new_marker()
        rc, out = self._run(host, RESOLVE_ALL.render(paths="\n".join(asked), marker=marker))
        if rc != 0:
            return {}
        answers: dict[str, list[str]] = {}
        seen: Counter[str] = Counter()
        current: str | None = None
        for line in out.split("\n"):
            if line.startswith(marker + " "):
                current = line[len(marker) + 1:]
                seen[current] += 1
                answers[current] = []
            elif current is not None and line:
                answers[current].append(line)
        return {path: lines[0] for path, lines in answers.items()
                if path in asked and seen[path] == 1 and len(lines) == 1 and lines[0].startswith("/")}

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
