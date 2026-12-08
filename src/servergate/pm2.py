"""PM2's JSON documents: the entries of a dump.pm2 (the state of the last `pm2 save`) and of `pm2 jlist` (the live
state), read into one model.

Pure functions over text that already went through `SSH.read`, JSON redaction included: nothing here reaches a host
or decides a refusal. nodeconfig.py joins the applications to their PM2 home, its daemon and its systemd unit.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from servergate.output import json_document


@dataclass
class Pm2App:
    """One application of a PM2 home: an entry of dump.pm2, or of `pm2 jlist` when `live`."""

    home: str
    name: str
    pm_id: Any = None
    mode: str = ""
    instances: Any = None
    script: str = ""
    cwd: str = ""
    interpreter: str = ""
    node_version: str = ""
    args: str = ""
    out_log: str = ""
    err_log: str = ""
    status: str = ""
    restarts: Any = None
    unstable: Any = None
    since: int | None = None     # pm_uptime: when the current process started, epoch milliseconds
    environment: dict[str, str] = field(default_factory=dict)
    live: bool = False
    pid: int | None = None
    memory: int | None = None    # bytes
    cpu: Any = None


def json_list(body: str) -> list[Any] | None:
    """The JSON array of a document, after the lines of text a command may print before it."""
    found = json_document(body)
    return found[1] if found is not None and isinstance(found[1], list) else None


def text_of(value: Any) -> str:
    """A JSON value as text: a list joined by spaces, nothing for null."""
    if value is None:
        return ""
    if isinstance(value, list):
        return " ".join(str(item) for item in value)
    return str(value)


def pm2_app(home: str, entry: dict[str, Any]) -> Pm2App:
    """An entry of dump.pm2 (the pm2_env of a process) or of `pm2 jlist` (pid, monit and pm2_env)."""
    live = isinstance(entry.get("pm2_env"), dict)
    env: dict[str, Any] = entry["pm2_env"] if live else entry
    variables = env.get("env") if isinstance(env.get("env"), dict) else {}
    monit = entry.get("monit") if isinstance(entry.get("monit"), dict) else {}
    pid = entry.get("pid") if isinstance(entry.get("pid"), int) and entry.get("pid") else None
    return Pm2App(
        home=home, name=text_of(env.get("name") or entry.get("name")) or "(no name)",
        pm_id=env.get("pm_id", entry.get("pm_id")), mode=text_of(env.get("exec_mode")).replace("_mode", ""),
        instances=env.get("instances"), script=text_of(env.get("pm_exec_path")), cwd=text_of(env.get("pm_cwd")),
        interpreter=text_of(env.get("exec_interpreter")), node_version=text_of(env.get("node_version")),
        args=text_of(env.get("args")), out_log=text_of(env.get("pm_out_log_path")),
        err_log=text_of(env.get("pm_err_log_path")), status=text_of(env.get("status")),
        restarts=env.get("restart_time"), unstable=env.get("unstable_restarts"),
        since=env.get("pm_uptime") if isinstance(env.get("pm_uptime"), int) else None,
        environment={str(name): text_of(value) for name, value in variables.items()},
        live=live, pid=pid, memory=monit.get("memory") if isinstance(monit.get("memory"), int) else None,
        cpu=monit.get("cpu"))
