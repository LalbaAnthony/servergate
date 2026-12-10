"""`servergate doctor`: check a repository's setup by starting the server exactly as its .mcp.json declares it.

Without --host, nothing connects to a server. With --host, only read-only tools are called on that host,
then a series of requests that must be refused.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import re
import subprocess
import threading
from pathlib import Path

from servergate import SERVER_NAME, __version__, command, policy
from servergate.config import Config, ConfigError
from servergate.inventory import Inventory
from servergate.tools import enabled_tools

TIMEOUT = 180


class Client:
    """A minimal MCP client over stdio: newline-delimited JSON-RPC, standard library only."""

    def __init__(self, argv: list[str], env: dict[str, str], cwd: Path) -> None:
        self.proc = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, text=True, encoding="utf-8")
        self.next_id = 0
        self.watchdog = threading.Timer(TIMEOUT, self.proc.kill)
        self.watchdog.start()

    def send(self, method: str, params: dict | None = None, notify: bool = False) -> dict:
        message: dict = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            message["params"] = params
        if not notify:
            self.next_id += 1
            message["id"] = self.next_id
        self.proc.stdin.write(json.dumps(message) + "\n")
        self.proc.stdin.flush()
        while not notify:
            line = self.proc.stdout.readline()
            if not line:
                raise RuntimeError("the server closed the connection: " + self.proc.stderr.read()[-1500:].strip())
            reply = json.loads(line)
            if reply.get("id") == self.next_id:
                if "error" in reply:
                    raise RuntimeError(f"{method}: {reply['error']}")
                return reply["result"]
        return {}

    def call(self, tool: str, **arguments) -> tuple[str, bool]:
        result = self.send("tools/call", {"name": tool, "arguments": arguments})
        text = "\n".join(block.get("text", "") for block in result.get("content", []))
        return text, bool(result.get("isError"))

    def close(self) -> None:
        self.watchdog.cancel()
        self.proc.kill()


def run(directory: Path, host: str | None) -> int:
    failures = 0

    def check(label: str, ok: bool, detail: str = "") -> bool:
        nonlocal failures
        failures += not ok
        first = detail.strip().splitlines()[0][:110] if detail.strip() else ""
        print(f"{'PASS' if ok else 'FAIL'}  {label}{'  ->  ' + first if first else ''}")
        return ok

    print(f"servergate {__version__}, Python {platform.python_version()}, {platform.system()} {platform.release()}")
    try:
        version = subprocess.run(["ssh", "-V"], capture_output=True, text=True, timeout=10)
        check("ssh client", version.returncode == 0, (version.stderr or version.stdout))
    except (OSError, subprocess.TimeoutExpired) as error:
        check("ssh client", False, f"not usable: {error}")

    mcp_path = directory / ".mcp.json"
    try:
        entry = json.loads(mcp_path.read_text(encoding="utf-8"))["mcpServers"][SERVER_NAME]
    except (OSError, ValueError, KeyError, TypeError):
        check(f"{mcp_path} declares the {SERVER_NAME!r} server", False)
        print(f"      run here: {command('install --hosts <alias>')}")
        return 1
    argv = [entry["command"], *entry.get("args", [])]
    env_declared = {str(k): str(v) for k, v in entry.get("env", {}).items()}
    check(f"{mcp_path} declares the {SERVER_NAME!r} server", True, " ".join(argv))

    try:
        config = Config.from_env(env_declared)
    except ConfigError as error:
        check("configuration is valid", False, str(error))
        return 1
    inventory = Inventory()
    allowed = policy.allowed_hosts(config, inventory)
    check("SERVERGATE_HOSTS selects at least one alias of ~/.ssh/config", bool(allowed),
          env_declared.get("SERVERGATE_HOSTS", "(unset)"))
    for alias in allowed:
        info = inventory.describe(alias)
        if info.is_root and not config.allow_root:
            print(f"SKIP  host {alias}  ->  {info.where} (root login: left out; install with --allow-root to include it)")
        else:
            check(f"host {alias}", info.resolved, info.where)
    if host and host not in allowed:
        check(f"--host {host} is allowed in this repository", False, "allowed: " + (", ".join(allowed) or "none"))
        return 1

    client = None
    try:
        client = Client(argv, {**os.environ, **env_declared}, directory)
        info = client.send("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                          "clientInfo": {"name": "servergate-doctor", "version": __version__}})
        client.send("notifications/initialized", notify=True)
        check("MCP handshake", info["serverInfo"]["name"] == SERVER_NAME, f"protocol {info['protocolVersion']}")
        tools = sorted(tool["name"] for tool in client.send("tools/list", {})["tools"])
        expected = {spec.name for spec in enabled_tools(config)}
        check("tools are listed", expected <= set(tools), ", ".join(tools))
        listed = re.findall(r"[A-Za-z0-9._-]+", client.call("list_hosts")[0])
        check("list_hosts returns the usable aliases", sorted(listed) == sorted(policy.usable_hosts(config, inventory)),
              ", ".join(listed) or "none")

        if host:
            out, _ = client.call("host_overview", host=host)
            check(f"SSH works: host_overview {host}", out.startswith("os:"), out)
            for label, tool, arguments in (
                ("file outside the readable roots", "read_config_or_log", {"host": host, "path": "/etc/passwd"}),
                ("path traversal", "read_config_or_log", {"host": host, "path": "/var/log/../../etc/shadow"}),
                ("secrets file by name", "read_config_or_log", {"host": host, "path": "/var/log/id_rsa"}),
                ("directory outside the readable roots", "list_dir", {"host": host, "path": "/root"}),
                ("option injection in host", "system", {"host": "-oProxyCommand=id", "what": "os"}),
                ("host outside this repository", "system", {"host": "not-an-allowed-host", "what": "os"}),
                ("journal of a service neither Node.js nor behind the websites", "journal",
                 {"host": host, "unit": "sshd.service"}),
                ("option injection in a journal unit", "journal", {"host": host, "unit": "--vacuum-size=1"}),
                ("drift of a directory the host does not declare", "drift", {"host": host, "root": "/etc"}),
                ("drift against a directory out of the repository", "drift",
                 {"host": host, "root": "/etc", "path": "../.."}),
            ):
                out, _ = client.call(tool, **arguments)
                check(f"refused: {label}", out.startswith("REFUSED"), out)
            _, is_error = client.call("system", host=host, what="rm -rf /")
            check("refused: value outside the enum", is_error, "rejected by the tool schema")
    except FileNotFoundError:
        check("server starts", False, f"{argv[0]!r} not found in PATH")
        if argv[0] == "uvx":
            print("      install uv: https://docs.astral.sh/uv/")
        else:
            print(f"      start it through uvx, run here: {command('install --hosts <alias>')}")
    except Exception as error:  # noqa: BLE001 - anything unexpected is a failed check
        check("run completed", False, str(error))
    finally:
        if client:
            client.close()

    if not host and not failures:
        print("\nNo host was contacted. Add --host <alias> for a live, read-only check.")
    print("\nRESULT:", "all checks passed" if not failures else f"{failures} check(s) failed")
    return 1 if failures else 0


def register(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser("doctor", help="check the setup declared in a repository's .mcp.json")
    parser.add_argument("--host", metavar="ALIAS", help="also run live, read-only checks against this host")
    parser.add_argument("--dir", default=".", help="repository to check (default: current directory)")
    parser.set_defaults(handler=main)


def main(args: argparse.Namespace) -> int:
    return run(Path(args.dir).resolve(), args.host)
