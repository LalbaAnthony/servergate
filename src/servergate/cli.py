"""Command line: servergate serve | install | doctor | hosts. Each command is a module of servergate.commands."""
from __future__ import annotations

import argparse
import sys

from servergate import __version__
from servergate.commands import doctor, hosts, install, serve

COMMANDS = (serve, install, doctor, hosts)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="servergate",
        description="Typed, scoped, read-only access to PHP/WordPress and Node.js servers for coding agents, over SSH.")
    parser.add_argument("--version", action="version", version=f"servergate {__version__}")
    subparsers = parser.add_subparsers(dest="command")
    for command in COMMANDS:
        command.register(subparsers)

    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 2
    return args.handler(args)


if __name__ == "__main__":
    sys.exit(main())
