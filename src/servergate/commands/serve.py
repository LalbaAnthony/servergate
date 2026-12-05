"""`servergate serve`: run the MCP server on stdio. This is what .mcp.json starts."""
from __future__ import annotations

import argparse
import sys

from servergate.config import Config, ConfigError


def register(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser("serve", help="run the MCP server on stdio (what .mcp.json starts)")
    parser.set_defaults(handler=main)


def main(_: argparse.Namespace) -> int:
    from servergate.server import create_server  # the mcp SDK is imported by this command only

    try:
        config = Config.from_env()
    except ConfigError as error:
        print(f"servergate: {error}", file=sys.stderr)
        return 2
    create_server(config).run()  # stdio
    return 0
