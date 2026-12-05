"""`servergate hosts`: the aliases of ~/.ssh/config with the user and address `ssh -G` resolves them to."""
from __future__ import annotations

import argparse
import sys

from servergate.inventory import Inventory


def register(subparsers: argparse._SubParsersAction) -> None:
    parser = subparsers.add_parser("hosts", help="list the aliases of ~/.ssh/config with their login user")
    parser.set_defaults(handler=main)


def main(_: argparse.Namespace) -> int:
    inventory = Inventory()
    aliases = inventory.aliases()
    for alias in aliases:
        info = inventory.describe(alias)
        print(f"{alias:32} {info.where}{'   (root login)' if info.is_root else ''}")
    if not aliases:
        print("no Host alias found in ~/.ssh/config", file=sys.stderr)
    return 0
