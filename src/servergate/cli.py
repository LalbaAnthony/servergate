"""Command line: servergate serve | install | doctor | hosts."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from servergate import SPEC, __version__, command
from servergate.config import Config, ConfigError, split_list


def cmd_serve(_: argparse.Namespace) -> int:
    from servergate.tools import create_server

    try:
        config = Config.from_env()
    except ConfigError as error:
        print(f"servergate: {error}", file=sys.stderr)
        return 2
    create_server(config).run()  # stdio
    return 0


def cmd_install(args: argparse.Namespace) -> int:
    from servergate.install import InstallError, Options, install, validate

    opts = Options(hosts=list(split_list(args.hosts)), extra_roots=args.read_root, wp_docroots=args.wp_docroot,
                   allow_root=args.allow_root, permissions=not args.no_permissions, deny_ssh=args.deny_ssh,
                   source=args.source)
    try:
        notes = validate(opts)
        written = install(Path(args.dir).resolve(), opts)
    except (InstallError, ConfigError) as error:
        print(f"servergate install: {error}", file=sys.stderr)
        return 1
    print("\n".join(notes + written))
    print("\nNext:"
          "\n  1. live, read-only check of this setup:"
          "\n     " + command("doctor --host <alias>", opts.spec) +
          "\n  2. restart Claude Code in this folder and approve the 'servergate' server")
    return 0


def cmd_doctor(args: argparse.Namespace) -> int:
    from servergate.doctor import main as doctor

    return doctor(args.dir, args.host)


def cmd_hosts(_: argparse.Namespace) -> int:
    from servergate.ssh import SSH, ssh_config_aliases

    ssh = SSH(Config())
    aliases = ssh_config_aliases()
    for alias in aliases:
        effective = ssh.effective(alias)
        user = effective.get("user", "?")
        print(f"{alias:32} {user}@{effective.get('hostname', '?')}{'   (root login)' if user == 'root' else ''}")
    if not aliases:
        print("no Host alias found in ~/.ssh/config", file=sys.stderr)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="servergate",
        description="Typed, scoped, read-only access to PHP/WordPress servers for coding agents, over SSH.")
    parser.add_argument("--version", action="version", version=f"servergate {__version__}")
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("serve", help="run the MCP server on stdio (what .mcp.json starts)").set_defaults(run=cmd_serve)

    p = sub.add_parser("install", help="configure a repository so its agent can use servergate")
    p.add_argument("--hosts", required=True, metavar="ALIAS[,ALIAS...]",
                   help="ssh aliases (or glob patterns) this repository may inspect")
    p.add_argument("--read-root", action="append", default=[], metavar="DIR",
                   help="extra readable directory on the hosts, e.g. an application log folder (repeatable)")
    p.add_argument("--wp-docroot", action="append", default=[], metavar="DIR",
                   help="enable the wordpress tool for this docroot (repeatable); WP-CLI runs the site's code")
    p.add_argument("--allow-root", action="store_true", help="accept aliases that log in as root")
    p.add_argument("--no-permissions", action="store_true",
                   help="do not add the allow rule: Claude Code will ask before each tool call")
    p.add_argument("--deny-ssh", action="store_true",
                   help="also deny raw ssh, scp, sftp and rsync commands in this repository")
    p.add_argument("--source", metavar="SPEC",
                   help=f"package spec the server starts from with `uvx --from` (a git URL or a path); "
                        f"default: the release tag of this version, {SPEC}")
    p.add_argument("--dir", default=".", help="repository to configure (default: current directory)")
    p.set_defaults(run=cmd_install)

    p = sub.add_parser("doctor", help="check the setup declared in a repository's .mcp.json")
    p.add_argument("--host", metavar="ALIAS", help="also run live, read-only checks against this host")
    p.add_argument("--dir", default=".", help="repository to check (default: current directory)")
    p.set_defaults(run=cmd_doctor)

    sub.add_parser("hosts", help="list the aliases of ~/.ssh/config with their login user").set_defaults(run=cmd_hosts)

    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 2
    return args.run(args)


if __name__ == "__main__":
    sys.exit(main())
