# servergate

An MCP server that gives a coding agent typed, scoped access to PHP/WordPress servers over SSH: production, staging or development. This release is read-only. Nothing is installed on the server: the agent gets typed tools ("which PHP settings does the site run with?"), never a shell.

Status: early releases, from 0.1.0 on. Each push to `main` publishes a release whose version and [CHANGELOG.md](CHANGELOG.md) section come from the Conventional Commits. See [docs/verification.md](docs/verification.md) for what has and has not been tested.

## Why

On hand-built PHP hosting, the server configuration is often what breaks production, and an agent working in the Git repository cannot see it. Giving the agent SSH would also give it write access. `servergate` gives it answers instead:

- every tool runs a fixed command; no parameter can carry a command;
- a repository reaches only the hosts it was given, and never a root login unless you say so;
- secrets files are refused by name, and output is redacted on the way back.

The SSH account itself keeps all its rights. The filter in this package is the only barrier: read [docs/security.md](docs/security.md) before relying on it.

## Quick start

You need an `ssh` client, [`uv`](https://docs.astral.sh/uv/), and a `Host` alias in `~/.ssh/config` for the server. Nothing else is installed: every command runs through `uvx`, which fetches `servergate` from Git and keeps the build in uv's cache.

macOS, Linux, WSL or Git Bash:

```sh
# once per repository whose agent should see the servers
cd /path/to/client-repo
SPEC=git+https://github.com/LalbaAnthony/servergate.git@main   # the latest release

uvx --from "$SPEC" servergate hosts                            # the aliases you have, and their login user
uvx --from "$SPEC" servergate install --hosts acme-preprod,acme-prod
uvx --from "$SPEC" servergate doctor --host acme-preprod       # live, read-only check
```

Windows PowerShell:

```powershell
# once per repository whose agent should see the servers
cd C:\path\to\client-repo
$SPEC = "git+https://github.com/LalbaAnthony/servergate.git@main"   # the latest release

uvx --from "$SPEC" servergate hosts                            # the aliases you have, and their login user
uvx --from "$SPEC" servergate install --hosts "acme-preprod,acme-prod"
uvx --from "$SPEC" servergate doctor --host acme-preprod       # live, read-only check
```

Restart Claude Code in that repository and approve the `servergate` server. Then ask: "Which `memory_limit` does the site run with on acme-preprod?"

`servergate install` writes three things into the repository: the server declaration in `.mcp.json`, a permission rule in `.claude/settings.json`, and a short section in `CLAUDE.md` telling the agent which hosts it has. `.mcp.json` pins the release tag of the code that ran `install`, `uvx --from git+https://github.com/LalbaAnthony/servergate.git@vX.Y.Z servergate serve`, so the repository keeps that release until someone upgrades it. Details, options, version pinning and upgrades: [docs/install.md](docs/install.md).

## Tools

| Tool                 | Answers                                                                                         |
| -------------------- | ----------------------------------------------------------------------------------------------- |
| `list_hosts`         | Which hosts can this repository inspect?                                                        |
| `host_overview`      | What runs there: OS, web servers, PHP versions, where the configuration lives                   |
| `system`             | OS release, disk, memory, crontab, listening ports, top processes                               |
| `php_cli`            | Command-line PHP: version, modules, ini files, `php -i`                                         |
| `php_ini`            | The PHP directives the website runs with (FPM pools or Apache module), as `file:line:directive` |
| `web_server_config`  | Active nginx or Apache configuration lines, and enabled Apache modules                          |
| `list_dir`           | What is in a configuration or log directory                                                     |
| `read_config_or_log` | The end of a file, or the lines containing a string                                             |
| `wordpress`          | WP-CLI read queries. Off by default, experimental                                               |

`php_ini`, `php_cli` and `web_server_config` take a `grep` argument, so the agent pulls one directive instead of two thousand lines.

## Configuration

`servergate install` writes these variables into `.mcp.json`. You rarely edit them by hand.

| Variable                 | Meaning                                                            | Default                                 |
| ------------------------ | ------------------------------------------------------------------ | --------------------------------------- |
| `SERVERGATE_HOSTS`       | Aliases or glob patterns this repository may reach                 | none: no host is reachable              |
| `SERVERGATE_ALLOW_ROOT`  | `1` accepts aliases that log in as root                            | refused                                 |
| `SERVERGATE_EXTRA_ROOTS` | Extra readable directories, such as an application's log folder    | none                                    |
| `SERVERGATE_WP_DOCROOTS` | Docroots the `wordpress` tool may use; setting it enables the tool | tool disabled                           |
| `SERVERGATE_AUDIT`       | Path of the local audit log                                        | `~/.local/state/servergate/audit.jsonl` |

## Documentation

- [docs/install.md](docs/install.md): machine setup, per-repository setup, removal, troubleshooting.
- [docs/architecture.md](docs/architecture.md): how a call travels, modules, tool reference.
- [docs/security.md](docs/security.md): threat model, invariants, known limits.
- [docs/development.md](docs/development.md): tests, adding a tool, releasing.
- [docs/verification.md](docs/verification.md): what was tested, where, and what was not.

No license has been chosen yet.
