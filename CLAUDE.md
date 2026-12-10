# servergate

An MCP server that gives a coding agent typed, scoped access to PHP/WordPress and Node.js servers over SSH (production, staging or development), with nothing installed on the server. This release is read-only. This repository is the product itself: a Python package with a `servergate` command.

## Commands

| Goal                                  | Command                                                                       |
| ------------------------------------- | ----------------------------------------------------------------------------- |
| Install dependencies                  | `uv sync`                                                                     |
| Offline tests (no network, no SSH)    | `uv run pytest`                                                               |
| Run the CLI from the checkout         | `uv run servergate --help`                                                    |
| Live check of a configured repository | `uvx --from <spec> servergate doctor --host <alias>`, run in that repository  |
| Preview the next release              | `uvx --from commitizen==4.20.1 cz bump --dry-run --yes --changelog-to-stdout` |

## Layout

- `src/servergate/__init__.py`: version, `REPOSITORY` (the only place that names where servergate is published), `SPEC` (its release tag), `SERVER_NAME` and `command()` for printed `uvx` lines.
- `src/servergate/config.py`: `SERVERGATE_*` environment parsing only.
- `src/servergate/policy.py`: every refusal rule: hosts, readable roots (the configuration directories of Plesk and cPanel included), the files an include line leads to, declared logs outside them and the logs next to a docroot, secret file names, docroots, per-directory PHP files, Node.js application and PM2 files, the WordPress, uploads and Composer files of a docroot, journal units (Node.js services and `SITE_SERVICES`, the services behind the websites, with their aliases), the roots and repository directory `drift` compares.
- `src/servergate/inventory.py`: aliases from `~/.ssh/config` and `ssh -G`; never connects.
- `src/servergate/script.py`: `Script` constants and `render()`, the only way a value enters a remote script.
- `src/servergate/ssh.py`: the single place a remote command runs (`SSH.text`, `SSH.read` for an output a tool parses, `SSH.resolve`, `SSH.resolve_all` for a batch of paths in one connection), audit log.
- `src/servergate/output.py`: `Refused`, `NotFound`, `exit N` and `Failed`, the limits `MAX_OUTPUT` (a reply) and `PARSE_LIMIT` (what `SSH.read` hands to a parser), redaction (JSON-aware for a JSON document), clipping, the local `grep` filter.
- `src/servergate/confparse.py`: the shapes of what the reading scripts print (`@@ <name>` sections, `file:line:content` lines, `grep -n` lines, `[section]` headers, `SEAL`, the `|` that ends each line of the deployed-code scripts and of the include expansion so that a line the redaction masked is told apart), for `webconfig.py`, `certificates.py`, `systemd.py`, `nodeconfig.py`, `wpfiles.py`, `packages.py`, `permissions.py`, `manifest.py`, `schedule.py`, `ospackages.py`, `tools/declared.py`, `tools/node.py`, `tools/deployed.py` and `tools/capacity.py`; never connects.
- `src/servergate/logsource.py`: `DeclaredLog`, a log file that a configuration line names, and where it is on the host, for `webconfig.py`, `nodeconfig.py`, `tools/declared.py` and `tools/logs.py`; never connects.
- `src/servergate/webconfig.py`: parses nginx, Apache, PHP ini and PHP-FPM lines, with the lines of the files their include lines led to in their place, into sites, pools, proxy backends, Passenger settings, declared logs and the order of PHP settings, for `nodeconfig.py`, `certificates.py`, `tools/declared.py`, `tools/sites.py`, `tools/logs.py` and `tools/node.py`; never connects.
- `src/servergate/nodeconfig.py`: parses what `tools/node.py` and `tools/declared.py` read (processes, sockets, Node.js installations, PM2 homes and dumps, `package.json`) and joins it into applications, their declared logs and roots; never connects.
- `src/servergate/systemd.py`: systemd unit files with their drop-ins, where a unit's standard output and error go, the unit of a cgroup, the unit files of the services behind the websites with the unit each resolves to (alias, masked); never connects.
- `src/servergate/pm2.py`: the entries of `dump.pm2` and `pm2 jlist`; never connects.
- `src/servergate/passenger.py`: Passenger's setting keys, whether settings run an application and from which root, for `webconfig.py` and `nodeconfig.py`.
- `src/servergate/logparse.py`: reads log lines locally (times, JSON lines included, error signatures, access log fields) for `tools/reading.py`, `tools/files.py`, `tools/logs.py`, `tools/node.py`, `tools/capacity.py`, `wpfiles.py`, `certificates.py`, `capacity.py`, `schedule.py` and `ospackages.py`; never connects.
- `src/servergate/wpfiles.py`: WordPress installs of a docroot from the files found, their version and header lines, the walk of an uploads directory, for `tools/deployed.py`; never connects.
- `src/servergate/packages.py`: the `name` and `version` lines of Composer files and the top-level entries of npm, yarn and pnpm lockfiles, joined to `package.json`, for `tools/deployed.py`; never connects.
- `src/servergate/permissions.py`: the mode, owner and group of each component of a path against a user and its groups, and the paths PHP writes, for `tools/deployed.py`; never connects.
- `src/servergate/manifest.py`: the size and SHA-256 of each file of a deployed directory, the same walk of the local repository, their comparison, for `tools/deployed.py`; never connects to a host.
- `src/servergate/certificates.py`: the handshakes of `tls_certificates` from the parsed sites (name sent, address, port), what `openssl` printed, the reply, for `tools/sites.py`; never connects.
- `src/servergate/capacity.py`: the OOM kills of the kernel messages (journal or `dmesg`) and what ran each one, PSI, `/proc/meminfo`, the PHP-FPM pools measured against the memory, for `tools/capacity.py`; never connects.
- `src/servergate/network.py`: name resolution, listening sockets and their accept queues, connection counts by state and port, joined to pools, Node.js applications and sites, for `tools/capacity.py`; never connects.
- `src/servergate/schedule.py`: cron lines and files, run-parts directories, systemd timers and their services, the site of each task and its runs in the journal of cron, for `tools/system.py`; never connects.
- `src/servergate/ospackages.py`: the packages of the web stack (dpkg or rpm), the kernels, the reboot flag, the services started before an upgrade of their packages, for `tools/system.py`; never connects.
- `src/servergate/tools/`: one module per family of MCP tools, each with its `Script` constants; `registry.py` holds `@tool`. Three modules hold no tool: `active_lines.py` (the shell code that prints the active lines of configuration files, for `declared.py`, `php.py` and `web_server.py`), `declared.py` (the web configuration and the files its include lines lead to, with `follow_includes`, systemd units, PM2 homes and the files they name, read by several tools, the paths a fixed pattern finds under a declared directory with `matching`, `expand` and `accept`, and `readable()`, the path rule of the file tools) and `reading.py` (the scan of the end of a log, the shared bounds). A tool module imports them, never another tool module.
- `src/servergate/server.py`: the MCP server built from the registry.
- `src/servergate/commands/`: one module per CLI command (`serve`, `install`, `doctor`, `hosts`); `cli.py` wires them.
- `tests/`: offline tests, one file per module, `test_tools_<module>.py` for a module of `tools/`; `test_scripts.py` holds the write tripwire and the scripts run under `sh`, `test_server.py` the registry as the server lists it. `conftest.py` holds the fake host (its clock, small `tail`/`head`/`grep`/`gzip -dc` pipelines, `ssh.RESOLVE_ALL`, `declared.READ_FILES`, the include scripts `declared.INCLUDE_MATCHES` and `INCLUDED_LINES`, and `sites.TLS_HANDSHAKES` recognised by their template), the offline guard and the fixtures; `tests/samples/` the outputs they answer with (the configuration read by `sites`, a Node.js host for `node_host`). `test_structure.py` checks the layout rules below.
- `.github/workflows/`: `release.flow.yml` runs `tests.inc.yml`, then releases on every push to `main`.
- `docs/`: install, architecture, security, development, verification.
- `ROADMAP.md`: features not built yet. A change that builds one removes it from the file in the same change.

## Invariants

The SSH account keeps all its rights on the server. The code in `script.py`, `ssh.py`, `policy.py` and `tools/` is the only barrier. Full list and checklist: `docs/security.md`.

1. No tool accepts a command, a fragment of one, or an option.
2. Every remote script is a module-level `Script` constant; `SSH` runs nothing else.
3. A variable part is a `Literal` choosing among constants, or a value given to `Script.render()`: a bounded `int`, or a `str` it quotes.
4. No host is reachable unless `SERVERGATE_HOSTS` allows it; root logins are refused by default.
5. A path is resolved on the host, checked, and only the resolved path is read.
6. Every returned output goes through `SSH.text()` or `SSH.read()`.
7. A script creates nothing on the host. Tools that run application code are off by default.

## Do not

- Do not run `ssh`, `scp`, `sftp` or `rsync` against a real host yourself. Use `uvx --from <checkout> servergate doctor` in a scratch repository (`docs/development.md`).
- Do not pick a real host on your own: the user names it.
- Do not put a real alias, address, user name or server output in code, tests, docs or commit messages. Use `acme-prod` and `203.0.113.x`.
- Do not add a tool, widen the readable roots or relax a refusal without the checklist in `docs/security.md`.
- Do not edit the forbidden list of `test_no_script_writes_or_calls_an_impure_command` to make a test pass.
- Do not add a runtime dependency without asking.
- Do not edit the version, `CHANGELOG.md` or a `vX.Y.Z` tag by hand: the release workflow owns them.
- Do not write the repository URL anywhere in the code but `REPOSITORY`; print commands through `command()`.

## Conventions

- Code, comments and documentation in English.
- Commit messages follow Conventional Commits: they choose the next version and write the changelog. A change that breaks the CLI or `.mcp.json` contract takes `!`.
- User-facing documentation runs `servergate` through `uvx --from <spec>` only; `install` pins the release tag by default. Never document `uv tool install` or a `servergate` found on `PATH`. `uv sync` and `uv run` are for working on the package.
- A live check from a checkout passes `--source <checkout>`; without it, `install` pins the last release and the check tests that instead.
- Keep `src/**/*.py` in the `cache-keys` of `pyproject.toml`: without it, `uvx --from <checkout>` runs a stale build.
- Python 3.10 or later. Remote scripts are POSIX `sh`.
- Every change to `script.py`, `ssh.py`, `policy.py` or `tools/` comes with an offline test.
- A reply that is not data starts with `REFUSED`, `NOT FOUND` or `exit N`: raise `Refused` or `NotFound` below a tool, never return the text yourself. A tool that parses an output reads it with `SSH.read`, which raises `Failed`; never test the text for `exit` (`test_structure.py` fails on it).
- A new tool is a function decorated with `@tool` in a module of `tools/`, imported in `tools/__init__.py`; nothing else lists tools.
- When behaviour changes, update `README.md` and `docs/architecture.md` (the release writes `CHANGELOG.md`); record what you ran in `docs/verification.md`.
