# Development

## Setup

```bash
uv sync                 # creates .venv with the package, the mcp SDK and pytest
uv run pytest           # offline tests: no network, no SSH
uv run servergate --help
```

Without `uv`: `python -m venv .venv`, `pip install -e . pytest`, then `pytest`.

These commands are for working on the package: they run the checkout in the project's `.venv`, with pytest. Using `servergate`, including from a checkout, goes through `uvx` as described in [install.md](install.md).

## Tests

All tests in `tests/` are offline. In `conftest.py`, every test runs with an empty home directory (no `~/.ssh/config`) and fails if it starts a real `ssh`, `scp`, `sftp` or `rsync`. The `host` fixture adds test aliases to that home and answers every `ssh` with `FakeHost`, which answers `ssh -G` and plays a small Linux host for the scripts, the batched path resolution and file reads of the Node.js tools included. The `node_host` fixture plays a Node.js host: systemd units, PM2, Passenger, processes and sockets. The tools receive `FakeHost` as their runner; code that builds its own `Inventory`, such as the command line, reaches it through `subprocess.run`. `FakeHost` recognises `ssh.RESOLVE_ALL` and `declared.READ_FILES` by their template. The sample outputs it answers with live in `tests/samples/`: the web configuration of a PHP host and of an Apache host, and the discovery, web configuration and files of a Node.js host. The files are one JSON document, so that no `package.json` in the repository looks like a manifest to a dependency scanner.

| File                 | Covers                                                                                                                                                                                  |
| -------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `test_hosts.py`      | Allowlist, root refusal, hostile host values, the `ssh` command line, audit, `~/.ssh/config` parsing, `ssh -G`, batched path resolution, per-document redaction, `SSH.read` failures    |
| `test_paths.py`      | Roots, traversal, symbolic links, secrets files, declared logs outside the roots (PM2 logs included), quoting, `grep`, context, line ranges, time windows, `.gz`                        |
| `test_scripts.py`    | Every remote script: the write tripwire, `node` and `pm2` confined to `-v` and `jlist`, every script parsed by `sh -n`, scripts run under a real local `sh`                             |
| `test_server.py`     | The tools the server lists, their parameters and schemas, its instructions, a script for every choice of every tool, the reply of a tool whose parsed read fails                        |
| `test_tools_*.py`    | One file per module of `tools/` (`sites`, `node`, `logs`, `php`, `web_server`, `system`, `capacity`, `deployed`, `wordpress`, and `declared`, which holds no tool): what each tool sends and what it returns |
| `test_confparse.py`  | Sections of a script's output, `file:line:content` lines and the others, the file of a source, `[section]` headers and `grep -n` lines, the seal of a line |
| `test_logsource.py`  | The path of a declared log: quotes, `${APACHE_LOG_DIR}`, the Apache ServerRoot, pipes, syslog, variables, wildcards, devices |
| `test_webconfig.py`  | Parsing of nginx, Apache, PHP ini and PHP-FPM lines, site-to-pool joins, the order of PHP settings, declared logs, proxy backends, Passenger, the lines of included files in their place, Plesk and cPanel PHP builds |
| `test_certificates.py` | The handshakes of `tls_certificates` from the sites (TLS addresses, the name sent, the bound), the output of `openssl`, validity dates read without the locale, the names covered, the reply |
| `test_nodeconfig.py` | Parsing of processes, sockets, Node.js installations, PM2 homes and dumps, `package.json`; the joins of `node_apps` and its replies; the logs a PM2 app writes |
| `test_systemd.py`    | Unit files and drop-ins, continuations, `ExecStart` words, where standard output and error go, journal names, cgroup units, the unit files of the services behind the websites           |
| `test_capacity.py`   | Memory, PSI, the OOM kills of the journal and of `dmesg` with what ran each, the PHP-FPM pools against the memory                                                                       |
| `test_network.py`    | Name resolution, listening sockets and their queues, connection counts, what listens where, the notes on queues, leaks and ports                                                       |
| `test_schedule.py`   | Cron lines and files, run-parts directories, timers and their services, the site of a task, its runs in the journal of cron                                                            |
| `test_ospackages.py` | dpkg and rpm packages by family, kernels, the reboot flag, services started before an upgrade of their packages, rpm not run for root                                                  |
| `test_pm2.py`        | Entries of `dump.pm2` and `pm2 jlist`, the JSON after text that `pm2` prints first                                                                                                      |
| `test_passenger.py`  | Whether Passenger settings run an application, its app root or the parent of the docroot                                                                                                |
| `test_logparse.py`   | Times of each log format (JSON lines of Node.js included), entries and time windows, error signatures, slow logs, access log fields, the local `grep` with context                      |
| `test_wpfiles.py`    | WordPress installs from the files found, `$wp_version` and header lines, the walk of an uploads directory |
| `test_packages.py`   | `composer.lock` and `installed.json` lines, npm, yarn and pnpm lockfiles, their join to `package.json` |
| `test_permissions.py` | `stat` chains of each path, the groups of each user, which component denies and why |
| `test_manifest.py`   | The host manifest, the local walk with the same exclusions and bounds, the comparison |
| `test_script.py`     | `Script.render()`: quoting, accepted types, placeholders; `SSH` refusing a script that was not rendered                                                                                 |
| `test_policy.py`     | Host patterns, readable paths and the panel roots, included files, declared logs and their rotations, the logs next to a docroot, secret file names, docroots, per-directory PHP files, application and PM2 files, WordPress, uploads and Composer files, journal units, the roots and repository directories of `drift` |
| `test_output.py`     | Secret patterns, JSON redaction, linear time on long lines, clipping, the `grep` filter, the `REFUSED` / `NOT FOUND` / `exit N` replies, the tool registry                              |
| `test_config.py`     | Environment parsing                                                                                                                                                                     |
| `test_structure.py`  | The layout rules behind the invariants of [security.md](security.md), and the offline guard                                                                                             |
| `test_install.py`    | Merging, idempotence, invalid JSON, validation, the command line                                                                                                                        |
| `test_cli.py`        | Command wiring, `serve` with an invalid configuration, `hosts`                                                                                                                          |
| `test_spec.py`       | The release spec, the `uvx` commands written and printed, the repository URL in the documentation                                                                                       |

Sixteen tests run the remote scripts under the local `sh`; they are skipped on Windows. The `sh -n` syntax check of every script runs wherever an `sh` is on `PATH`, Git Bash included. On Windows with Docker, the whole suite runs on Linux from a copy of the checkout, so the container writes nothing into it: `docker run --rm -v "<checkout>:/src:ro" ghcr.io/astral-sh/uv:python3.12-bookworm sh -c "cp -r /src /w && rm -rf /w/.venv && cd /w && uv run pytest"`.

CI runs the offline tests only on a push to `main` (`release.flow.yml`): a change to a remote script made on Windows runs those sixteen tests on Linux before it is merged. A change meant to move or rename a `Script` constant without changing its text compares the templates that `test_scripts.all_scripts()` collects, before and after: the audit log and the write tripwire read that text. A change to the text of a script calls for a live check.

## Live check

`servergate doctor` is the end-to-end test. It starts the server exactly as a repository's `.mcp.json` declares it and speaks MCP to it. Run it through `uvx` from the checkout, the way a repository runs a release.

```bash
mkdir /tmp/scratch && cd /tmp/scratch
uvx --from /path/to/servergate servergate install --hosts <alias> --source /path/to/servergate
uvx --from /path/to/servergate servergate doctor --host <alias>
```

Keep `--source`: without it, `install` pins the release tag of the checkout's version, and the check runs that release instead of your code.

`uvx` reuses its build of a local checkout until one of the `cache-keys` of `pyproject.toml` changes. They list `pyproject.toml` and `src/**/*.py`, so an edited source is rebuilt. Keep that setting: without it, the live check runs the first build, and `--reinstall` or `--refresh` do not rebuild it.

Use a host you are allowed to inspect, preferably a staging one. Record the outcome in `docs/verification.md` without identifying values.

## Adding a tool

1. Pick the module of `src/servergate/tools/` for the family of the tool, or create one and import it in `tools/__init__.py`, where the import order is the order of the tool list. A tool module never imports another one: what a second tool module needs moves to `tools/declared.py` (what the host declares) or `tools/reading.py` (the end of a log, shared bounds), which hold no tool.
2. Declare the script as a module-level `Script` constant. A choice is a `Literal` type alias and a dict of `Script`s keyed by its values; a value from the agent is a `{placeholder}` filled by `render()`.
3. Write the function: `@tool`, first parameter `ctx: Context`, then the parameters the agent sends. Its docstring is what the agent reads: say what it answers and when to prefer another tool. An opt-in tool is `@tool(enabled=...)`, a predicate on the `Config`.
4. Call `ctx.ssh.text()` for output returned as it is, `ctx.ssh.read()` for an output the tool parses (it raises `Failed`), `ctx.ssh.resolve()` then a `policy` check for a path. Raise `Refused` or `NotFound`; never return their text yourself.
5. Write its offline tests in `tests/test_tools_<module>.py`, then go through the checklist in [security.md](security.md).
6. Update the tool tables in `README.md` and `docs/architecture.md`.

The server, `servergate doctor`, the write tripwire, the schema tests and the parameter check read the registry: there is no list of tools to update.

## Adding a command

Add a module to `src/servergate/commands/` with `register(subparsers)`, which adds its parser and sets `handler=main`, and `main(args)`, which returns the exit code. List it in `COMMANDS` in `cli.py`. Import a heavy dependency, such as the mcp SDK, inside `main` so the other commands do not pay for it.

## Conventions

- Code, comments and documentation in English.
- Two runtime dependencies (`mcp`, `tzdata`). Ask before adding another.
- Remote scripts are POSIX `sh`: no arrays, no `[[ ]]`, no process substitution.
- A reply that is not data starts with `REFUSED`, `NOT FOUND` or `exit N`.
- Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/): they choose the next version and write the changelog.
- `REPOSITORY` in `src/servergate/__init__.py` is the only place in the code that names where servergate is published. Moving the repository means changing it, then the documents `test_spec.py` lists.

## Releasing

Releases are automatic. Every push to `main` runs [`.github/workflows/release.flow.yml`](../.github/workflows/release.flow.yml): the offline tests, then [Commitizen](https://commitizen-tools.github.io/commitizen/) `cz bump`, configured under `[tool.commitizen]` in `pyproject.toml`. It reads the commits since the last `vX.Y.Z` tag:

| Commits since the last tag                                    | Next version                                   |
| ------------------------------------------------------------- | ---------------------------------------------- |
| `fix:`, `perf:`, `refactor:`                                  | Patch                                          |
| `feat:`                                                       | Minor                                          |
| `feat!:` or any `type!:`, or a `BREAKING CHANGE:` footer      | Minor while the major version is 0, then major |
| Only other types: `docs:`, `test:`, `ci:`, `build:`, `chore:` | No release                                     |

A non-conventional message is ignored: its change ships with the next release, unlisted. With squash merges, only the squashed commit's message counts, usually the pull request title.

On a release, the workflow:

1. sets the version in `pyproject.toml`, `uv.lock` and `src/servergate/__init__.py`, and writes the new section of `CHANGELOG.md`;
2. commits `bump: version A → B` on `main` and tags `vB`;
3. pushes both, then publishes the GitHub release with that section as its notes.

Never edit the version or `CHANGELOG.md` by hand. After a release, merge `main` back into `develop` so that it carries the bump commit, then run a live `doctor` against the new tag and record it in `docs/verification.md`.

The workflow pushes to `main` with `GITHUB_TOKEN`: a branch protection rule or ruleset on `main` must let GitHub Actions push, or the release job fails after the tests.

To preview the next release from a checkout: `uvx --from commitizen==4.20.1 cz bump --dry-run --yes --changelog-to-stdout`. The dry run prints the new section twice: once as release notes, once as the file preview.

Leaving 0.x is a decision: remove `major_version_zero` from `pyproject.toml`, and the next breaking change releases 1.0.0.
