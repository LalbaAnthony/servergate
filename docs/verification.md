# Verification

What was actually run, where, and what was not. Update this file with every release.

## Unreleased, Windows developer machine, 5 December 2026

Environment: Windows 11, uv 0.13.13, CPython 3.14.6. No host contacted, no `doctor` run, and the `git+https://github.com/...` spec now used throughout the documentation was not run.

| Run                                                                                             | Result                                                                     |
| ----------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------- |
| `uv run pytest`                                                                                 | 119 passed, 3 skipped (the POSIX `sh` tests, skipped on Windows by design) |
| `uvx --from <copy of the checkout> servergate --version`, before `cache-keys`                   | `0.1.0`                                                                    |
| The same after editing `__version__` in the source                                              | Still `0.1.0`: the first build was reused                                  |
| The same with `--reinstall`                                                                     | Ignored by `uvx`, with a warning; still `0.1.0`                            |
| The same with `--refresh`, `--refresh-package servergate`, or after `uv cache clean servergate` | Still `0.1.0`                                                              |
| The same with `--no-cache`                                                                      | The edited version                                                         |
| With `cache-keys` on `pyproject.toml` and `src/**/*.py`, then a second edit                     | The edited version, without any flag                                       |

### `sites`, `php_effective`, `host_overview` fields, routing directives left unmasked, `install` section

| Run                                                                                                   | Result                                                                                              |
| ----------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- |
| `uv run pytest`, `mcp` 2.3.0                                                                          | 252 passed, 3 skipped (the POSIX `sh` tests, skipped on Windows by design)                         |
| `uv run --with "mcp>=1.30,<2" pytest`                                                                 | 252 passed, 3 skipped                                                                               |
| `uvx ruff check --select F,E9 src tests`                                                              | No finding                                                                                          |
| Templates of `WEB_SERVER['nginx']` and `WEB_SERVER['apache']` against the previous commit             | Identical after moving their file lists to constants                                                |
| Rendered `OVERVIEW`, `CONFIGURATION` and both `PER_DIRECTORY` scripts under Git Bash `sh` on Windows  | Exit 0; `NOT FOUND` for the missing web server and PHP files; `@@ absent` for a missing file; the `.htaccess` script keeps only `php_value` and `php_flag` lines; a directory given as the file exits 1 |

Not run: `servergate doctor` against any host; `sites` and `php_effective` against a real nginx, Apache or PHP-FPM configuration (only the samples in `tests/conftest.py`); the RHEL layout and hosting panels on a real host.

### `logs`, `log_summary`, `read_config_or_log` reading modes, declared logs outside the roots

| Run                                                                                                   | Result                                                                                              |
| ----------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- |
| `uv run pytest`, `mcp` 2.3.0                                                                          | 353 passed, 5 skipped (the POSIX `sh` tests, skipped on Windows by design)                         |
| `uv run --with "mcp>=1.30,<2" pytest`                                                                 | 353 passed, 5 skipped                                                                               |
| `uvx ruff check --select F,E9 src tests`                                                              | No finding                                                                                          |
| `output.redact` over 20,000 generated access log lines (5.8 MB) and 7,000 PHP fatal errors (2.3 MB)   | 0.73 s and 0.31 s: the reason for the 20,000-line cap of `log_summary` and `since_minutes`          |
| Rendered `LOG_FILES` under Git Bash `sh` on Windows, on a fixture tree                                | Exit 0; clock line; regular files and directories of the root three levels deep; a missing root skipped; for a declared log outside the root, only the files whose name starts with it; `@@ absent` for a declared log whose directory is missing |
| Rendered `READ_RANGE`, `SCAN_FILE`, `SEARCH_CONTEXT` and the five `GZIP` scripts under Git Bash `sh`  | The expected lines; `--`-free context of one group; a file that is not gzip exits 1 with gzip's message |

Not run: any of these tools against a real host or real logs (only the samples in the tests); the `[ -r ]` and `[ -x ]` permission marks of `LOG_FILES`, which Windows does not exercise; `stat -c` of BusyBox; logs of a hosting panel declared outside `/var/log`.

### `tzdata` dependency, `logs` in the `install` section

| Run                                                                                                   | Result                                                                                              |
| ----------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- |
| `uv lock` after adding `tzdata` to `pyproject.toml`                                                   | `tzdata` 2026.6 added; uv 0.13.13 rewrote the lock at revision 5                                    |
| `uv run pytest`, `mcp` 2.3.0, with `tzdata`                                                           | 355 passed, 5 skipped                                                                               |
| `uv run --with "mcp>=1.30,<2" pytest`                                                                 | 355 passed, 5 skipped                                                                               |
| `tests/test_logparse.py` in an isolated environment without `tzdata` (`uv run --isolated --no-project`) | The two named-zone cases (`America/New_York`, `Europe/Paris` in summer) fail, read as the server's offset; with `tzdata` they pass |
| `uvx ruff check --select F,E9 src tests`, `uv lock --check`                                           | No finding; lock up to date                                                                         |

Not run: `install` in a real repository with the new `CLAUDE.md` section (only `tests/test_install.py`); a Linux or macOS machine, where the system's database comes before `tzdata`.

### Release spec and release pipeline

| Run                                                                                   | Result                                                                               |
| ------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------ |
| `uv run pytest` after `REPOSITORY`, `SPEC` and the default `--source`                 | 127 passed, 3 skipped                                                                |
| `uv lock --check` with `[tool.commitizen]` added                                      | Lock up to date                                                                      |
| `cz bump --dry-run --changelog-to-stdout` (commitizen 4.20.1), history since `v0.1.0` | `0.1.0 → 0.1.1` from the one `fix:` commit; bump messages on stderr, notes on stdout |
| The same with the hand-written `## 0.1.0` heading                                     | Regenerated `v0.1.0`; renaming the heading to `## v0.1.0 (2026-12-05)` fixed it      |
| Tag `v0.1.0` on the 0.1.0 commit of `main`, pushed                                    | Present on `origin`                                                                  |

Not run: the release workflow itself on GitHub, `actionlint` on the workflow files, and a bump that writes and commits (only dry runs).

### Package layout: `script.py`, tool registry, `policy.py`, `inventory.py`, `commands/`

| Run                                                                                                  | Result                                                                    |
| ---------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------- |
| `uv run pytest`, `mcp` 2.3.0                                                                         | 182 passed, 3 skipped                                                     |
| `uv run --with "mcp>=1.30,<2" pytest`                                                                | `mcp` 1.30.0: 182 passed, 3 skipped                                       |
| `uvx ruff check --select F,E9 src tests`                                                             | No finding                                                                |
| `uv run servergate --help`, `install --help`, `doctor --help`, `--version`                           | The four commands with their options; `servergate 0.1.0`                  |
| Text of the script tables, `OVERVIEW` and the active-lines fragments against the previous `tools.py` | Identical; `readlink`, `ls`, `grep`, `tail` and `wp` are pinned by tests  |

Not run: `servergate doctor`, against any host; `uvx --from <checkout>`; the three POSIX `sh` script tests (skipped on Windows).

### Node.js tools: `node_apps`, `node_runtime`, `journal`, `pm2_status`, Node.js sources in `sites`, `logs` and `log_summary`, 7 December 2026

| Run                                                                                                   | Result                                                                                              |
| ----------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- |
| `uv run pytest`, `mcp` 2.3.0                                                                          | 568 passed, 8 skipped (the POSIX `sh` tests, skipped on Windows by design)                         |
| `uv run --with "mcp>=1.30,<2" pytest`                                                                 | `mcp` 1.30.0: 568 passed, 8 skipped                                                                 |
| `uvx ruff check --select F,E9 src tests`, `uv lock --check`                                           | No finding; lock up to date                                                                         |
| `test_every_script_parses_under_sh`: `sh -n` of every rendered `Script` constant, Git Bash `sh`       | 47 scripts parsed, none run                                                                         |
| `output.redact` on a 300,000-character word after a key name, before the bounded key tail             | 209 s; the eight long-word cases of `test_output.py` now pass under their 2 s bound                 |
| `redact_document` on 120,000 lines that open a JSON array or object                                   | Under the 2 s bound of `test_output.py`: only the first 20 lines are tried as the start of a document |

Not run: `servergate doctor` against a Node.js host; `install` in a real repository with the Node.js lines of the `CLAUDE.md` section and the new server instructions (only `tests/test_install.py` and `tests/test_tools.py`); `node_apps`, `node_runtime`, `journal` and `pm2_status` against a real systemd, PM2 or Passenger (only the samples in `tests/conftest.py`); the eight POSIX `sh` tests, which run the discovery, batch, `pm2_status` and overview scripts (CI only); `ps -o user:32`, `journalctl --since 'N min ago'` and `pm2 jlist` on a real host; the `node -v` ownership check of `host_overview`; Plesk, cPanel and CloudLinux Node.js layouts.

### Live check of the Node.js tools, Debian 13 development host, 7 December 2026

Environment: Windows 11, uv 0.13.13, CPython 3.14.6 (64-bit), OpenSSH 10.2p1 client. Host: Debian 13, Apache with PHP-FPM from 5.6 to 8.6, several Node.js versions installed by `n`, a PM2 daemon of root started by its systemd unit, a Node.js process in a Docker container, Node.js processes in a login session; an unprivileged login user, not in `adm` nor `systemd-journal`. The tools were called through MCP, with the client of `doctor`, from a scratch directory.

| Run                                                                                                   | Result                                                                                              |
| ----------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- |
| `uvx --from <checkout> servergate install --hosts <alias> --source <checkout>`, then `doctor --host <alias>` | All 17 checks passed, the two `journal` refusals included                                     |
| `host_overview`                                                                                       | The node of the login `PATH` with its version, `pm2 daemons running: 1`, the hosting panel          |
| `node_runtime`                                                                                        | The system installation and every `n` version, with the version `node -v` gave and global packages |
| `node_apps`, first run                                                                                | Every process started in the terminal of an editor written in Node.js was grouped under the editor's server, with the site that proxies to the development server: fixed, a terminal's shell now starts a new application |
| `node_apps` after the fix                                                                             | The PM2 daemon of root with its systemd unit and the reason its sockets and dump are not shown; the container process; the development server as its own application, with its root, node version, sockets and the Apache site that proxies to it; the editor's processes apart; command line tokens redacted |
| `sites`, `logs`                                                                                       | The Apache sites with their PHP-FPM pools and proxies; `logs` names the PM2 service among the journal units |
| `pm2_status`, with `SERVERGATE_PM2_STATUS=1`                                                          | No `pm2` run: the only daemon belongs to root, and the login user's PM2 home has no pid file        |
| `journal` on the PM2 service, by lines and with `since_minutes`                                       | journalctl's notice that the login user may not read the system journal, then `-- No entries --`; `--since 'N min ago'` accepted |
| `journal` on a service that does not start Node.js                                                    | `REFUSED`                                                                                           |
| `ps -ww -eo pid,ppid,etimes,rss,user:32,args`                                                         | Accepted by Debian 13's procps                                                                      |

Observations:

- `uvx` picked a 32-bit Python 3.14 installed on the Windows machine, for which `cryptography`, a dependency of `mcp`, has no wheel: the build failed before `servergate` started. `UV_PYTHON` set to the 64-bit interpreter fixed it; `doctor` passes its environment to the server it starts.
- journalctl's "Pass -q to turn off this notice" comes back as "Pass [REDACTED] to turn off this notice": the redaction reads `Pass` as a key name.
- PM2 shortens the process title of its modules itself: `ps -ww` does not cut it.
- A development server run by `concurrently` from the root of a repository whose `package.json` files sit in subdirectories gets `none of package.json, .nvmrc, .node-version` for that root.

Not run: a Node.js application in a systemd unit or a PM2 dump the login user can read, Passenger, `pm2 jlist` against a daemon of the login user, `log_summary` on a Node.js log, the journal of a unit the login user may read.

### Fixes from the review of the Node.js code, 8 December 2026

| Run                                                                                                   | Result                                                                                              |
| ----------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- |
| `uv run pytest`, `mcp` 2.3.0                                                                          | 585 passed, 8 skipped (the POSIX `sh` tests, skipped on Windows by design)                          |
| `uv run --with "mcp>=1.30,<2" pytest`                                                                 | `mcp` 1.30.0: 585 passed, 8 skipped                                                                 |
| `uvx ruff check --select F,E9 src tests`, `uv lock --check`                                           | No finding; lock up to date                                                                         |
| `test_every_script_parses_under_sh`: `sh -n` of every rendered `Script` constant, Git Bash `sh`       | 47 scripts parsed, none run; no script text changed                                                 |
| `read_config_or_log` with `from_line=2`, fake host, a file whose second line starts with `exit 0`     | Before the fix: the lines returned unnumbered, read as a failed command. After: numbered            |
| `read_config_or_log` with `from_line=10**40`, fake host                                               | Before the fix: `tail -n +` and the 41 digits sent to the host. After: `tail -n +1000000000`        |

Not run: any host; `journal` on a name that is both a system and a user service of a real systemd; `node_apps` and `logs` on a real unit with `StandardOutput=append:` and no `StandardError=`; the eight POSIX `sh` tests (CI only, and no script changed).

### Refactoring lot 1: failures raised by `SSH.read`, branch `refactor/node-foundations`, 8 December 2026

| Run                                                                                                   | Result                                                                                              |
| ----------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- |
| `uv run pytest`, `mcp` 2.3.0 (the lock)                                                               | 601 passed, 8 skipped (the POSIX `sh` tests, skipped on Windows by design)                          |
| `uv run --with "mcp>=1.30,<2" pytest`                                                                 | `mcp` 1.x: 601 passed, 8 skipped                                                                    |
| `uvx ruff check --select F,E9 src tests`, `uv lock --check`                                           | No finding; lock up to date                                                                         |
| `test_every_script_parses_under_sh`, Git Bash `sh`                                                    | 47 scripts parsed, none run; no `Script` constant in the diff                                       |
| Failed reads of every parsing tool, fake host, before and after the change                            | Same replies to the character: tests written on the previous code pass unchanged                    |
| `test_a_failure_is_never_read_from_the_text` against the previous modules                             | Flags 12 calls: `sites.py` 3, `files.py` 1, `logs.py` 1, `node.py` 7; none after the change         |

Not run: any host (no script text changed); the eight POSIX `sh` tests (CI only).

### Refactoring lot 2: `tools/declared.py` and `tools/reading.py`, branch `refactor/node-foundations`, 8 December 2026

| Run                                                                                                   | Result                                                                                              |
| ----------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- |
| `uv run pytest`, `mcp` 2.3.0 (the lock), modules moved, before the `perf` change                      | 602 passed, 8 skipped (the POSIX `sh` tests, skipped on Windows by design)                          |
| `uv run pytest` and `uv run --with "mcp>=1.30,<2" pytest`, after the `perf` change                    | 603 passed, 8 skipped, with `mcp` 2.3.0 and `mcp` 1.x                                               |
| `uvx ruff check --select F,E9 src tests`, `uv lock --check`                                           | No finding; lock up to date                                                                         |
| The template of every `Script` constant, collected as by the write tripwire, before and after         | 47 templates, identical; five constants renamed by their new module                                 |
| `test_every_script_parses_under_sh`, Git Bash `sh`                                                    | 47 scripts parsed, none run                                                                         |
| `test_tool_modules_never_import_one_another` against the previous modules                             | Flags 8 imports: `files` 2, `logs` 3, `node` 1, `sites` 2 (`php`, `web_server`); none after         |
| The 5 cases of `test_paths.py` that the `perf` change touches, against the code before it             | Fail: one `readlink` per declared directory. After: one `SSH.resolve_all` for all of them           |

Not run: any host (no script text changed); the eight POSIX `sh` tests (CI only).

### Refactoring lot 3: `nodeconfig.py` split into `systemd.py`, `pm2.py` and `passenger.py`, branch `refactor/node-foundations`, 8 December 2026

| Run                                                                                                   | Result                                                                                              |
| ----------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- |
| `uv run pytest`, `mcp` 2.3.0 (the lock)                                                               | 625 passed, 8 skipped (the POSIX `sh` tests, skipped on Windows by design)                          |
| `uv run --with "mcp>=1.30,<2" pytest`                                                                 | `mcp` 1.x: 625 passed, 8 skipped                                                                    |
| `uvx ruff check --select F,E9 src tests`, `uv lock --check`                                           | No finding; lock up to date                                                                         |
| The template of every `Script` constant, collected as by the write tripwire, before and after         | 47 templates, identical                                                                             |
| `test_every_script_parses_under_sh`, Git Bash `sh`                                                    | 47 scripts parsed, none run                                                                         |
| `tests/test_tools.py`, the replies of every tool                                                      | Unchanged by the lot, and passing                                                                   |

Not run: any host (no script text changed); the eight POSIX `sh` tests (CI only).

### Refactoring lot 4: `confparse.py` and `logsource.py` out of `webconfig.py`, branch `refactor/node-foundations`, 8 December 2026

| Run                                                                                                   | Result                                                                                              |
| ----------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- |
| `uv run pytest`, `mcp` 2.3.0 (the lock)                                                               | 632 passed, 8 skipped (the POSIX `sh` tests, skipped on Windows by design)                          |
| `uv run --with "mcp>=1.30,<2" pytest`                                                                 | `mcp` 1.x: 632 passed, 8 skipped                                                                    |
| `uvx ruff check --select F,E9 src tests`, `uv lock --check`                                           | No finding; lock up to date                                                                         |
| The template of every `Script` constant, collected as by the write tripwire, before and after         | 47 templates, identical                                                                             |
| `test_every_script_parses_under_sh`, Git Bash `sh`                                                    | 47 scripts parsed, none run                                                                         |
| `tests/test_tools.py`, the replies of every tool                                                      | Unchanged by the lot, and passing                                                                   |

Not run: any host (no script text changed); the eight POSIX `sh` tests (CI only).

### Refactoring lot 5: `policy.check_declared_file` and `DeclaredKind`, branch `refactor/node-foundations`, 8 December 2026

| Run                                                                                                   | Result                                                                                              |
| ----------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- |
| `test_declared_file_refusals_keep_their_words`, against the previous three checks                     | 6 passed: the six refusal messages, before the change                                               |
| `uv run pytest`, `mcp` 2.3.0 (the lock)                                                               | 639 passed, 8 skipped (the POSIX `sh` tests, skipped on Windows by design)                          |
| `uv run --with "mcp>=1.30,<2" pytest`                                                                 | `mcp` 1.x: 639 passed, 8 skipped                                                                    |
| `uvx ruff check --select F,E9 src tests`, `uv lock --check`                                           | No finding; lock up to date                                                                         |
| The template of every `Script` constant, collected as by the write tripwire, before and after         | 47 templates, identical                                                                             |
| `test_every_script_parses_under_sh`, Git Bash `sh`                                                    | 47 scripts parsed, none run                                                                         |
| `tests/test_tools.py`, the replies of every tool                                                      | Unchanged by the lot, and passing                                                                   |

Not run: any host (no script text changed); the eight POSIX `sh` tests (CI only).

### Refactoring lot 6: tests that mirror the modules, branch `refactor/node-foundations`, 8 December 2026

| Run                                                                                                   | Result                                                                                              |
| ----------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- |
| `pytest --collect-only`, the test ids without their file, before and after the split                  | 647 and 647, identical                                                                              |
| The sample outputs loaded from `tests/samples/`, against the constants of the previous `conftest.py`  | Identical                                                                                           |
| `uv run pytest`, `mcp` 2.3.0 (the lock)                                                               | 640 passed, 8 skipped (the POSIX `sh` tests, skipped on Windows by design)                          |
| `uv run --with "mcp>=1.30,<2" pytest`                                                                 | `mcp` 1.x: 640 passed, 8 skipped                                                                    |
| `uvx ruff check --select F,E9 src tests`, `uv lock --check`                                           | No finding; lock up to date                                                                         |
| The template of every `Script` constant, collected as by the write tripwire, before and after         | 47 templates, identical                                                                             |
| `test_every_script_parses_under_sh`, Git Bash `sh`                                                    | 47 scripts parsed, none run                                                                         |

Not run: any host (no package code changed); the eight POSIX `sh` tests (CI only).

### Branch `refactor/node-foundations` on Linux, Docker on the Windows developer machine, 8 December 2026

Image `ghcr.io/astral-sh/uv:python3.12-bookworm` (Debian 12, `dash` as `sh`), uid 1000, the tree of `effe4a8` given by `git archive`, as CI runs it: `uv sync --locked`, then `uv run --locked pytest`.

| Run                                                                                                   | Result                                                                                              |
| ----------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- |
| Every offline test, without `ss` in the image: the discovery script falls back                        | 648 passed, none skipped: the eight POSIX `sh` tests ran                                            |
| Every offline test, with `iproute2` installed: the discovery script reads sockets with `ss`           | 648 passed, none skipped                                                                            |

Not run: any host (no script text changed on the branch).

### Deployed code: `wordpress_inventory`, `uploads_php`, `composer_packages`, `node_lockfiles`, `permissions`, `drift`, logs next to a docroot, branch `feat/deployed-code`, 10 December 2026

Windows 11, uv 0.13.13, CPython 3.14.6; Linux in Docker, image `ghcr.io/astral-sh/uv:python3.12-bookworm` (Debian 12, `dash` as `sh`, uv 0.9.30, CPython 3.12.12), a copy of the working tree, uid 1000.

| Run                                                                                                   | Result                                                                                              |
| ----------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- |
| `uv run pytest`, `mcp` 2.3.0 (the lock), Windows                                                      | 788 passed, 13 skipped (the POSIX `sh` tests, skipped on Windows by design)                         |
| `uv run --with "mcp>=1.30,<2" pytest`, Windows                                                        | 788 passed, 13 skipped                                                                              |
| `uv sync --locked`, then `uv run --locked pytest`, Linux                                              | 801 passed, none skipped: the thirteen POSIX `sh` tests ran, the five new ones included             |
| `uvx ruff check --select F,E9 src tests`, `uv lock --check`                                           | No finding; lock up to date                                                                         |
| `test_every_script_parses_under_sh`, Git Bash `sh`                                                    | 54 scripts parsed, the seven new ones included                                                      |
| The new scripts under `dash`, on files built by the tests: WordPress files through a symbolic link, an uploads walk with hidden names, links and a directory past the depth bound, the dependency lines of each lockfile format, `stat` chains through a link and into a directory closed to the login user, the drift manifest with excluded directories and secrets files | Each parsed as the tools parse it; the manifest of the host equals the local one |

Found and fixed on the way: a line masked by the redaction (a name holding `password`, `secret`, `token`... before a space) was dropped without a word, so a PHP file named `pass x.php` in uploads, or a plugin directory named `token x`, passed unseen; a masked marker line also made the path before it drop, and a masked `stat` line let `permissions` check a chain without its component. Each is now counted in the reply, or reported as not checked, with a test.

Not run: any host, and so no `servergate doctor --host`; the new scripts have run only under `dash` on files the tests build, never against a real WordPress, Laravel, Symfony, Bedrock or Node.js deployment; BusyBox `stat`, `sha256sum` and `id`; the two new refusal checks of `doctor` (`drift` of `/etc`, `drift` against `../..`).

### Web configuration: includes followed, Plesk and cPanel layouts, `tls_certificates`, branch `feat/web-configuration`, 10 December 2026

Windows 11, uv 0.13.13, CPython 3.14.6; Linux in Docker, image `ghcr.io/astral-sh/uv:python3.12-bookworm` (Debian 12, `dash` as `sh`, CPython 3.12.12), a copy of the working tree mounted read-only.

| Run                                                                                                   | Result                                                                                              |
| ----------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- |
| `uv run pytest`, `mcp` 2.3.0 (the lock), Windows                                                      | 891 passed, 16 skipped (the POSIX `sh` tests, skipped on Windows by design)                         |
| `uv run --with "mcp>=1.30,<2" pytest`, Windows                                                        | 891 passed, 16 skipped                                                                              |
| `uv run pytest`, Linux                                                                                | 907 passed, none skipped: the sixteen POSIX `sh` tests ran, the three new ones included             |
| `uvx ruff check --select F,E9 src tests`, `uv lock --check`                                           | No finding; lock up to date                                                                         |
| `test_every_script_parses_under_sh`, Git Bash `sh`                                                    | 57 scripts parsed, the three new ones included                                                      |
| The new scripts under `dash`, on files built by the tests: the include globs with a space in a directory name, a symbolic link, a directory and a pattern holding `$(touch pwn)`; the active lines of an included file; the handshake script with a fake `openssl` on `PATH`, as 3.0 and as 1.0.2 | Each parsed as the tools parse it; no file created by the pattern; with 1.0.2, no handshake and nothing written in `HOME` |

Not run: any host, and so no `servergate doctor --host`; no real Plesk or cPanel host, so the include chain of Plesk (`conf.d/zz010_psa_nginx.conf`, `plesk.conf.d/vhosts/*.conf`, `/var/www/vhosts/system/<domain>/conf/`) and cPanel's `/etc/apache2/conf.d/userdata/` are as documented by the panels, not as observed; a real `openssl s_client` (the output it parses is modelled on the format of OpenSSL 3.0, not captured from a run); OpenSSL 1.1.1 and LibreSSL; a host without `timeout`; BusyBox `sh` and `readlink`.

### System and capacity: `oom_kills`, `php_fpm_capacity`, `connections`, `scheduled_tasks`, `packages`, `system inodes`, the journal of the services behind the websites, SELinux and AppArmor in `host_overview`, branch `feat/system-capacity`, 10 December 2026

Windows 11, uv 0.13.13, CPython 3.14.6; Linux in Docker, image `ghcr.io/astral-sh/uv:python3.12-bookworm` (Debian 12, `dash` as `sh`, CPython 3.12.12), a copy of the working tree mounted read-only, run as root.

| Run                                                                                                   | Result                                                                                              |
| ----------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- |
| `uv run pytest`, `mcp` 2.3.0 (the lock), Windows                                                      | 1010 passed, 24 skipped (the POSIX `sh` tests, skipped on Windows by design)                        |
| `uv run --with "mcp>=1.30,<2" pytest`, Windows                                                        | 1010 passed, 24 skipped                                                                             |
| `uv run pytest`, Linux                                                                                | 1034 passed, none skipped: the twenty-four POSIX `sh` tests ran, the eight new ones included        |
| `uvx ruff check --select F,E9 src tests`, `uv lock --check`                                           | No finding; lock up to date                                                                         |
| `test_every_script_parses_under_sh`, Git Bash `sh`                                                    | 63 scripts parsed, the six new ones included                                                        |
| The write tripwire on the services script of `journal`                                                | It first read `httpd@*.service` after the pipe of a `case` pattern as a call to `httpd`; the script now globs each pattern after its directory, and the forbidden list is unchanged |
| The new scripts under `dash`, with fake `ss`, `journalctl`, `dmesg`, `dpkg-query`, `rpm` and `id` first on `PATH`, and `/etc` of the schedule script moved to a tree built by the test | `ss` counts carry no remote address; only the OOM lines of the kernel leave the host; `rpm` runs for uid 1000 and not for uid 0; cron files with mode 664, a name with a dot and no final line break are named; a timer's service is found and its `Environment=` line is not read; an alias resolves to its unit and a masked unit to `/dev/null` |

Not run: any host, and so no `servergate doctor --host`; a real OOM kill, so the kernel lines parsed are modelled on the format of kernels 5.x and 6.x (`oom-kill:` line, `Killed process ... UID:`), not captured; a host without PSI or with PSI disabled at boot; `journalctl` and `dmesg` as a user outside `adm` and `systemd-journal` (their messages are as documented); RHEL's cronie and rpm, so the claim that rpm as root may write `/var/lib/rpm/__db.*` comes from the Berkeley DB backend's behaviour, not from a run, and rpm as another user was not run either; a real `ss` against busy sockets; Plesk's and cPanel's PHP-FPM service names in `journal`.

### CI failure of the release workflow on `main`: the schedule script test as a non-root user, branch `develop`, 10 December 2026

The release run on `main` failed in `uv run --locked pytest`. `test_the_schedule_script_reads_crontabs_cron_files_and_timers` wrote its cron files as the user running the tests, root in the Docker run above and `runner` on GitHub Actions, so the schedule parser rightly named every file of `cron.d` `WRONG FILE OWNER`, `cron.d/acme` included. The test now puts a fake `stat` first on `PATH` that reports root as the owner for the `%a|%U` format the script asks and hands every other call to the real `stat`; the owner rule itself stays covered by `tests/test_schedule.py`.

Windows 11, uv 0.13.13, CPython 3.14.6; Linux in Docker, image `ubuntu:24.04` (`dash` as `sh`) with uv, a copy of the working tree, once as root and once as a uid 1001 `runner` user in `adm` and `systemd-journal`, with `iproute2`, `systemd`, `cron`, `nginx`, `apache2`, `php8.3-fpm`, `nodejs` and `apparmor` installed, PHP-FPM, nginx and a Node.js server listening on port 3000 running, and `/var/run/reboot-required` present.

| Run                                                                                                   | Result                                                                                              |
| ----------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- |
| `uv run --locked pytest` before the fix, Linux, uid 1001                                              | 1 failed, 1033 passed: the schedule script test, the failure of CI                                  |
| `uv run --locked pytest` after the fix, Linux, uid 1001                                               | 1034 passed, none skipped                                                                           |
| `uv run --locked pytest` after the fix, Linux, root                                                   | 1034 passed, none skipped                                                                           |
| `uv run --locked pytest` after the fix, Windows                                                       | 1010 passed, 24 skipped (the POSIX `sh` tests, skipped on Windows by design)                        |

Not run: the GitHub Actions runner itself, whose log needs an authenticated download; AppArmor enabled in the kernel, which Docker Desktop's kernel does not offer, so the AppArmor line of `host_overview` was checked against the test's pattern by reading, not by a run.

## 0.1.0, sandbox, 5 December 2026

Environment: Ubuntu 24.04.5, OpenSSH 9.6p1, PHP 8.3.6 (CLI, FPM and Apache module), Apache 2.4.58, nginx 1.24.0, uv 0.11.32, Claude Code 2.1.337. Target: a local `sshd`, an unprivileged account, a root alias, a dummy site with fake secrets. No real server.

### Offline tests

`uv run pytest`: 122 tests passed, with `mcp` 2.3.0 and again with `mcp` 1.30.0.

### Install routes

| Route                                                                                                         | Result                                  |
| ------------------------------------------------------------------------------------------------------------- | --------------------------------------- |
| `uv tool install <checkout>`, then `servergate install` and `servergate doctor --host` in an empty repository | All checks passed                       |
| `install --source <checkout>`: server started by `uvx --from`                                                 | All checks passed                       |
| No machine install: `uvx --from <checkout> servergate install` and `doctor`                                   | All checks passed                       |
| `uvx --from git+file://...@v0.1.0`: install from a tagged Git URL (local throwaway repository)                | All checks passed                       |
| `install` into a repository with existing `.mcp.json`, settings and `CLAUDE.md`                               | Merged, existing content kept           |
| `claude mcp list` in a configured repository                                                                  | `servergate` detected, pending approval |

### `servergate doctor --host`

| Check                              | Result                                |
| ---------------------------------- | ------------------------------------- |
| MCP handshake                      | Passed, protocol 2025-06-18           |
| Tools listed                       | The eight default tools               |
| `host_overview` over SSH           | `os: Ubuntu 24.04.5 LTS`              |
| `/etc/passwd`                      | `REFUSED`, outside the readable roots |
| `/var/log/../../etc/shadow`        | `REFUSED` after resolution            |
| `/var/log/id_rsa`                  | `REFUSED`, secrets file by name       |
| `list_dir /root`                   | `REFUSED`                             |
| Host `-oProxyCommand=id`           | `REFUSED`                             |
| Host outside the repository's list | `REFUSED`                             |
| `system` with `what="rm -rf /"`    | Rejected by the tool schema           |

### Live tool calls

| Call                                                                                | Result                                                            |
| ----------------------------------------------------------------------------------- | ----------------------------------------------------------------- |
| `php_cli info`, grep `memory_limit`                                                 | `memory_limit => -1 => -1`                                        |
| `php_ini fpm`, grep `memory_limit`                                                  | `/etc/php/8.3/fpm/php.ini:445:memory_limit = 128M`                |
| `php_ini apache`, grep `memory_limit`                                               | `/etc/php/8.3/apache2/php.ini:445:memory_limit = 128M`            |
| `web_server_config apache`, grep `DocumentRoot`                                     | The vhost line, read from `sites-enabled` as an unprivileged user |
| `web_server_config nginx`, grep `server_name`                                       | The line from `sites-enabled/default`                             |
| `read_config_or_log` with `grep` on a log                                           | Matching lines with line numbers                                  |
| File under an extra root                                                            | Returned, `db_password` value redacted                            |
| `.env` under that extra root; `server.key` under `/etc/apache2`                     | `REFUSED`, secrets file by name                                   |
| Symbolic link from `/var/log` to `wp-config.php`                                    | `REFUSED` after resolution                                        |
| `grep` set to `a'; touch /tmp/pwn2; '`, to `$(touch ...)`, to `-e x -f /etc/passwd` | `no match`; no file created                                       |
| `wordpress` on a docroot not configured, and with `; touch ...` in the docroot      | `REFUSED`; no file created                                        |
| Alias logging in as root                                                            | `REFUSED`; `install` rejects it without `--allow-root`            |
| `list_dir /var/log/apache2` as the unprivileged user                                | `exit 2`, permission denied, reported as such                     |

### Observations

- Debian's `apache2ctl` creates its run and lock directories before any sub-command (lines 150 to 152 of the Ubuntu 24.04 script). The tool reads the configuration files instead.
- `nginx -T` run by an unprivileged user failed on `open() "/run/nginx.pid"`. Same decision.

## Earlier single-file prototype, developer machine

Reported by the developer's agent, before this release: the prototype ran on Windows against a Debian 13 development host. Offline tests passed, the end-to-end check passed 9 of 9, the tools were called from a Claude Code session, and the audit log was written on Windows.

That run found four problems. All four are addressed in 0.1.0:

| Problem found                                                              | Change in 0.1.0                                                                                   |
| -------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------- |
| `apachectl` not on a non-root `PATH`: Apache configuration unreadable      | Configuration files are read directly; `/usr/sbin` is added to the remote `PATH` anyway           |
| `memory_limit` answered from command-line PHP, not from what the site uses | New `php_ini` tool for FPM and Apache; `php_cli` says so in its description; `grep` on file reads |
| A missing nginx returned an empty string                                   | `NOT FOUND: ...` reply                                                                            |
| Every alias, production and root included, reachable from any repository   | `SERVERGATE_HOSTS` is required and set per repository; root logins refused by default             |

## Not verified in 0.1.0

- Windows: the packaged release has not been run there. Three script tests are skipped on Windows by design.
- Any real server.
- A tool call made by Claude from a session, and the absence of a confirmation prompt in default permission mode.
- RHEL-family layouts (`/etc/httpd`, `/etc/php.ini`, `/etc/php-fpm.d`): the paths are in the scripts and were never executed on such a host.
- `wordpress` against a real WP-CLI.
- Installing from a remote Git server over SSH; only a local Git URL was tested.
- `ProxyJump`, SFTP-only accounts, the `SSH_ASKPASS` route on Windows.

## Template for a run on a real machine

No real alias, address or output.

| Field                                                   | Value |
| ------------------------------------------------------- | ----- |
| Date, servergate version                                |       |
| Machine OS, Python, uv, ssh client                      |       |
| Claude Code version and permission mode                 |       |
| Host distribution, web server, PHP SAPI                 |       |
| `servergate doctor --host` result                       |       |
| Questions the agent could not answer for lack of a tool |       |
| Reads refused for lack of rights on the host            |       |
