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
