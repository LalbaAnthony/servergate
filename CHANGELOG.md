# Changelog

## Unreleased

### Changed

- Documentation: every use of `servergate` goes through `uvx --from <spec>`, with `install --source <spec>` so that `.mcp.json` pins the version. `uv tool install` is no longer documented.

### Fixed

- `uvx --from <checkout>` rebuilds the checkout when a source file changes (`cache-keys` in `pyproject.toml`). It used to run its first build, so a live check could test stale code.

## 0.1.0

First packaged release. It replaces the single-file prototype, which was called `prod-ro`; the name changed because the tool is not limited to production hosts.

### Added

- `servergate` command with `serve`, `install`, `doctor` and `hosts`.
- `servergate install`: configures a repository (`.mcp.json`, `.claude/settings.json`, a `CLAUDE.md` section), merging with what is there.
- `servergate doctor`: starts the server as the repository declares it and checks it over the MCP protocol, with optional live read-only checks.
- Tools `host_overview`, `php_ini` and `list_dir`.
- `grep` on `read_config_or_log`, `php_cli`, `php_ini` and `web_server_config`.
- `processes` in `system`.
- Extra readable directories per repository (`--read-root`).
- Secrets files refused by name under any root.
- Status prefixes `NOT FOUND` and a truncation marker.

### Changed

- **Renamed** to `servergate`: command, MCP server name, and the `SERVERGATE_*` variables.
- **Hosts are closed by default.** `SERVERGATE_HOSTS` is required; the prototype's `PROD_RO_HOST_PATTERN` (a regular expression, defaulting to everything) is gone.
- **Root logins are refused** unless `SERVERGATE_ALLOW_ROOT=1`.
- `php_config` is now `php_cli`, and its description says it is not what the website uses.
- `web_server_config` reads the configuration files for Apache as it did for nginx; `apachectl` is no longer called.
- A missing web server yields `NOT FOUND` instead of an empty reply.
- `wordpress` is enabled by listing docroots (`SERVERGATE_WP_DOCROOTS`) instead of the prototype's `PROD_RO_ENABLE_WP=1`, and only runs on those.
- Remote scripts run under `sh -c` with `/usr/sbin` on the `PATH` and the C locale.
