# Changelog

From 0.1.0 on, the release workflow writes each section from the Conventional Commits merged into `main`: do not edit it by hand. See "Releasing" in [docs/development.md](docs/development.md).

## v0.4.0 (2026-12-10)

### Feat

- **webconfig**: add tls_certificates and follow include lines

### Fix

- **tests**: stub stat so the schedule script test passes as non-root

## v0.3.1 (2026-12-08)

### Fix

- **node**: read both journals of a name that is a system and a user service
- **node**: send standard error to the file of standard output by default
- **files**: bound from_line before it reaches the host
- **files**: number a from_line read whose first line starts with "exit "

### Refactor

- **policy**: check every declared file with one table
- **webconfig**: move shared parsing primitives to confparse and logsource
- **nodeconfig**: split systemd units, PM2 JSON and Passenger out
- **tools**: share what the host declares in modules without tools
- **ssh**: raise every failed parsed read as Failed

### Perf

- **files**: resolve the directories of declared logs in one connection

## v0.3.0 (2026-12-07)

### Feat

- **tools**: add node_apps, node_runtime, journal and opt-in pm2_status for Node.js hosts
- **tools**: add logs and log_summary, read declared logs outside roots
- **tools**: add sites and php_effective read-only tools

### Fix

- **output**: keep secret redaction linear on long words
- **webconfig**: read a ProxyPass to unix:...|http:// as an HTTP backend, not PHP-FPM

### Refactor

- **output**: rename redact module to output

## v0.2.0 (2026-12-05)

### BREAKING CHANGE

- install no longer writes a PATH-based server entry;
repositories set up that way keep working until install is re-run.

### Feat

- **install**: pin the release tag in .mcp.json by default

### Fix

- rebuild uvx checkout on source change and document uvx usage

## v0.1.0 (2026-12-05)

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
