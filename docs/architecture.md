# Architecture

## Overview

```
Developer machine                                                 Server
+-------------+   MCP (stdio)   +------------------+     ssh      +---------------------+
| Claude Code | --------------> | servergate serve | -----------> | sshd, nothing else  |
| MCP client  |                 | typed tools      |              | the project account |
+-------------+                 +------------------+              +---------------------+
       |                           |            |
  .mcp.json (per repository)   ~/.ssh/config    ~/.local/state/servergate/audit.jsonl
  SERVERGATE_HOSTS=...         aliases, keys    one JSON line per command
```

`servergate serve` is a local process that Claude Code starts for one repository, with that repository's environment, through the `uvx --from <spec>` command its `.mcp.json` declares. It keeps no connection open: each tool call runs one `ssh <alias> sh -c '<fixed script>'` and returns the output.

## A call, step by step

1. The agent calls a tool, for example `php_ini(host="acme-prod", sapi="fpm", grep="memory_limit")`.
2. The MCP SDK validates the arguments against the tool schema, built from the tool function's annotations. A `sapi` outside the enumeration is rejected before any code of this package runs.
3. The tool picks its `Script` constant and fills its placeholders with `Script.render()`, which quotes every string.
4. `policy.check_host()` checks the host before any connection: `SERVERGATE_HOSTS` is set, the alias exists in `~/.ssh/config` and matches, and `ssh -G <alias>` does not resolve to `root` (unless allowed). A refusal raises `Refused`.
5. `SSH` executes `ssh -T -o BatchMode=yes -o ConnectTimeout=8 -- <alias> sh -c '<script>'` with no standard input and a 30 s timeout.
6. The script, host and exit code are appended to the audit log. Refusals are logged too.
7. `SSH.text()` redacts recognised secrets, clips the output at 60,000 characters and prefixes `exit N` on failure. `sites`, `php_effective` and `logs` parse the configuration instead of returning it: they read up to 2,000,000 characters, redacted the same way, and clip their own reply at 60,000. `log_summary` and `read_config_or_log` with `since_minutes` parse up to 20,000 lines of a log, at most 10,000,000 characters.
8. `grep`, where the tool has it, is applied on the developer machine. Only `read_config_or_log` sends its search string to the host, quoted, as a fixed string, and only when it searches the whole file; with `from_line` or `since_minutes` it filters the lines read, locally. The `site` and `directive` of `php_effective` never reach the host: they select among the parsed sites and directives.
9. A `Refused` or `NotFound` raised at any step is turned into its `REFUSED: ...` or `NOT FOUND: ...` text by the tool registry.

## Modules

| Module                  | Role                                                                                                                  |
| ----------------------- | --------------------------------------------------------------------------------------------------------------------- |
| `__init__.py`           | Version; `REPOSITORY`, where servergate is published; `SPEC`, its release tag, pinned by `install`; `SERVER_NAME`     |
| `config.py`             | Reads `SERVERGATE_*` and validates directories                                                                        |
| `policy.py`             | Every refusal rule: allowed hosts and root logins, readable roots, declared logs, secrets files by name, docroots     |
| `inventory.py`          | Aliases from `~/.ssh/config` (with `Include`) and what `ssh -G` resolves them to; never connects                      |
| `script.py`             | `Script`, a remote script constant, and `render()`, the only way a value enters one                                   |
| `ssh.py`                | The single place a remote command runs: `SSH.text()` for tool output, `SSH.resolve()` for paths; audit log            |
| `output.py`             | `Refused`, `NotFound` and `exit N`; secret redaction, clipping, the local `grep` filter                               |
| `webconfig.py`          | Parses nginx, Apache, PHP ini and PHP-FPM lines into sites, pools, declared logs and the order of PHP settings; never connects |
| `logparse.py`           | Reads log lines locally: the time of each format, error signatures, access log fields; never connects                 |
| `tools/registry.py`     | `@tool`, `Context`, the registry that the server, `doctor` and the tests read                                         |
| `tools/<family>.py`     | One module per family of tools (`hosts`, `system`, `php`, `web_server`, `sites`, `files`, `logs`, `wordpress`) with its `Script`s |
| `server.py`             | Builds the MCP server from the tools the configuration enables                                                        |
| `commands/install.py`   | Merges `.mcp.json`, `.claude/settings.json` and the `CLAUDE.md` section                                               |
| `commands/doctor.py`    | Minimal MCP client over stdio; starts the server as `.mcp.json` declares it and checks it                             |
| `commands/serve.py`     | Starts the server on stdio                                                                                            |
| `commands/hosts.py`     | Lists the aliases of `~/.ssh/config` with their login                                                                 |
| `cli.py`                | Wires the commands into `servergate serve`, `install`, `doctor`, `hosts`                                              |

`tests/test_structure.py` keeps the layout honest: a `Script` is never built inside a function (so the write tripwire, which collects module constants, sees every script), only `Script.render()` builds a `Rendered` script, nothing outside `ssh.py` reaches the raw runner, and only `ssh.py`, `inventory.py` and `commands/doctor.py` start processes.

## Tools

| Tool                 | Parameters                           | What runs on the host                                                                                    |
| -------------------- | ------------------------------------ | -------------------------------------------------------------------------------------------------------- |
| `list_hosts`         | none                                 | Nothing. Lists the usable aliases                                                                        |
| `host_overview`      | `host`                               | Reads `/etc/os-release`, `/proc/meminfo`, `/etc/timezone`; `uname`, `uptime`, `nproc`, `date`, `id -un`; tests which config and panel directories exist; `php -v` |
| `sites`              | `host`                               | One `grep` of the non-comment lines of the nginx, Apache, PHP ini and PHP-FPM files; joined locally      |
| `php_effective`      | `host`, `site`, `directive`          | The same read; then `readlink -f` of the site's docroot and of its `.user.ini` or `.htaccess`, and a `grep` of that file |
| `system`             | `host`, `what`                       | `cat /etc/os-release; uname -r` · `df -h` · `free -m` · `crontab -l` · `ss -tln` · `ps` sorted by memory |
| `php_cli`            | `host`, `what`, `grep`               | `php -v` · `php -m` · `php --ini` · `php -i`                                                             |
| `php_ini`            | `host`, `sapi`, `grep`               | `grep` of the non-comment lines of that SAPI's ini, `conf.d` and pool files                              |
| `web_server_config`  | `host`, `server`, `grep`             | `grep` of the non-comment lines of the nginx or Apache files; `ls` of the Apache module directory        |
| `list_dir`           | `host`, `path`                       | `readlink -f`, then `ls -la` on the resolved path                                                        |
| `read_config_or_log` | `host`, `path`, `grep`, `tail_lines`, `context`, `from_line`, `since_minutes` | `readlink -f` (outside the roots: also the configuration read of `sites` and `readlink -f` of the declared log's directory), then on the resolved path `tail -n`, `grep -n -i -F -m 500 [-C n]`, `tail -n +N \| head -n M`, or `date` and `tail -n 20000`; through `gzip -t` then `gzip -dc` for a `.gz` file |
| `logs`               | `host`                               | The configuration read of `sites`; then `date`, `stat` of the files under `/var/log/` and the extra roots three levels deep, `[ -r ]` tests, and for each declared log `readlink -f` of its directory and `stat` of its files |
| `log_summary`        | `host`, `path`, `kind`, `lines`, `since_minutes` | As `read_config_or_log`: `readlink -f`, then `date` and `tail -n` (`gzip -dc` for `.gz`); grouped locally |
| `wordpress`          | `host`, `docroot`, `what`            | `readlink -f`, then `wp <what> --path=... --skip-plugins --skip-themes`                                  |

Files read by `php_ini` and `web_server_config`:

| Layout         | PHP                                                                                             | Web server                                                                                                                                             |
| -------------- | ----------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Debian, Ubuntu | `/etc/php/*/{cli,fpm,apache2}/php.ini`, `conf.d/*.ini`, `fpm/php-fpm.conf`, `fpm/pool.d/*.conf` | `/etc/nginx/nginx.conf`, `conf.d/*.conf`, `sites-enabled/*` · `/etc/apache2/apache2.conf`, `ports.conf`, `conf-enabled/*.conf`, `sites-enabled/*.conf` |
| RHEL family    | `/etc/php.ini`, `/etc/php.d/*.ini`, `/etc/php-fpm.conf`, `/etc/php-fpm.d/*.conf`                | `/etc/httpd/conf/httpd.conf`, `/etc/httpd/conf.d/*.conf`                                                                                               |

The web server is never asked to dump its own configuration. `nginx -T` opens its pid file, and Debian's `apache2ctl` creates its run and lock directories before any sub-command; neither is a pure read.

## Replies

A tool returns text. Three prefixes carry status, so the agent can tell them apart:

| Prefix           | Meaning                                                  |
| ---------------- | -------------------------------------------------------- |
| `REFUSED: ...`   | Policy said no: host, path, secrets file, docroot. Final |
| `NOT FOUND: ...` | The thing is not on this host: no nginx, no such folder  |
| `exit N`         | The remote command failed; its output follows            |

## Readable paths

Directories: `/etc/nginx/`, `/etc/apache2/`, `/etc/httpd/`, `/etc/php/`, `/etc/php.d/`, `/etc/php-fpm.d/`, `/var/log/`, plus `SERVERGATE_EXTRA_ROOTS`. Single files: `/etc/php.ini`, `/etc/php-fpm.conf`.

A path is resolved on the host with `readlink -f` first, so `..` and symbolic links are judged by where they lead. Then a name check refuses secrets files wherever they are: `.env*`, `wp-config*.php`, `.htpasswd`, private keys and certificate bundles (`*.key`, `*.pem`, `*.p12`, `*.pfx`), `id_rsa` and friends, `shadow`, `.my.cnf`, `.pgpass`, `.netrc`, `auth.json`.

Declared log files, for `read_config_or_log` and `log_summary`: a file outside the roots is read when the nginx, Apache or PHP configuration names it as a log (site `access_log`, `error_log`, `CustomLog`, `ErrorLog`, pool `slowlog`, `access.log` and `php_admin_value[error_log]`, the PHP-FPM and ini `error_log`), or when it is one of its rotations: `name.1`, `name.2.gz`, `name.gz`, `name-20261205`. The configuration is read only for a path outside the roots. The declared directory is resolved on the host and the resolved file must sit directly in it with that name (`policy.is_declared_log`). A declared file name without `log` in it opens nothing, so a configuration that points `error_log` at another file does not make it readable. `list_dir` does not apply this rule. `${APACHE_LOG_DIR}` is read as `/var/log/apache2`, a relative Apache path as relative to `/etc/apache2` or `/etc/httpd`; a path written with another variable, relative nginx and PHP-FPM paths, pipes and syslog are listed by `logs` but name no file.

Per-directory PHP files, for `php_effective` only: `.user.ini` (its non-comment lines) and `.htaccess` (its `php_value` and `php_flag` lines), directly inside a docroot that the nginx or Apache configuration declares. The agent never names the path: it comes from the site's `root` or `DocumentRoot`. The docroot and the file are resolved on the host, and the file must be exactly `<resolved docroot>/.user.ini` or `<resolved docroot>/.htaccess` (`policy.check_per_directory_file`). A symbolic link that leads elsewhere makes the whole reply `REFUSED`.

## How `sites` and `php_effective` join the configuration

- A site is an nginx `server` block (inside `http` or at the top of an included file) or an Apache `<VirtualHost>`. Includes are listed, not followed; regex server names and variables are not evaluated.
- The PHP handler is `fastcgi_pass` (an `upstream` is resolved to its servers), Apache `SetHandler "proxy:..."` or `ProxyPassMatch ... fcgi://`, in the vhost first, then outside any vhost; otherwise the enabled Apache PHP module (`mods-enabled/php<version>.load`). Debian's `<IfModule !mod_php8.c>` around the PHP-FPM handler is evaluated against that module.
- A FastCGI address is matched to the pool whose `listen` is the same socket (`/var/run` and `/run` are one) or the same local port. The pool's path gives the PHP version, and so its `php.ini` and `conf.d`. On the RHEL layout, the version is not in the path and the files are `/etc/php.ini` and `/etc/php.d/*.ini`.
- The order of settings: ini files (the last line wins), the pool's `php_value` and `php_flag` then `php_admin_value` and `php_admin_flag` (or Apache `php_value` outside then inside the vhost), nginx `fastcgi_param PHP_VALUE` and `PHP_ADMIN_VALUE`, then `.user.ini` or `.htaccess`. A non-admin setting cannot change a value set by an admin one. `user_ini.filename` decides whether `.user.ini` is read. `[PATH=]` and `[HOST=]` ini sections are reported, not evaluated.

## How `logs` and `log_summary` read logs

- `logs` lists regular files only, three directory levels under each root. A file is grouped with its rotations under the name logrotate started from. Binary logs (journal, `wtmp`, `btmp`, `lastlog`) and secrets files by name are left out. Directories the login user cannot list and files it cannot read are said.
- Times are compared on the server's clock, which the scripts print first. nginx and Apache error logs and syslog write no time zone: they are read in the server's offset. A PHP line names its zone; it is read with the IANA time zone database, the system's or, where the system has none (Windows), that of the `tzdata` package. A name the database does not know is read as the server's offset, and the reply says so.
- A line without a time joins the entry above it: a PHP stack trace, the frames of a PHP-FPM slow log. A time window leaves out the lines it cannot place.
- An error signature is the message without the time, process and connection ids, nginx client details, Monolog context, and with numbers, hexadecimal addresses, UUIDs and IPv4 addresses replaced. PHP line numbers (`on line 12`, `file.php:12`) are kept. A slow log entry is grouped by its script and its innermost frame.
- An access line is read in the combined, `vhost_combined` and PHP-FPM default formats; a query string is dropped from the path. The request time is `rt=`, `request_time=` or a last field with three decimals, as nginx writes `$request_time`.

## Audit log

One JSON object per line, on the developer machine, outside any repository:

```json
{"ts": 1796482051, "host": "acme-prod", "rc": 0, "cmd": "df -h"}
{"ts": 1796482053, "host": "other-prod", "rc": 255, "cmd": "df -h", "refused": true}
```

If the file cannot be written, the server keeps working and the record is lost.

## Compatibility

- Python 3.10 or later. Two dependencies: the `mcp` SDK, 1.30 to 2.x, whose import adapts to either line; and `tzdata`, the IANA time zone database, for the PHP log times on a machine without one (Windows).
- Remote scripts are POSIX `sh`, wrapped in `sh -c`, so the account's login shell does not matter.
- `ss`, `ps --sort` and `free` assume a Linux host with iproute2 and procps.
