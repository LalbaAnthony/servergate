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
2. The MCP SDK validates the arguments against the tool schema. A `sapi` outside the enumeration is rejected before any code of this package runs.
3. `SSH.refusal()` checks the host before any connection: `SERVERGATE_HOSTS` is set, the alias exists in `~/.ssh/config` and matches, and `ssh -G <alias>` does not resolve to `root` (unless allowed).
4. `SSH.run()` executes `ssh -T -o BatchMode=yes -o ConnectTimeout=8 -- <alias> sh -c '<script>'` with no standard input and a 30 s timeout.
5. The script, host and exit code are appended to the audit log. Refusals are logged too.
6. `SSH.text()` redacts recognised secrets, clips the output at 60,000 characters and prefixes `exit N` on failure.
7. `grep`, where the tool has it, is applied on the developer machine. Only `read_config_or_log` sends its search string to the host, quoted, as a fixed string.

## Modules

| Module        | Role                                                                                                 |
| ------------- | ---------------------------------------------------------------------------------------------------- |
| `__init__.py` | Version; `REPOSITORY`, where servergate is published; `SPEC`, its release tag, pinned by `install`   |
| `config.py`   | Reads `SERVERGATE_*`, validates directories, answers "is this host allowed", "is this path readable" |
| `ssh.py`      | Aliases from `~/.ssh/config` (with `Include`), host checks, the single `subprocess` call, audit log  |
| `redact.py`   | Secret patterns for output, secret file names, clipping                                              |
| `tools.py`    | The remote scripts (constants) and the tools; `create_server()` registers them                       |
| `install.py`  | Merges `.mcp.json`, `.claude/settings.json` and the `CLAUDE.md` section                              |
| `doctor.py`   | Minimal MCP client over stdio; starts the server as `.mcp.json` declares it and checks it            |
| `cli.py`      | `servergate serve`, `install`, `doctor`, `hosts`                                                     |

## Tools

| Tool                 | Parameters                           | What runs on the host                                                                                    |
| -------------------- | ------------------------------------ | -------------------------------------------------------------------------------------------------------- |
| `list_hosts`         | none                                 | Nothing. Lists the usable aliases                                                                        |
| `host_overview`      | `host`                               | Reads `/etc/os-release`, `uname -r`, `id -un`, tests which config directories exist, `php -v`            |
| `system`             | `host`, `what`                       | `cat /etc/os-release; uname -r` · `df -h` · `free -m` · `crontab -l` · `ss -tln` · `ps` sorted by memory |
| `php_cli`            | `host`, `what`, `grep`               | `php -v` · `php -m` · `php --ini` · `php -i`                                                             |
| `php_ini`            | `host`, `sapi`, `grep`               | `grep` of the non-comment lines of that SAPI's ini, `conf.d` and pool files                              |
| `web_server_config`  | `host`, `server`, `grep`             | `grep` of the non-comment lines of the nginx or Apache files; `ls` of the Apache module directory        |
| `list_dir`           | `host`, `path`                       | `readlink -f`, then `ls -la` on the resolved path                                                        |
| `read_config_or_log` | `host`, `path`, `grep`, `tail_lines` | `readlink -f`, then `tail -n` or `grep -n -i -F -m 500` on the resolved path                             |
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

## Audit log

One JSON object per line, on the developer machine, outside any repository:

```json
{"ts": 1796482051, "host": "acme-prod", "rc": 0, "cmd": "df -h"}
{"ts": 1796482053, "host": "other-prod", "rc": 255, "cmd": "df -h", "refused": true}
```

If the file cannot be written, the server keeps working and the record is lost.

## Compatibility

- Python 3.10 or later. One dependency: the `mcp` SDK, 1.30 to 2.x; the import adapts to either line.
- Remote scripts are POSIX `sh`, wrapped in `sh -c`, so the account's login shell does not matter.
- `ss`, `ps --sort` and `free` assume a Linux host with iproute2 and procps.
