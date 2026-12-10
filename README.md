# servergate

An MCP server that gives a coding agent typed, scoped access to PHP/WordPress and Node.js servers over SSH: production, staging or development. This release is read-only. Nothing is installed on the server: the agent gets typed tools ("which PHP settings does the site run with?", "what runs the API, and why did it restart?"), never a shell.

Status: early releases, from 0.1.0 on. Each push to `main` publishes a release whose version and [CHANGELOG.md](CHANGELOG.md) section come from the Conventional Commits. See [docs/verification.md](docs/verification.md) for what has and has not been tested.

## Why

On hand-built PHP or Node.js hosting, the server configuration is often what breaks production, and an agent working in the Git repository cannot see it. Giving the agent SSH would also give it write access. `servergate` gives it answers instead:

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

| Tool                 | Answers                                                                                                                                  |
| -------------------- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| `list_hosts`         | Which hosts can this repository inspect?                                                                                                 |
| `host_overview`      | What runs there: OS, hostname, uptime and load, CPUs, memory, server time and timezone, SELinux or AppArmor, hosting panel, web servers, PHP versions, node, PM2 daemons, Passenger |
| `sites`              | Every website: names, docroot, the PHP-FPM pool or Apache module that runs it (PHP version, user, `pm`), the Passenger app, proxies, logs, certificate, redirects; Plesk and cPanel vhosts included |
| `php_effective`      | The value a PHP directive really has for one site, and every line that sets it, in the order PHP applies them                            |
| `tls_certificates`   | The certificate each site serves, from a handshake with the local web server: expiry and days left, the names it covers and the site names it misses, the chain sent and whether it verifies |
| `node_apps`          | Every Node.js application and what runs it (systemd unit, PM2 app, Passenger app, or a bare process): user, start command, root, node version, environment variable names, processes, listening addresses, the sites that proxy to it, its logs, its `package.json` |
| `node_runtime`       | Every Node.js installation (system, nvm, n, volta, fnm, asdf, Plesk, CloudLinux, cPanel) with its version and global packages            |
| `journal`            | The systemd journal of a Node.js service or of a service behind the websites (PHP-FPM, nginx, Apache, MariaDB or MySQL, Redis, Memcached, Varnish, Postfix, Supervisor, cron; an alias is followed): last lines, last minutes, or the lines containing a string |
| `pm2_status`         | Live state of the PM2 apps of the login user (`pm2 jlist`): status, restarts, memory, cpu. Off by default                                |
| `system`             | OS release, disk, inodes, memory, crontab, listening ports, top processes                                                                |
| `packages`           | The versions of the PHP, nginx, Apache, MariaDB or MySQL, Redis, Node.js and OpenSSL packages, the running kernel against the newest installed, the reboot-required flag, and the services started before an upgrade of their packages |
| `scheduled_tasks`    | Every cron line and systemd timer with the site it works for (wp-cron, WP-CLI, Laravel, Symfony) and its runs over the last 24 hours; cron files cron ignores; the run-parts scripts |
| `oom_kills`          | The processes the kernel killed for memory, joined to their PHP-FPM pool or Node.js application, with the memory and the pressure stall information (PSI) |
| `php_fpm_capacity`   | Whether the PHP-FPM pools fit in memory: workers and their size now, each pool at `pm.max_children`, the other large consumers, against the memory of the host |
| `connections`        | Name resolution (`nsswitch.conf`, `resolv.conf`, `/etc/hosts`), each listening socket with its accept queue and what listens there, connection counts by state and port, never a remote address |
| `php_cli`            | Command-line PHP: version, modules, ini files, `php -i`                                                                                  |
| `php_ini`            | Every active line of the PHP ini and pool files of a SAPI, all versions, as `file:line:directive`                                        |
| `web_server_config`  | Active nginx or Apache configuration lines, and enabled Apache modules                                                                   |
| `logs`               | Every log file: what writes it (site, pool, PHP-FPM, php.ini, systemd unit, PM2 app), size, last write, rotations; the Node.js services that log to the journal |
| `log_summary`        | What happened in a log: errors grouped by message with count and first and last time, JSON logs of Node.js included; access logs by status, path, client, busiest minute, slowest requests |
| `list_dir`           | What is in a configuration or log directory                                                                                              |
| `read_config_or_log` | The end of a file, the lines of the last minutes, a range of lines, or the lines containing a string with context; `.gz` included          |
| `wordpress_inventory` | Which WordPress core, plugins, must-use plugins, themes and drop-ins each docroot holds, with their versions, without WP-CLI            |
| `uploads_php`        | PHP files under WordPress uploads, an injected backdoor in most cases: path, size, owner, last write, never the content                   |
| `composer_packages`  | The PHP dependencies as deployed: what `composer.lock` pins, what `vendor` holds, and whether the development packages were deployed      |
| `node_lockfiles`     | The Node.js dependencies as deployed: each direct dependency with its range, the version its lockfile pins and the version npm installed |
| `permissions`        | Why a write fails: the user that runs PHP or a Node.js application against the owner, group and mode of every component of the paths it writes |
| `drift`              | Hotfixes and injected files: the size and SHA-256 of each file of a deployed directory against a directory of the local repository        |
| `wordpress`          | WP-CLI read queries. Off by default, experimental                                                                                        |

`php_ini`, `php_cli` and `web_server_config` take a `grep` argument, so the agent pulls one directive instead of two thousand lines.

`logs` joins the log files to the configuration that declares them, so the agent knows which file belongs to which site, pool or Node.js application. A log that the configuration declares outside `/var/log`, a Plesk vhost log, a file of a systemd unit's `StandardOutput=` or the out and error logs of a PM2 app for instance, is readable with its rotations (pm2-logrotate's included), and nothing else next to it. So are the logs an application writes next to a declared docroot: WordPress's `wp-content/debug.log` (`app/debug.log` in Bedrock), Laravel's `storage/logs/*.log` and Symfony's `var/log/*.log` in the project directory, the parent of a `public` docroot. `log_summary` reads up to 20,000 lines and returns a summary of them, so the agent sees which error dominates without reading the lines.

`sites` and `php_effective` read the same configuration files in one call and join them on the developer machine: a site's FastCGI address leads to its PHP-FPM pool, the pool to its PHP version and ini files. The nginx `include` and Apache `Include` / `IncludeOptional` lines are then followed, two connections per level and four levels at most: each target is expanded and resolved on the host, read when it lies under a readable root, and its lines count in the block that includes it; a target outside the roots stays named, with why it was not read. That is how the vhosts of Plesk (`/var/www/vhosts/system/<domain>/conf/`) and the snippets of Debian are read; the PHP builds of Plesk (`/opt/plesk/php/<version>/etc/`) and cPanel (`/opt/cpanel/ea-php<version>/root/etc/`) are read with the others. `php_effective` follows php.ini, `conf.d`, the pool's `php_value` and `php_admin_value` (or the Apache virtual host), nginx `fastcgi_param PHP_VALUE`, then the `.user.ini` or `.htaccess` at the root of the docroot. Those two files are read only there, only in a docroot that the web server configuration declares; see [docs/security.md](docs/security.md).

`tls_certificates` makes one TLS handshake with the web server on the host for each site and TLS port the configuration declares, on 127.0.0.1 or the address the site listens on, with the site's own name: the agent names neither the address nor the name sent, and `site` only picks among the sites. It needs OpenSSL 1.1.1 or later on the host (older versions write `~/.rnd`), gives each handshake 5 seconds and starts none after 20, and opens no certificate or key file.

`node_apps` joins what the host shows in one connection: processes with their systemd unit, working directory and listening sockets, the unit files that start node, npm, yarn or pm2, the PM2 homes and their `dump.pm2` (the state of the last `pm2 save`), the Passenger lines of nginx, Apache and the docroot's `.htaccess` (Plesk, cPanel, CloudLinux). A proxy target of a site leads to the application that listens there. It then reads `package.json`, `.nvmrc` and `.node-version` in the root directory of each application, `node_lockfiles` the top-level entries of its lockfiles, and nothing else there: no `.env`, no `.npmrc`, no `ecosystem.config.js`. Of the environment it shows the variable names, and the values of `NODE_ENV`, `PORT` and a few other settings only. Nothing runs npm or the application; `node -v` runs only for a binary that root or the login user owns. `pm2_status` runs the pm2 command line, which is application code: it is off unless `install --pm2-status` enabled it, and it asks only a PM2 daemon of the login user that is running.

`wordpress_inventory`, `uploads_php`, `composer_packages`, `node_lockfiles`, `permissions` and `drift` look at the code as deployed and run none of it: no PHP, no Node.js, no WP-CLI, no `wp-config.php` loaded. Each looks only in a directory the host declares, a docroot of the web server configuration, its parent for the Composer files and `drift`, or an application root that `node_apps` finds, at fixed relative paths; the agent names no path on the host. WordPress is looked for at the docroot and in `wp/`, its content in `wp-content`, `app` (Bedrock) or `wp/wp-content`. The lockfiles are read by their top-level entries only, so a lockfile of tens of megabytes costs a few kilobytes. `uploads_php` and `drift` walk a directory with a shell function over globs, never following a symbolic link, bounded in depth, files and time, and say where they stopped. `drift` reads the local repository too: `path` is a directory of the repository in which the server runs, and the host's `root` must be one that `sites` or `node_apps` lists; it leaves out `.git`, `vendor`, `node_modules`, uploads, caches, build outputs and secrets files, on both sides.

`oom_kills`, `php_fpm_capacity`, `connections`, `scheduled_tasks` and `packages` take no path: each reads by a fixed script what the host shows of its memory, sockets, schedules and packages, and joins it on the developer machine to the pools, sites and Node.js applications. The kernel messages come from the journal for a member of the `adm` or `systemd-journal` group, else from `dmesg` when `kernel.dmesg_restrict` allows it, and the reply says when neither is readable or when the kernel has no PSI. `connections` counts the connections on the host by state and port: no remote address leaves it. `scheduled_tasks` reads `/etc/crontab`, `/etc/cron.d`, the login user's crontab, the run-parts directories and the timer units with the service each one starts, and the runs from the journal of cron over the last 24 hours; the crontabs of other users are root's only. `packages` asks `dpkg-query`, or `rpm` for a login user other than root only, since rpm run by root may write its database environment; it never runs `apt`. `journal` reads the services behind the websites by a fixed list of name patterns, never `sshd`, `sudo` or `systemd-logind`, whose journals carry logins and addresses; the unit must exist on the host, and an alias such as `mysql.service` leads to the journal of the unit it names, `mariadb.service`, when that one is on the list too.

## Configuration

`servergate install` writes these variables into `.mcp.json`. You rarely edit them by hand.

| Variable                 | Meaning                                                            | Default                                 |
| ------------------------ | ------------------------------------------------------------------ | --------------------------------------- |
| `SERVERGATE_HOSTS`       | Aliases or glob patterns this repository may reach                 | none: no host is reachable              |
| `SERVERGATE_ALLOW_ROOT`  | `1` accepts aliases that log in as root                            | refused                                 |
| `SERVERGATE_EXTRA_ROOTS` | Extra readable directories, such as an application's log folder    | none                                    |
| `SERVERGATE_WP_DOCROOTS` | Docroots the `wordpress` tool may use; setting it enables the tool | tool disabled                           |
| `SERVERGATE_PM2_STATUS`  | `1` enables the `pm2_status` tool                                  | tool disabled                           |
| `SERVERGATE_AUDIT`       | Path of the local audit log                                        | `~/.local/state/servergate/audit.jsonl` |

## Documentation

- [docs/install.md](docs/install.md): machine setup, per-repository setup, removal, troubleshooting.
- [docs/architecture.md](docs/architecture.md): how a call travels, modules, tool reference.
- [docs/security.md](docs/security.md): threat model, invariants, known limits.
- [docs/development.md](docs/development.md): tests, adding a tool, releasing.
- [docs/verification.md](docs/verification.md): what was tested, where, and what was not.
- [ROADMAP.md](ROADMAP.md): features not built yet, by family and priority.

No license has been chosen yet.
