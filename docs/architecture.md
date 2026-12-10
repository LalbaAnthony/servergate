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
7. `SSH.text()` redacts recognised secrets, clips the output at 60,000 characters and prefixes `exit N` on failure. `SSH.read()` serves a tool that parses the output instead of returning it: it redacts the same way, clips at 2,000,000 characters unless the tool asks for another limit, and raises a failure as `Failed`, so no line the script prints passes for one. Every parsed read goes through it: `sites`, `php_effective`, `logs`, `node_apps`, `node_runtime`, `journal`, `pm2_status` and the six tools of the deployed code clip their own reply at 60,000; `drift` parses up to 10,000,000 characters of digests; `log_summary` and `read_config_or_log` with `since_minutes` parse up to 20,000 lines of a log, at most 10,000,000 characters; `read_config_or_log` with `from_line` numbers the lines it reads. A failure that the tool cannot do without is its reply; a read the tool can go on without (the configuration read to find the logs it declares, a file of `node_apps`, a `.user.ini`) is named in the reply or treated as declaring nothing. A script that prints several files, each after a line starting with a random marker, has each file redacted on its own; a JSON file (`package.json`, `dump.pm2`, `pm2 jlist`) is redacted as JSON, so it still parses: the value of a key that names a secret is replaced whole. A word that names a secret at the end of a line masks the next line too, so the scripts of the deployed code end every line they print with `|` (`confparse.SEAL`): a mask then stops on its own line, and a line that lost its seal was masked, which the parser treats as unknown, never as the line after it.
8. `grep`, where the tool has it, is applied on the developer machine. Only `read_config_or_log` sends its search string to the host, quoted, as a fixed string, and only when it searches the whole file; with `from_line` or `since_minutes` it filters the lines read, locally. The `site` and `directive` of `php_effective` never reach the host: they select among the parsed sites and directives. Nor does the `site` of `tls_certificates`: the name it sends as SNI is one the configuration writes for that site.
9. A `Refused`, `NotFound` or `Failed` raised at any step is turned into its `REFUSED: ...`, `NOT FOUND: ...` or `exit N` text by the tool registry.

## Modules

| Module                  | Role                                                                                                                  |
| ----------------------- | --------------------------------------------------------------------------------------------------------------------- |
| `__init__.py`           | Version; `REPOSITORY`, where servergate is published; `SPEC`, its release tag, pinned by `install`; `SERVER_NAME`     |
| `config.py`             | Reads `SERVERGATE_*` and validates directories                                                                        |
| `policy.py`             | Every refusal rule: allowed hosts and root logins, readable roots, declared logs and the logs next to a docroot, secrets files by name, docroots, the files of application roots, PM2 homes and docroots (WordPress, uploads, Composer), journal units, the roots `drift` compares and the repository directory it reads |
| `inventory.py`          | Aliases from `~/.ssh/config` (with `Include`) and what `ssh -G` resolves them to; never connects                      |
| `script.py`             | `Script`, a remote script constant, and `render()`, the only way a value enters one                                   |
| `ssh.py`                | The single place a remote command runs: `SSH.text()` for tool output, `SSH.read()` for an output the tool parses, `SSH.resolve()` and `SSH.resolve_all()` for paths; audit log |
| `output.py`             | `Refused`, `NotFound`, `exit N` and `Failed`; secret redaction (JSON documents as JSON), clipping, the local `grep` filter      |
| `confparse.py`          | The shapes of what the reading scripts print: `@@` sections, `file:line:content` lines, `grep -n` lines, `[section]` headers, the seal at the end of a line; never connects |
| `logsource.py`          | `DeclaredLog`: a log file that a configuration line names, and its absolute path on the host; never connects          |
| `webconfig.py`          | Parses nginx, Apache, PHP ini and PHP-FPM lines into sites, pools, proxy backends, Passenger apps, declared logs and the order of PHP settings; puts the lines of the files an include line led to in its place; never connects |
| `certificates.py`       | The handshakes of `tls_certificates` from the parsed sites (name, address, port), what `openssl` printed, the reply; never connects |
| `nodeconfig.py`         | Parses processes, sockets, Node.js installations, PM2 homes and dumps, `package.json`; joins them into applications and to the sites of `webconfig.py`; never connects |
| `systemd.py`            | systemd unit files with their drop-ins, where a unit's standard output and error go, the unit of a cgroup; never connects |
| `pm2.py`                | The entries of `dump.pm2` and `pm2 jlist`; never connects                                                             |
| `passenger.py`          | Passenger's setting keys, whether settings run an application and from which root                                     |
| `logparse.py`           | Reads log lines locally: the time of each format (JSON lines of Node.js included), error signatures, access log fields; never connects |
| `wpfiles.py`            | WordPress installs of a docroot from the files found, their version and header lines; the walk of an uploads directory; never connects |
| `packages.py`           | The `name` and `version` lines of `composer.lock` and `installed.json`, the top-level entries of npm, yarn and pnpm lockfiles, joined to `package.json`; never connects |
| `permissions.py`        | The mode, owner and group of each component of a path, checked against a user and its groups; the paths PHP writes; never connects |
| `manifest.py`           | The size and SHA-256 of each file of a deployed directory, the same walk of the local repository, and their comparison |
| `tools/registry.py`     | `@tool`, `Context`, the registry that the server, `doctor` and the tests read                                         |
| `tools/<family>.py`     | One module per family of tools (`hosts`, `system`, `php`, `web_server`, `sites`, `node`, `files`, `logs`, `deployed`, `wordpress`) with its `Script`s |
| `tools/declared.py`     | No tool. What several tools read: the web server and PHP configuration and the files its include lines lead to (`follow_includes`), the systemd units and PM2 homes, the files they name (`fetch`), the paths a fixed pattern finds under a declared directory (`matching`, `expand`, `accept`), and `readable()`, the path rule of the file tools |
| `tools/reading.py`      | No tool. The scan of the end of a log with the server's clock, and the bounds the file, log and journal tools share |
| `tools/active_lines.py` | No tool. The shell code that prints the active lines of configuration files, for `declared.py`, `php.py` and `web_server.py` |
| `server.py`             | Builds the MCP server from the tools the configuration enables                                                        |
| `commands/install.py`   | Merges `.mcp.json`, `.claude/settings.json` and the `CLAUDE.md` section                                               |
| `commands/doctor.py`    | Minimal MCP client over stdio; starts the server as `.mcp.json` declares it and checks it                             |
| `commands/serve.py`     | Starts the server on stdio                                                                                            |
| `commands/hosts.py`     | Lists the aliases of `~/.ssh/config` with their login                                                                 |
| `cli.py`                | Wires the commands into `servergate serve`, `install`, `doctor`, `hosts`                                              |

`tests/test_structure.py` keeps the layout honest: a `Script` is never built inside a function (so the write tripwire, which collects module constants, sees every script), only `Script.render()` builds a `Rendered` script, nothing outside `ssh.py` reaches the raw runner, only `ssh.py`, `inventory.py` and `commands/doctor.py` start processes, no tool reads a failure from the text of an output, and no module of `tools/` imports a module that declares tools: what several tools share lives in `declared.py`, `reading.py` and `active_lines.py`, which declare none.

## Tools

| Tool                 | Parameters                           | What runs on the host                                                                                    |
| -------------------- | ------------------------------------ | -------------------------------------------------------------------------------------------------------- |
| `list_hosts`         | none                                 | Nothing. Lists the usable aliases                                                                        |
| `host_overview`      | `host`                               | Reads `/etc/os-release`, `/proc/meminfo`, `/etc/timezone`; `uname`, `uptime`, `nproc`, `date`, `id -un`; tests which config and panel directories exist; `php -v`; `node -v` with `NODE_OPTIONS` cleared; counts the PM2 daemons in `ps` |
| `sites`              | `host`                               | One `grep` of the non-comment lines of the nginx, Apache, PHP ini and PHP-FPM files; then, for each level of include (four at most), the glob of the include targets with `readlink -f` of each match in one connection, and a `grep` of the non-comment lines of the accepted files in another; joined locally |
| `php_effective`      | `host`, `site`, `directive`          | The same reads; then `readlink -f` of the site's docroot and of its `.user.ini` or `.htaccess`, and a `grep` of that file |
| `tls_certificates`   | `host`, `site`                       | The same reads; then `date`, `openssl version`, and only with OpenSSL 1.1.1 or later, for each site and TLS port: `openssl s_client -connect <address>:<port> -servername <name>` with standard input from `/dev/null`, under `timeout 5` where the host has it, filtered to its chain and verify lines, and `openssl x509 -noout -subject -issuer -startdate -enddate -ext subjectAltName` of the certificate it printed; no handshake starts after 20 s |
| `system`             | `host`, `what`                       | `cat /etc/os-release; uname -r` · `df -h` · `free -m` · `crontab -l` · `ss -tln` · `ps` sorted by memory |
| `php_cli`            | `host`, `what`, `grep`               | `php -v` · `php -m` · `php --ini` · `php -i`                                                             |
| `php_ini`            | `host`, `sapi`, `grep`               | `grep` of the non-comment lines of that SAPI's ini, `conf.d` and pool files                              |
| `web_server_config`  | `host`, `server`, `grep`             | `grep` of the non-comment lines of the nginx or Apache files; `ls` of the Apache module directory        |
| `list_dir`           | `host`, `path`                       | `readlink -f`, then `ls -la` on the resolved path                                                        |
| `node_apps`          | `host`                               | `ps`, the systemd unit of each process (`/proc/*/cgroup`), `ls -l` of `/proc/*/cwd` and `/proc/*/exe`, `ss -tlnp` and `ss -xlp` (or `netstat`); a `grep` of the unit files and drop-ins whose `ExecStart` names node, npm, npx, yarn, pnpm or pm2; the Node.js installations as `node_runtime`; the PM2 homes; the configuration read of `sites`; then two rounds of `readlink -f` of every wanted file and directory in one connection, and a read of the files `policy.py` accepted: `head -c 262144` of `package.json`, `.nvmrc`, `.node-version` and `dump.pm2`, `grep` of the Passenger lines of `.htaccess` |
| `node_runtime`       | `host`                               | `command -v node`, `readlink -f` and `stat` of the binaries in the usual places, `node -v` (with `NODE_OPTIONS` cleared) of those that root or the login user owns, with their directory; `grep` of the `version` line of the `package.json` of their global packages |
| `journal`            | `host`, `unit`, `lines`, `since_minutes`, `grep` | The `grep` of the unit files of `node_apps`; then `date` and `journalctl --no-pager --output=short-iso --unit=<unit>` (`--user-unit` for a user unit; both, one call each, for a name that is both a system and a user service), `--since` and `--lines`; `grep` is applied locally |
| `pm2_status`         | `host`                               | Off by default. For each PM2 home of a running daemon and `~/.pm2`: ownership, pid file, `/proc/<pid>` and `rpc.sock` tests, then `pm2 jlist` with that home, the daemon's node first on `PATH` and `NODE_OPTIONS` cleared |
| `read_config_or_log` | `host`, `path`, `grep`, `tail_lines`, `context`, `from_line`, `since_minutes` | `readlink -f` (outside the roots: also the configuration read of `sites`, the unit and PM2 reads of `logs` when the configuration declares no log of that name, and `readlink -f` of the directories of the logs declared under that name, all in one connection), then on the resolved path `tail -n`, `grep -n -i -F -m 500 [-C n]`, `tail -n +N \| head -n M`, or `date` and `tail -n 20000`; through `gzip -t` then `gzip -dc` for a `.gz` file |
| `logs`               | `host`                               | The configuration read of `sites`; the unit files of `node_apps`, the PM2 homes and their `dump.pm2`; then `date`, `stat` of the files under `/var/log/` and the extra roots three levels deep, `[ -r ]` tests, and for each declared log `readlink -f` of its directory and `stat` of its files |
| `log_summary`        | `host`, `path`, `kind`, `lines`, `since_minutes` | As `read_config_or_log`: `readlink -f`, then `date` and `tail -n` (`gzip -dc` for `.gz`); grouped locally |
| `wordpress_inventory` | `host`                              | The configuration read of `sites`; in each docroot, the glob of the WordPress paths with `readlink -f` of each match, in one connection; then of each accepted file `stat -c %Y` and the `$wp_version` line of `version.php` (`grep -m 1`) or the header lines in the first 8 KiB (`head -c 8192 \| grep -i -E`) |
| `uploads_php`        | `host`                               | The configuration read of `sites`; the glob of the uploads directories with `readlink -f`; then `date` and a walk of each accepted directory, a recursive `sh` function over globs, with `stat -c` of each `.php`, `.phtml` and `.phar` name |
| `composer_packages`  | `host`                               | The configuration read of `sites`; `readlink -f` of `composer.lock` and `vendor/composer/installed.json` in each docroot and its parent; then `grep -n` of their section, `name` and `version` lines |
| `node_lockfiles`     | `host`                               | The reads of `node_apps`; then `grep -n` of the top-level entries of `package-lock.json`, `npm-shrinkwrap.json` and `node_modules/.package-lock.json`, `grep -n -A 1` of the entries of `yarn.lock`, and `sed -n` of `pnpm-lock.yaml` up to its `packages:` |
| `permissions`        | `host`                               | The configuration read of `sites` and the reads of `node_apps`; then for each path its nearest existing part, `readlink -f` of it, `stat -c '%a\|%U\|%G\|%F\|%n'` of each component of both, and `id -Gn` of each user |
| `drift`              | `host`, `root`, `path`               | The configuration read of `sites` (and the reads of `node_apps` for a root it does not declare); `readlink -f` of `root`; then a walk of the resolved directory with `stat -c 'size %s %n'` and `sha256sum` of its files, directory by directory; the local repository is walked on the developer machine |
| `wordpress`          | `host`, `docroot`, `what`            | `readlink -f`, then `wp <what> --path=... --skip-plugins --skip-themes`                                  |

Files read by `php_ini` and `web_server_config`:

| Layout         | PHP                                                                                             | Web server                                                                                                                                             |
| -------------- | ----------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Debian, Ubuntu | `/etc/php/*/{cli,fpm,apache2}/php.ini`, `conf.d/*.ini`, `fpm/php-fpm.conf`, `fpm/pool.d/*.conf` | `/etc/nginx/nginx.conf`, `conf.d/*.conf`, `sites-enabled/*` · `/etc/apache2/apache2.conf`, `ports.conf`, `conf-enabled/*.conf`, `sites-enabled/*.conf` |
| RHEL family    | `/etc/php.ini`, `/etc/php.d/*.ini`, `/etc/php-fpm.conf`, `/etc/php-fpm.d/*.conf`                | `/etc/httpd/conf/httpd.conf`, `/etc/httpd/conf.d/*.conf`                                                                                               |
| Plesk          | `/opt/plesk/php/*/etc/php.ini`, `php.d/*.ini` (`cli`, `fpm`), `php-fpm.conf`, `php-fpm.d/*.conf` (`fpm`) | The Debian or RHEL files; the vhosts in `/var/www/vhosts/system/<domain>/conf/` through their include lines, in the reads of `sites`                              |
| cPanel EA4     | `/opt/cpanel/ea-php*/root/etc/php.ini`, `php.d/*.ini` (`cli`, `fpm`), `php-fpm.conf`, `php-fpm.d/*.conf` (`fpm`) | `/etc/apache2/conf/httpd.conf`; the files of `/etc/apache2/conf.d/` through its include lines, in the reads of `sites`                                       |

The web server is never asked to dump its own configuration. `nginx -T` opens its pid file, and Debian's `apache2ctl` creates its run and lock directories before any sub-command; neither is a pure read.

## Replies

A tool returns text. Three prefixes carry status, so the agent can tell them apart:

| Prefix           | Meaning                                                                |
| ---------------- | ---------------------------------------------------------------------- |
| `REFUSED: ...`   | Policy said no: host, path, secrets file, docroot, journal unit, the root or repository directory of `drift`. Final |
| `NOT FOUND: ...` | The thing is not on this host: no nginx, no such folder                |
| `exit N`         | The remote command failed; its output follows                          |

## Readable paths

Directories: `/etc/nginx/`, `/etc/apache2/`, `/etc/httpd/`, `/etc/php/`, `/etc/php.d/`, `/etc/php-fpm.d/`, `/var/log/`, the configuration directories of the hosting panels (`/var/www/vhosts/system/*/conf/` and `/var/www/vhosts/system/*/etc/` of Plesk, never the vhost directory itself; `/opt/plesk/php/*/etc/`; `/opt/cpanel/ea-php*/root/etc/`), plus `SERVERGATE_EXTRA_ROOTS`. A `*` of a panel root stands for one path component, never `.` or `..`; on a host without the panel they match nothing. Single files: `/etc/php.ini`, `/etc/php-fpm.conf`.

Files an nginx `include` or Apache `Include` / `IncludeOptional` line leads to, for the reads of the web configuration (`sites` and the tools that use it): the target is resolved against `/etc/nginx` or Apache's `ServerRoot`, its glob expanded and each match resolved on the host, and a match is read only when it resolves under a readable root and is no secrets file by name (`policy.check_included_file`). A target written with a variable, or whose resolved path holds a `:`, is not read. At most 200 matches of one target are looked at and 500 files read per level.

A path is resolved on the host with `readlink -f` first, so `..` and symbolic links are judged by where they lead. Then a name check refuses secrets files wherever they are: `.env*`, `wp-config*.php`, `.htpasswd`, private keys and certificate bundles (`*.key`, `*.pem`, `*.p12`, `*.pfx`), `id_rsa` and friends, `shadow` and `gshadow`, `.my.cnf`, `.pgpass`, `.netrc`, `auth.json`, `.npmrc`, `.yarnrc`, `.yarnrc.yml`, `*.kdbx`.

Declared log files, for `read_config_or_log` and `log_summary`: a file outside the roots is read when the nginx, Apache or PHP configuration names it as a log (site `access_log`, `error_log`, `CustomLog`, `ErrorLog`, Passenger's `passenger_log_file` and `PassengerLogFile`, pool `slowlog`, `access.log` and `php_admin_value[error_log]`, the PHP-FPM and ini `error_log`), or when it is one of its rotations: `name.1`, `name.2.gz`, `name.gz`, `name-20261205`. The configuration is read only for a path outside the roots. The declared directory is resolved on the host and the resolved file must sit directly in it with that name (`policy.is_declared_log`). A declared file name without `log` in it opens nothing, so a configuration that points `error_log` at another file does not make it readable. `list_dir` does not apply this rule. `${APACHE_LOG_DIR}` is read as `/var/log/apache2`, a relative Apache path as relative to `/etc/apache2` or `/etc/httpd`; a path written with another variable, relative nginx and PHP-FPM paths, pipes and syslog are listed by `logs` but name no file.

Per-directory PHP files, for `php_effective` only: `.user.ini` (its non-comment lines) and `.htaccess` (its `php_value` and `php_flag` lines), directly inside a docroot that the nginx or Apache configuration declares. The agent never names the path: it comes from the site's `root` or `DocumentRoot`. The docroot and the file are resolved on the host, and the file must be exactly `<resolved docroot>/.user.ini` or `<resolved docroot>/.htaccess` (`policy.check_declared_file("docroot", ...)`). A symbolic link that leads elsewhere makes the whole reply `REFUSED`.

Declared log files of Node.js applications, for `read_config_or_log`, `log_summary` and `logs`, under the same rule (`policy.is_declared_log`): the file of `StandardOutput=` or `StandardError=` (`append:`, `file:`, `truncate:`) of a systemd unit that starts Node.js, standard error going to the file of standard output unless `StandardError=` names another target (systemd's default is `inherit`); the `pm_out_log_path` and `pm_err_log_path` of each app of a `dump.pm2`, and the `pm2.log` of its PM2 home; with their rotations, pm2-logrotate's `name__2026-12-05_00-00-00.log` included. They are read only when the web server and PHP configuration declare no log of that name.

Logs next to a docroot, for `read_config_or_log`, `log_summary` and `logs`, under the same rule: `wp-content/debug.log`, `app/debug.log` and `wp/wp-content/debug.log` in a docroot that the configuration declares, `storage/logs/*.log` (Laravel) and `var/log/*.log` (Symfony) in its project directory, the parent of a docroot named `public`, else the docroot (`policy.DOCROOT_LOGS`). A `*` stands for one file name ending in `.log`, never a `/`. `logs` says when such a log lies inside the docroot, where anyone may download it over HTTP. A `WP_DEBUG_LOG` path set in `wp-config.php` is not found.

Files of Node.js applications, for `node_apps` and `node_lockfiles` only. The agent never names a path: each directory comes from the host. In an application root (the `WorkingDirectory` of a unit that starts Node.js, the working directory of a running Node.js process of the login user, a Passenger app root, the `pm_cwd` of a PM2 app): `package.json`, `.nvmrc`, `.node-version`, and for `node_lockfiles` `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml` and `node_modules/.package-lock.json`, of which only the top-level entries are printed (`policy.check_declared_file("app", ...)`). In a PM2 home (that of a running daemon, the `PM2_HOME` of the unit `pm2 startup` writes, a `.pm2` directory of a home directory): `dump.pm2` (`policy.check_declared_file("pm2", ...)`). In a docroot that the Apache configuration declares: the `Passenger` lines of `.htaccess` (`policy.check_declared_file("docroot", ...)`). Every directory and file is resolved on the host in one connection, the resolved file must be exactly `<resolved directory>/<name>`, and only the accepted files are read, the first 256 KiB of each. `.env`, `.npmrc`, `ecosystem.config.js` and the other files of a root are never read.

Files of the deployed PHP code, in a docroot that the nginx or Apache configuration declares, at fixed paths relative to it; a `*` stands for one path component, expanded on the host, never a `/`:

- `wordpress_inventory` (`policy.check_declared_file("wordpress", ...)`): `wp-includes/version.php` and `wp/wp-includes/version.php`; in `wp-content`, `app` and `wp/wp-content`: `plugins/*.php`, `plugins/*/*.php`, `mu-plugins/*.php`, `themes/*/style.css` and the drop-ins `object-cache.php`, `advanced-cache.php`, `db.php`, `sunrise.php`. Of each, the `$wp_version` line or the header lines of its first 8 KiB.
- `uploads_php` (`"uploads"`): `wp-content/uploads`, `app/uploads`, `wp/wp-content/uploads`. The directory may lead elsewhere, to a directory also named `uploads` (the uploads a release shares with the others), never to `/`. Names, sizes, owners and times only.
- `composer_packages` (`"composer"`), in the docroot and in its parent: `composer.lock` and `vendor/composer/installed.json`, their section, `name` and `version` lines only. `auth.json` is never read.

Each pattern is expanded and each match resolved on the host in one connection; a match is accepted when it resolves to its own place under the resolved directory and is no secrets file by name. Only the accepted files are read.

The directories `drift` compares: on the host, `root` must be a docroot of the configuration, the project directory of a docroot named `public`, or an application root that `node_apps` finds (`policy.check_drift_root`), and must not resolve to `/`. On the developer machine, `path` is a directory relative to the repository in which the server runs, the one whose `.mcp.json` starts it, and must not lead out of it (`policy.check_repository_path`). Neither side reads `.git`, `vendor`, `node_modules`, `uploads`, `cache`, `.cache`, `dist`, `build`, `storage/logs`, `storage/framework`, `var/log`, `var/sessions`, secrets files by name or symbolic links (listed, not followed).

Journal, for `journal` only: a systemd service whose `ExecStart` starts Node.js, or an instance of such a template (`app@1.service` of `app@.service`), named as a unit name (`policy.check_journal_unit`).

## How `node_apps` joins the host

- The applications, in this order: each systemd service whose `ExecStart` starts node, npm, npx, yarn, pnpm, pm2-runtime, a program of `node_modules/.bin` or a shell that runs one (the unit `pm2 startup` writes is a PM2 daemon, not an application); each app of each PM2 home; each Passenger app of a site; then the Node.js processes none of them claims, grouped under their topmost Node.js ancestor (`npm start` -> `sh -c node server.js` -> `node server.js`). Only a shell that runs a command line (`sh -c`, `bash -lc`) is crossed: a terminal's shell starts a new application, so what a developer starts in the terminal of an editor written in Node.js (VS Code Server, for instance) is not grouped with the editor.
- A process belongs to a unit by its cgroup (`/proc/<pid>/cgroup`), an instance to its template. A PM2 app's processes are the children of its daemon that run its script; the other children are listed apart, as started after the last `pm2 save`. A Passenger app's processes are those whose title names its root.
- A unit's settings are its file, then its drop-ins in order; an empty `ExecStart=` or `Environment=` resets the list, as systemd does. `EnvironmentFile=` is named, never read.
- A unit's output goes where `StandardOutput=` and `StandardError=` send it, with systemd's defaults when they are unset: standard output to the journal, standard error wherever standard output goes. Each file is listed among the application's logs; `journal` is listed too, and `logs` names the unit among the services that log to the journal, unless both streams go to files.
- A site's proxy target (`proxy_pass`, with its `upstream` servers; Apache `ProxyPass`) is joined to the application that listens on that address, port or Unix socket; failing that, to one whose `PORT` says it should, and the reply says it is presumed. A local target that no application answers is listed with what listens there, if anything.
- The login user sees the working directory, binary and sockets of its own processes only. With `/proc` mounted `hidepid`, it does not see the others at all, and the reply says so.
- The state of a PM2 app is that of the last `pm2 save` (`dump.pm2`, with its date); `pm2_status` gives the live state when it is enabled.
- The Node.js version of an application is `node -v` of its binary when that installation is known, else the version its path carries (`/opt/plesk/node/20`, `.nvm/versions/node/v20.11.1`).

## How `sites` and `php_effective` join the configuration

- A site is an nginx `server` block (inside `http` or at the top of an included file) or an Apache `<VirtualHost>`. Regex server names and variables are not evaluated.
- An include line is followed (Readable paths, above): the lines of each file read take its place, so a `fastcgi_pass` in Debian's `snippets/fastcgi-php.conf` belongs to the `location` that includes it, and the server blocks of Plesk's `/var/www/vhosts/system/<domain>/conf/nginx.conf` are sites. A target the configuration read reads anyway (`/etc/nginx/sites-enabled/*`) is not read twice. Four levels at most, a file never inside itself: a loop and the level beyond are said. Each site lists its include lines with the files read and why the others were not; include lines outside the sites that were not read in full are listed after them, since the sites or logs they declare are missing.
- The PHP handler is `fastcgi_pass` (an `upstream` is resolved to its servers), Apache `SetHandler "proxy:..."` or `ProxyPassMatch ... fcgi://`, in the vhost first, then outside any vhost; otherwise the enabled Apache PHP module (`mods-enabled/php<version>.load`). Debian's `<IfModule !mod_php8.c>` around the PHP-FPM handler is evaluated against that module.
- A FastCGI address is matched to the pool whose `listen` is the same socket (`/var/run` and `/run` are one) or the same local port. The pool's path gives the PHP version, and so its `php.ini` and `conf.d`. On the RHEL layout, the version is not in the path and the files are `/etc/php.ini` and `/etc/php.d/*.ini`.
- The order of settings: ini files (the last line wins), the pool's `php_value` and `php_flag` then `php_admin_value` and `php_admin_flag` (or Apache `php_value` outside then inside the vhost), nginx `fastcgi_param PHP_VALUE` and `PHP_ADMIN_VALUE`, then `.user.ini` or `.htaccess`. A non-admin setting cannot change a value set by an admin one. `user_ini.filename` decides whether `.user.ini` is read. `[PATH=]` and `[HOST=]` ini sections are reported, not evaluated.

## How `logs` and `log_summary` read logs

- `logs` lists regular files only, three directory levels under each root. A file is grouped with its rotations under the name logrotate started from. Binary logs (journal, `wtmp`, `btmp`, `lastlog`) and secrets files by name are left out. Directories the login user cannot list and files it cannot read are said.
- Times are compared on the server's clock, which the scripts print first. nginx and Apache error logs and syslog write no time zone: they are read in the server's offset. A PHP line names its zone; it is read with the IANA time zone database, the system's or, where the system has none (Windows), that of the `tzdata` package. A name the database does not know is read as the server's offset, and the reply says so.
- A line without a time joins the entry above it: a PHP stack trace, the frames of a PHP-FPM slow log. An indented line joins the entry above it even when that one has no time: the `    at ...` frames of a Node.js stack. A time window leaves out the lines it cannot place.
- A JSON line of a Node.js logger (pino, bunyan, winston) takes its time from `time`, `timestamp`, `@timestamp` or `ts`: epoch milliseconds, epoch seconds or ISO 8601. Its level is a name, or a pino and bunyan number (50 is `error`).
- An error signature is the message without the time, process and connection ids, nginx client details, Monolog context, and with numbers, hexadecimal addresses, UUIDs and IPv4 addresses replaced. PHP line numbers (`on line 12`, `file.php:12`) are kept. A slow log entry is grouped by its script and its innermost frame. A JSON line is grouped by its level and its `msg` or `message`.
- An access line is read in the combined, `vhost_combined` and PHP-FPM default formats; a query string is dropped from the path. The request time is `rt=`, `request_time=` or a last field with three decimals, as nginx writes `$request_time`.

## How the deployed code is read

No tool of this family runs PHP, Node.js, WP-CLI, Composer or a package manager, or loads `wp-config.php`. Each directory comes from the host (Readable paths, above).

- WordPress: a `version.php` found under the docroot or `wp/` is a core; each content directory found is listed with it, or alone when no core is found. A plugin is a PHP file of `plugins` or of one of its subdirectories whose header names `Plugin Name`, as WordPress reads it, and a subdirectory without one is named apart; a must-use plugin is any PHP file of `mu-plugins`; a theme is a directory of `themes` with a `style.css`. What is installed is listed; which plugins and theme are active is in the database, which is not read, and a `WP_CONTENT_DIR` or `WP_PLUGIN_DIR` set elsewhere in `wp-config.php` is not seen. The reply says both.
- Uploads: the walk lists every name, hidden ones included, and prints `stat` of the `.php`, `.phtml` and `.phar` names in any case. A symbolic link is listed, never followed. It stops at 12 levels, 200,000 entries or 20 s, and says where; a directory the login user cannot open is named.
- Composer: `composer.lock` gives what was pinned, `vendor/composer/installed.json` what `composer install` put in `vendor`: its `dev` flag and `dev-package-names` (Composer 2) tell whether the development packages were deployed. A package whose versions differ, or present in one file only, is listed.
- Node.js: each direct dependency of `package.json` with its range, the version that `package-lock.json` (or `npm-shrinkwrap.json`), `yarn.lock` (v1 and Berry) or `pnpm-lock.yaml` (v5 to v9) pins, and the version of `node_modules/.package-lock.json`, what npm really installed. Several lockfiles, none, and development dependencies installed are said.
- Permissions: the user of a PHP-FPM pool, the `User` and `Group` of Apache for its PHP module (Debian's `${APACHE_RUN_USER}` read as `www-data`), or the user of a Node.js application, with its groups from `id -Gn` on the host. For each path it needs, each component is checked as the kernel does: search on every directory traversed, read on the target, write and search on a directory it writes in, write and search on the parent of a file it must create. Root passes. A path that does not exist is checked from its nearest existing part. A directory the login user cannot search hides what lies under it, and the reply says the path was not checked. ACLs, SELinux and AppArmor, capabilities and read-only mounts are not compared.
- Drift: the host prints the size and SHA-256 of each file, directory by directory; the developer machine walks the repository directory with the same exclusions and compares. A file that differs only by CRLF line ends (a Windows checkout) is told apart from a changed one. A file the host cannot read, or whose path the redaction masked, is counted, not compared. Both walks stop at 20 levels and 20,000 files, the host's also at 20 s, and the reply says so; 100 paths are listed per kind of difference, the others counted by directory.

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
- `tls_certificates` needs OpenSSL 1.1.1 or later on the host (`-ext` of `x509`; older versions write `~/.rnd` when they exit) and says so otherwise; LibreSSL is not used. Without `timeout` (coreutils), a handshake that hangs stops at the 30 s limit of the call.
- `ss`, `ps --sort` and `free` assume a Linux host with iproute2 and procps. `node_apps` reads `/proc` and falls back to `netstat` without `ss`; `journal` needs systemd's `journalctl` and a login user allowed to read the journal (groups `adm` or `systemd-journal`).
