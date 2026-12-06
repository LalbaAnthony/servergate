# Security

## What "read-only" means here

The server knows nothing about `servergate`. The SSH account it logs in with keeps every right it has, including writing. Read-only is a property of this package's code, not of the system.

So every line that builds a remote command is security code. A defect there becomes a write on a live server. If you can afford one action per server, a dedicated Unix account without write access is a stronger guarantee than anything in this repository, and the two combine.

## Threat model

| Threat                                                       | Covered | By what                                                                            |
| ------------------------------------------------------------ | ------- | ---------------------------------------------------------------------------------- |
| The agent decides to "fix" the server                        | Yes     | No write tool, no free-form command                                                |
| A log line tells the agent to act (prompt injection)         | Partly  | Nothing here can write; the agent can still be pushed to read and repeat data      |
| Forged argument: host, path, search string                   | Yes     | Alias check, `shlex.quote`, enumerations, path resolution                          |
| An agent in repository A reaches the servers of customer B   | Yes     | `SERVERGATE_HOSTS` per repository; no default                                      |
| Root login used by accident                                  | Yes     | Refused unless `SERVERGATE_ALLOW_ROOT=1`                                           |
| Secrets in the output                                        | Partly  | Bounded roots, secrets files refused by name, pattern redaction                    |
| The agent bypasses `servergate` and runs `ssh` in a terminal | No      | That is Claude Code's permission system; `install --deny-ssh` adds a tripwire only |
| A malicious user on the developer machine                    | No      | They already hold the SSH keys                                                     |
| Someone edits `.mcp.json` to widen the hosts                 | No      | The file is the configuration; review it like code                                 |
| The code `.mcp.json` starts changes without review           | Partly  | `install` pins a release tag; a branch given to `--source` runs whatever it holds  |
| A push to `main` releases code nobody reviewed               | No      | Every push to `main` is released; protect `main` and review before merging         |

## Invariants

1. **No free-form command.** No tool parameter is a command, a fragment of one, or an option.
2. **Fixed scripts.** Every remote script is a module-level `Script` constant. `SSH` runs only a `Rendered` script, which only `Script.render()` builds; `tests/test_structure.py` fails on a `Script` built inside a function or a `Rendered` built anywhere else.
3. **Neutralised variables.** A value enters a script only through `Script.render()`, which passes a `str` through `shlex.quote`, writes an `int` as a number and refuses any other type. A choice is a `Literal` that selects a constant. A number is cast to `int` and bounded by the tool.
4. **Host is a known, allowed alias.** `policy.check_host()` runs before any connection. `--` precedes the alias on the `ssh` command line.
5. **No host by default.** With `SERVERGATE_HOSTS` unset, every call is refused.
6. **No root by default.** An alias that `ssh -G` resolves to `root` is refused, and so is one that cannot be resolved.
7. **Resolve, check, then read the resolved path.** `readlink -f` runs on the host; the result must sit under a readable root and must not be a secrets file by name. Two exceptions to the roots, both named by the server's own configuration, never by the agent alone: `.user.ini` and `.htaccess` for `php_effective`, which must resolve to exactly that name directly inside a docroot the web server configuration declares; and a log file that the nginx, Apache or PHP configuration declares, or one of its rotations, which must resolve to that name directly inside the resolved directory of the declared path, with `log` in the declared file name (`policy.is_declared_log`).
8. **Filtered output.** Everything a tool returns went through `SSH.text()`: redaction, clipping, audit. The raw runner `SSH._run()` is private to `ssh.py`; its only other caller is `SSH.resolve()`, whose output is a path that is checked, never returned. `tests/test_structure.py` fails on a use of `_run` outside `ssh.py`.
9. **Pure reads.** A script creates nothing on the host: no pid file, lock, cache or temporary file.
10. **Application code is opt-in.** A tool that executes the site's code is disabled unless configured.

## Checklist for adding or changing a tool

- [ ] The tool is a function decorated with `@tool` in a module of `src/servergate/tools/`; an opt-in tool passes `enabled=`.
- [ ] The script is a module-level `Script` constant of that module. Its variable parts follow invariant 3.
- [ ] A refusal is a `policy.py` rule that raises `Refused`, not a string built in the tool.
- [ ] You read the manual page of every command and option: none writes, deletes, or runs another program.
- [ ] You checked wrappers too. `nginx -T` opens its pid file. Debian's `apache2ctl` creates run and lock directories before any sub-command. Reading the configuration files directly avoids both.
- [ ] The command does not execute application code. If it must, the tool is off by default and scoped by configuration.
- [ ] Output goes through `SSH.text()`.
- [ ] `tests/test_tools.py::test_no_script_writes_or_calls_an_impure_command` still passes without editing its forbidden list. It collects every `Script` constant of the package by itself.
- [ ] An offline test covers the normal case, a hostile input and the refusal.
- [ ] `commands/doctor.py` checks the refusal if the tool introduces a new kind.
- [ ] The tool table in `docs/architecture.md` is updated.

## Known limits

- **Redaction is a heuristic.** It keys on names (`password`, `secret`, `token`, `*_key`, `salt`, `authorization`, `credential`). A secret under another name passes; a harmless value under one of these names is masked.
- **Routing directives are not masked.** nginx `fastcgi_pass`, `proxy_pass`, `uwsgi_pass`, `scgi_pass`, `grpc_pass`, `memcached_pass` and Apache `ProxyPass`, `ProxyPassMatch`, `ProxyPassReverse` and their variants carry an address, which `sites` needs to find a site's PHP-FPM pool. The credentials of any URL (`scheme://user:password@host`) are masked wherever they appear, these directives included.
- **Per-directory PHP files.** `php_effective` reads `.user.ini` (non-comment lines) and the `php_value` and `php_flag` lines of `.htaccess`, only directly inside a docroot that the web server configuration declares, after resolving both on the host. Whoever can write that docroot decides what these files say, not where they are read. A docroot set to a system directory exposes only these two file names in it.
- **Parsed tools read more than they return.** `sites`, `php_effective` and `logs` read up to 2,000,000 characters of configuration, redacted, to parse it; `log_summary` and `read_config_or_log` with `since_minutes` read up to 20,000 log lines (10,000,000 characters). Their reply is clipped at 60,000 like any other. What they read crosses the network and the redaction, not the agent's context.
- **Declared logs outside the roots.** Whoever can write the nginx, Apache or PHP configuration decides which files outside the roots `read_config_or_log` and `log_summary` may read: a declared log and its rotations, with `log` in the declared name, never a secrets file by name. Such a person is already root or close to it. A path outside the roots costs one more read of the configuration before the refusal. `logs` lists, under `/var/log` and the extra roots, every regular file name with its size and time, and for each declared log the files of its directory whose name starts with the declared one, filtered on the developer machine.
- **Compressed logs.** A `.gz` file is read through `gzip -t` then `gzip -dc`: both only read the file and write to standard output.
- **Logs.** `/var/log` can hold personal data and tokens inside URLs. Whatever the agent reads goes to the model provider; `log_summary` returns client addresses and user agents. Check this against customer contracts.
- **`php_cli info`** prints the process environment.
- **`system crontab` and `system processes`** show command lines, which sometimes carry credentials.
- **`wordpress`.** WP-CLI loads `wp-config.php` and runs PHP from the docroot, even with `--skip-plugins --skip-themes`. The docroot must be listed in `SERVERGATE_WP_DOCROOTS`; it has never been run against a real WP-CLI.
- **Account rights.** With too few rights, some reads fail (`/var/log/apache2`, for instance). The tool never tries to elevate.
- **Audit log.** Local, unsigned, and skipped silently if unwritable. It records what `servergate` ran, not what the agent did elsewhere.
- **Shell-less hosting.** SFTP-only accounts and FTP-only hosting are out of reach.

## Real data

No real alias, address, user name or server output belongs in this repository: not in code, tests, documentation or commit messages. Use `acme-prod` and `203.0.113.x`. The audit log stays outside the repository.

## Reporting a problem

A request that should have been refused and was not is a security defect. Record the tool, the arguments and the audit line, with identifying values replaced, and treat it before any feature work.
