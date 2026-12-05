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
2. **Fixed scripts.** Every remote script is a constant in `tools.py`.
3. **Neutralised variables.** A path or search string goes through `shlex.quote`. A choice is a `Literal`. A number is cast to `int` and bounded.
4. **Host is a known, allowed alias.** Checked before any connection. `--` precedes the alias on the `ssh` command line.
5. **No host by default.** With `SERVERGATE_HOSTS` unset, every call is refused.
6. **No root by default.** An alias that `ssh -G` resolves to `root` is refused, and so is one that cannot be resolved.
7. **Resolve, check, then read the resolved path.** `readlink -f` runs on the host; the result must sit under a readable root and must not be a secrets file by name.
8. **Filtered output.** Everything a tool returns went through `SSH.text()`: redaction, clipping, audit. The raw `SSH.run()` is used only to resolve paths, whose output is never returned.
9. **Pure reads.** A script creates nothing on the host: no pid file, lock, cache or temporary file.
10. **Application code is opt-in.** A tool that executes the site's code is disabled unless configured.

## Checklist for adding or changing a tool

- [ ] The script is a constant. Its variable parts follow invariant 3.
- [ ] You read the manual page of every command and option: none writes, deletes, or runs another program.
- [ ] You checked wrappers too. `nginx -T` opens its pid file. Debian's `apache2ctl` creates run and lock directories before any sub-command. Reading the configuration files directly avoids both.
- [ ] The command does not execute application code. If it must, the tool is off by default and scoped by configuration.
- [ ] Output goes through `SSH.text()`.
- [ ] `tests/test_tools.py::test_no_script_writes_or_calls_an_impure_command` still passes without editing its forbidden list.
- [ ] An offline test covers the normal case, a hostile input and the refusal.
- [ ] `doctor.py` checks the refusal if the tool introduces a new kind.
- [ ] The tool table in `docs/architecture.md` is updated.

## Known limits

- **Redaction is a heuristic.** It keys on names (`password`, `secret`, `token`, `*_key`, `salt`, `authorization`, `credential`). A secret under another name passes; a harmless value under one of these names is masked.
- **Logs.** `/var/log` can hold personal data and tokens inside URLs. Whatever the agent reads goes to the model provider. Check this against customer contracts.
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
