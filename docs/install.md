# Installing servergate

Two steps: the program goes on the machine once, then each repository is given its own hosts.

## 1. Once per machine

Prerequisites: an OpenSSH client (`ssh -V`), [`uv`](https://docs.astral.sh/uv/), and working `Host` aliases in `~/.ssh/config`.

```bash
uv tool install git+ssh://git@gitlab.example.com/tools/servergate.git@v0.1.0   # from your Git server
uv tool install /path/to/servergate                                            # or from a checkout
servergate --version
```

If `servergate` is not found afterwards, run `uv tool update-shell` and open a new terminal.

## 2. Once per repository

Run this at the root of the repository whose agent should see the servers.

```bash
servergate hosts                                    # every alias of ~/.ssh/config, with its login user
servergate install --hosts acme-preprod,acme-prod   # only these hosts become reachable from this repository
servergate doctor --host acme-preprod               # starts the server as .mcp.json declares it, read-only checks
```

Then restart Claude Code in the repository and approve the `servergate` server when asked. `/mcp` shows whether it is connected.

Commit the three files `install` touched, so teammates get the same setup. Each of them needs step 1 on their own machine, and the same alias names in their `~/.ssh/config`.

To let an agent do this step, give it the host names yourself: "Run `servergate install --hosts acme-preprod` at the repository root, then `servergate doctor --host acme-preprod`, and report the result." Choosing the hosts is a human decision.

### What `install` writes

| File                    | Change                                                                                         | Existing content                       |
| ----------------------- | ---------------------------------------------------------------------------------------------- | -------------------------------------- |
| `.mcp.json`             | Adds or replaces the `servergate` entry under `mcpServers`                                     | Other servers and keys are kept        |
| `.claude/settings.json` | Adds `mcp__servergate__*` to `permissions.allow`                                               | Other rules and settings are kept      |
| `CLAUDE.md`             | Adds or replaces the section between `<!-- servergate:start -->` and `<!-- servergate:end -->` | Everything outside the markers is kept |

Running `install` again with the same options changes nothing. If `.mcp.json` or the settings file is not valid JSON, `install` stops before writing anything.

```json
{
  "mcpServers": {
    "servergate": {
      "command": "servergate",
      "args": ["serve"],
      "env": { "SERVERGATE_HOSTS": "acme-preprod,acme-prod" }
    }
  }
}
```

### Options

| Option             | Effect                                                                                               |
| ------------------ | ---------------------------------------------------------------------------------------------------- |
| `--hosts A,B`      | Required. Exact aliases or glob patterns (`acme-*`). An exact alias must exist in `~/.ssh/config`    |
| `--read-root DIR`  | Adds a readable directory on the hosts, for application logs outside `/var/log`. Repeatable          |
| `--wp-docroot DIR` | Enables the experimental `wordpress` tool for that docroot. WP-CLI runs the site's code. Repeatable  |
| `--allow-root`     | Accepts aliases that log in as root. Without it, such an alias is an error, or is left out of a glob |
| `--deny-ssh`       | Also adds `deny` rules for `ssh`, `scp`, `sftp` and `rsync` in Claude Code's Bash tool               |
| `--no-permissions` | Skips the allow rule: Claude Code asks before each tool call                                         |
| `--source SPEC`    | Starts the server with `uvx --from SPEC` instead of the `servergate` found on `PATH` (see below)     |
| `--dir PATH`       | Repository to configure, instead of the current directory                                            |

`--deny-ssh` stops the usual spellings of those commands. Claude Code's documentation says such rules are not a security boundary: a script or `bash -c` gets around them.

## Alternative: pin the version in the repository

With `--source`, the repository names the exact version, and nobody installs `servergate` by hand. Each machine needs only `uv` and read access to the Git repository.

```bash
uvx --from git+ssh://git@gitlab.example.com/tools/servergate.git@v0.1.0 \
  servergate install --hosts acme-preprod --source git+ssh://git@gitlab.example.com/tools/servergate.git@v0.1.0
```

`.mcp.json` then starts `uvx --from <SPEC> servergate serve`. The first start downloads and builds the package; later starts use uv's cache.

## Password-only hosts

`servergate` never types a password. If `SSH_ASKPASS` is set in the environment Claude Code starts from, `ssh` calls that program instead of prompting, and `servergate` passes it the alias in `SSH_VAULT_ENTRY`.

```sh
#!/bin/sh
# Print the password of the host named by $SSH_VAULT_ENTRY. Replace with your vault's command-line client.
exec cat "$HOME/.vault/$SSH_VAULT_ENTRY"
```

Tested on Linux with a stand-in vault. On Windows the program must be an executable or a `.cmd`; this has not been tested.

## Removing

1. Delete the `servergate` entry from `.mcp.json`.
2. Delete `mcp__servergate__*` (and the `Bash(ssh *)` family, if you added it) from `.claude/settings.json`.
3. Delete the marked section from `CLAUDE.md`.
4. On the machine: `uv tool uninstall servergate`.

## Troubleshooting

| Symptom                                           | Likely cause                                                        | Fix                                               |
| ------------------------------------------------- | ------------------------------------------------------------------- | ------------------------------------------------- |
| `servergate: command not found`                   | uv's tool directory is not on `PATH`                                | `uv tool update-shell`, new terminal              |
| `install`: "is not a Host alias of ~/.ssh/config" | Typo, or the alias lives in a file your config does not `Include`   | `servergate hosts` shows what is visible          |
| `install`: "logs in as root"                      | The alias uses `User root`                                          | Create a non-root alias, or pass `--allow-root`   |
| `REFUSED: no host is allowed`                     | `.mcp.json` has no `SERVERGATE_HOSTS`                               | Run `servergate install --hosts ...`              |
| `REFUSED: host ... is not allowed here`           | The alias is outside this repository's list                         | Re-run `install` with the right hosts             |
| `exit 255` and `Permission denied`                | Key not loaded in the SSH agent, or password-only host              | `ssh-add`, or see the password section            |
| `exit 255` and `Host key verification failed`     | First contact with that host from this machine                      | Connect once by hand to accept the key            |
| `doctor`: "'servergate' not found in PATH"        | The repository uses the plain command and this machine lacks step 1 | Install, or re-run `install --source ...`         |
| `servergate` shown as pending approval            | Project servers need a one-time approval                            | Restart Claude Code in the repository and approve |
| Claude Code asks before each call                 | The folder is not trusted, or the allow rule is missing             | Check `.claude/settings.json`                     |
