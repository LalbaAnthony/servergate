# Installing servergate

Nothing is installed by hand. Every command runs through `uvx`, which fetches `servergate` from its Git repository, builds it, and keeps the build in uv's cache. Each repository names the version it runs in its own `.mcp.json`.

## Prerequisites

On each machine: an OpenSSH client (`ssh -V`), [`uv`](https://docs.astral.sh/uv/) (`uvx --version`), read access to the servergate Git repository, and working `Host` aliases in `~/.ssh/config`.

## Choosing the version

The commands below run `servergate` from a package spec. Set it once per shell:

macOS, Linux, WSL or Git Bash:

```sh
SPEC=git+https://github.com/LalbaAnthony/servergate.git@main     # the latest release: each push to main publishes one
SPEC=git+https://github.com/LalbaAnthony/servergate.git@vX.Y.Z   # a given release
```

Windows PowerShell:

```powershell
$SPEC = "git+https://github.com/LalbaAnthony/servergate.git@main"     # the latest release: each push to main publishes one
$SPEC = "git+https://github.com/LalbaAnthony/servergate.git@vX.Y.Z"   # a given release
```

Releases and their changes: [CHANGELOG.md](../CHANGELOG.md).

Whatever spec runs it, `install` writes into `.mcp.json` the release tag of the code it runs: `uvx --from git+https://github.com/LalbaAnthony/servergate.git@vX.Y.Z servergate serve`. The code at that tag is the only barrier between the agent and the servers (see [security.md](security.md)), and a release tag does not move: the repository keeps running the release it was set up with until someone upgrades it.

`--source SPEC` writes another spec instead: a commit (`git+https://github.com/LalbaAnthony/servergate.git@<commit>`), a fork, or a local checkout for development. A branch given to `--source` changes the code those repositories run without any change in them. A local path works only on machines where that path exists: keep it out of a committed `.mcp.json`.

The first run of a spec downloads and builds the package; later runs reuse uv's cache.

## Per repository

Run this at the root of the repository whose agent should see the servers.

macOS, Linux, WSL or Git Bash:

```sh
uvx --from "$SPEC" servergate hosts                        # every alias of ~/.ssh/config, with its login user
uvx --from "$SPEC" servergate install --hosts acme-preprod,acme-prod   # only these hosts become reachable from this repository
uvx --from "$SPEC" servergate doctor --host acme-preprod   # starts the server as .mcp.json declares it, read-only checks
```

Windows PowerShell:

```powershell
uvx --from "$SPEC" servergate hosts                        # every alias of ~/.ssh/config, with its login user
uvx --from "$SPEC" servergate install --hosts "acme-preprod,acme-prod"   # only these hosts become reachable from this repository
uvx --from "$SPEC" servergate doctor --host acme-preprod   # starts the server as .mcp.json declares it, read-only checks
```

`install` ends by printing the exact `doctor` command for the release it pinned.

Then restart Claude Code in the repository and approve the `servergate` server when asked. `/mcp` shows whether it is connected.

Commit the three files `install` touched, so teammates get the same setup and the same version. Each of them needs only the prerequisites above, with the same alias names in their `~/.ssh/config`.

To let an agent do this step, give it the spec and the host names yourself: "Run `uvx --from <spec> servergate install --hosts acme-preprod` at the repository root, then `uvx --from <spec> servergate doctor --host acme-preprod`, and report the result." Choosing the hosts is a human decision.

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
      "command": "uvx",
      "args": ["--from", "git+https://github.com/LalbaAnthony/servergate.git@vX.Y.Z", "servergate", "serve"],
      "env": { "SERVERGATE_HOSTS": "acme-preprod,acme-prod" }
    }
  }
}
```

### Options

| Option             | Effect                                                                                               |
| ------------------ | ---------------------------------------------------------------------------------------------------- |
| `--hosts A,B`      | Required. Exact aliases or glob patterns (`acme-*`). An exact alias must exist in `~/.ssh/config`    |
| `--source SPEC`    | Pins SPEC in `.mcp.json` instead of this version's release tag: a commit, a fork, a local checkout   |
| `--read-root DIR`  | Adds a readable directory on the hosts, for application logs outside `/var/log`. Repeatable          |
| `--wp-docroot DIR` | Enables the experimental `wordpress` tool for that docroot. WP-CLI runs the site's code. Repeatable  |
| `--pm2-status`     | Enables `pm2_status`, which runs `pm2 jlist` against the running PM2 daemons of the login user       |
| `--allow-root`     | Accepts aliases that log in as root. Without it, such an alias is an error, or is left out of a glob |
| `--deny-ssh`       | Also adds `deny` rules for `ssh`, `scp`, `sftp` and `rsync` in Claude Code's Bash tool               |
| `--no-permissions` | Skips the allow rule: Claude Code asks before each tool call                                         |
| `--dir PATH`       | Repository to configure, instead of the current directory                                            |

`--deny-ssh` stops the usual spellings of those commands. Claude Code's documentation says such rules are not a security boundary: a script or `bash -c` gets around them.

## Upgrading

Re-run `install` from the new release, with the options of the first run: it pins the new tag. `install` replaces the whole `servergate` entry of `.mcp.json`: a `--read-root`, `--wp-docroot`, `--pm2-status`, `--allow-root` or `--source` left out is dropped.

macOS, Linux, WSL or Git Bash:

```sh
SPEC=git+https://github.com/LalbaAnthony/servergate.git@main   # or @vX.Y.Z
uvx --from "$SPEC" servergate install --hosts acme-preprod,acme-prod
uvx --from "$SPEC" servergate doctor --host acme-preprod
```

Windows PowerShell:

```powershell
$SPEC = "git+https://github.com/LalbaAnthony/servergate.git@main"   # or @vX.Y.Z
uvx --from "$SPEC" servergate install --hosts "acme-preprod,acme-prod"
uvx --from "$SPEC" servergate doctor --host acme-preprod
```

A repository set up by 0.1.0 without `--source` starts `servergate` from `PATH`; re-running `install` from a later release moves it to `uvx`.

Commit the changed files: teammates run the new version from their next Claude Code start.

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

Nothing was installed on the machine. The build stays in uv's cache until `uv cache clean` empties it.

## Troubleshooting

| Symptom                                           | Likely cause                                                      | Fix                                                         |
| ------------------------------------------------- | ----------------------------------------------------------------- | ----------------------------------------------------------- |
| `uvx: command not found`                          | uv is not installed, or its directory is not on `PATH`            | Install uv, then open a new terminal                        |
| `uvx` cannot fetch the spec                       | No read access to the Git repository, or the ref does not exist   | `git ls-remote <url>` lists the refs you can reach          |
| `install`: "is not a Host alias of ~/.ssh/config" | Typo, or the alias lives in a file your config does not `Include` | `uvx --from "$SPEC" servergate hosts` shows what is visible |
| `install`: "logs in as root"                      | The alias uses `User root`                                        | Create a non-root alias, or pass `--allow-root`             |
| `REFUSED: no host is allowed`                     | `.mcp.json` has no `SERVERGATE_HOSTS`                             | Run the `install` command the message prints                |
| `REFUSED: host ... is not allowed here`           | The alias is outside this repository's list                       | Re-run `install` with the right hosts                       |
| `exit 255` and `Permission denied`                | Key not loaded in the SSH agent, or password-only host            | `ssh-add`, or see the password section                      |
| `exit 255` and `Host key verification failed`     | First contact with that host from this machine                    | Connect once by hand to accept the key                      |
| `journal` returns no line, or a hint about groups | The login user may not read the system journal                    | Add it to the `systemd-journal` or `adm` group on the host  |
| `doctor`: "'servergate' not found in PATH"        | `.mcp.json` was written by 0.1.0 without `--source`               | Re-run `install` from a later release (see Upgrading)       |
| `servergate` shown as pending approval            | Project servers need a one-time approval                          | Restart Claude Code in the repository and approve           |
| Claude Code asks before each call                 | The folder is not trusted, or the allow rule is missing           | Check `.claude/settings.json`                               |
