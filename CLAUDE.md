# servergate

An MCP server that gives a coding agent typed, scoped access to PHP/WordPress servers over SSH (production, staging or development), with nothing installed on the server. This release is read-only. This repository is the product itself: a Python package with a `servergate` command.

## Commands

| Goal                                  | Command                                                                       |
| ------------------------------------- | ----------------------------------------------------------------------------- |
| Install dependencies                  | `uv sync`                                                                     |
| Offline tests (no network, no SSH)    | `uv run pytest`                                                               |
| Run the CLI from the checkout         | `uv run servergate --help`                                                    |
| Live check of a configured repository | `uvx --from <spec> servergate doctor --host <alias>`, run in that repository  |
| Preview the next release              | `uvx --from commitizen==4.20.1 cz bump --dry-run --yes --changelog-to-stdout` |

## Layout

- `src/servergate/__init__.py`: version, `REPOSITORY` (the only place that names where servergate is published), `SPEC` (its release tag) and `command()` for printed `uvx` lines.
- `src/servergate/config.py`: `SERVERGATE_*` environment, host and path policy.
- `src/servergate/ssh.py`: aliases from `~/.ssh/config`, host checks, the single place a remote command runs, audit log.
- `src/servergate/redact.py`: secret patterns, secret file names, clipping.
- `src/servergate/tools.py`: the remote scripts (constants) and the MCP tools.
- `src/servergate/install.py`: `servergate install`, which wires the server into another repository.
- `src/servergate/doctor.py`: `servergate doctor`, an end-to-end check over the MCP protocol.
- `src/servergate/cli.py`: command line.
- `tests/`: offline tests; `conftest.py` holds the fake host.
- `.github/workflows/`: `release.flow.yml` runs `tests.inc.yml`, then releases on every push to `main`.
- `docs/`: install, architecture, security, development, verification.

## Invariants

The SSH account keeps all its rights on the server. The code in `ssh.py` and `tools.py` is the only barrier. Full list and checklist: `docs/security.md`.

1. No tool accepts a command, a fragment of one, or an option.
2. Every remote script is a constant in `tools.py`.
3. A variable part is a `Literal`, a bounded `int`, or goes through `shlex.quote`.
4. No host is reachable unless `SERVERGATE_HOSTS` allows it; root logins are refused by default.
5. A path is resolved on the host, checked, and only the resolved path is read.
6. Every returned output goes through `SSH.text()`.
7. A script creates nothing on the host. Tools that run application code are off by default.

## Do not

- Do not run `ssh`, `scp`, `sftp` or `rsync` against a real host yourself. Use `uvx --from <checkout> servergate doctor` in a scratch repository (`docs/development.md`).
- Do not pick a real host on your own: the user names it.
- Do not put a real alias, address, user name or server output in code, tests, docs or commit messages. Use `acme-prod` and `203.0.113.x`.
- Do not add a tool, widen the readable roots or relax a refusal without the checklist in `docs/security.md`.
- Do not edit the forbidden list of `test_no_script_writes_or_calls_an_impure_command` to make a test pass.
- Do not add a runtime dependency without asking.
- Do not edit the version, `CHANGELOG.md` or a `vX.Y.Z` tag by hand: the release workflow owns them.
- Do not write the repository URL anywhere in the code but `REPOSITORY`; print commands through `command()`.

## Conventions

- Code, comments and documentation in English.
- Commit messages follow Conventional Commits: they choose the next version and write the changelog. A change that breaks the CLI or `.mcp.json` contract takes `!`.
- User-facing documentation runs `servergate` through `uvx --from <spec>` only; `install` pins the release tag by default. Never document `uv tool install` or a `servergate` found on `PATH`. `uv sync` and `uv run` are for working on the package.
- A live check from a checkout passes `--source <checkout>`; without it, `install` pins the last release and the check tests that instead.
- Keep `src/**/*.py` in the `cache-keys` of `pyproject.toml`: without it, `uvx --from <checkout>` runs a stale build.
- Python 3.10 or later. Remote scripts are POSIX `sh`.
- Every change to `ssh.py` or `tools.py` comes with an offline test.
- A reply that is not data starts with `REFUSED`, `NOT FOUND` or `exit N`.
- When behaviour changes, update `README.md` and `docs/architecture.md` (the release writes `CHANGELOG.md`); record what you ran in `docs/verification.md`.
