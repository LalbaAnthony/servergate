# Development

## Setup

```bash
uv sync                 # creates .venv with the package, the mcp SDK and pytest
uv run pytest           # offline tests: no network, no SSH
uv run servergate --help
```

Without `uv`: `python -m venv .venv`, `pip install -e . pytest`, then `pytest`.

These commands are for working on the package: they run the checkout in the project's `.venv`, with pytest. Using `servergate`, including from a checkout, goes through `uvx` as described in [install.md](install.md).

## Tests

All tests in `tests/` are offline. `conftest.py` replaces the `ssh` client with `FakeHost`, which answers `ssh -G` and plays a small Linux host for the scripts.

| File                        | Covers                                                                                               |
| --------------------------- | ---------------------------------------------------------------------------------------------------- |
| `test_hosts.py`             | Allowlist, root refusal, hostile host values, the `ssh` command line, audit, `~/.ssh/config` parsing |
| `test_paths.py`             | Roots, traversal, symbolic links, secrets files, quoting, `grep`, line bounds                        |
| `test_tools.py`             | Each tool's script and result, the write tripwire, scripts run under a real local `sh`               |
| `test_redact_and_config.py` | Secret patterns, secret file names, environment parsing                                              |
| `test_install.py`           | Merging, idempotence, invalid JSON, validation, the command line                                     |
| `test_spec.py`              | The release spec, the `uvx` commands written and printed, the repository URL in the documentation    |

Three tests run the remote scripts under the local `sh`; they are skipped on Windows.

## Live check

`servergate doctor` is the end-to-end test. It starts the server exactly as a repository's `.mcp.json` declares it and speaks MCP to it. Run it through `uvx` from the checkout, the way a repository runs a release.

```bash
mkdir /tmp/scratch && cd /tmp/scratch
uvx --from /path/to/servergate servergate install --hosts <alias> --source /path/to/servergate
uvx --from /path/to/servergate servergate doctor --host <alias>
```

Keep `--source`: without it, `install` pins the release tag of the checkout's version, and the check runs that release instead of your code.

`uvx` reuses its build of a local checkout until one of the `cache-keys` of `pyproject.toml` changes. They list `pyproject.toml` and `src/**/*.py`, so an edited source is rebuilt. Keep that setting: without it, the live check runs the first build, and `--reinstall` or `--refresh` do not rebuild it.

Use a host you are allowed to inspect, preferably a staging one. Record the outcome in `docs/verification.md` without identifying values.

## Adding a tool

1. Write the script as a constant in `tools.py`, then the method on `Tools`. Its docstring is what the agent reads: say what it answers and when to prefer another tool.
2. Add the name to `TOOL_NAMES`.
3. Go through the checklist in [security.md](security.md).
4. Update the tool tables in `README.md` and `docs/architecture.md`.

## Conventions

- Code, comments and documentation in English.
- One runtime dependency (`mcp`). Ask before adding another.
- Remote scripts are POSIX `sh`: no arrays, no `[[ ]]`, no process substitution.
- A reply that is not data starts with `REFUSED`, `NOT FOUND` or `exit N`.
- Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/): they choose the next version and write the changelog.
- `REPOSITORY` in `src/servergate/__init__.py` is the only place in the code that names where servergate is published. Moving the repository means changing it, then the documents `test_spec.py` lists.

## Releasing

Releases are automatic. Every push to `main` runs [`.github/workflows/release.flow.yml`](../.github/workflows/release.flow.yml): the offline tests, then [Commitizen](https://commitizen-tools.github.io/commitizen/) `cz bump`, configured under `[tool.commitizen]` in `pyproject.toml`. It reads the commits since the last `vX.Y.Z` tag:

| Commits since the last tag                                    | Next version                                   |
| ------------------------------------------------------------- | ---------------------------------------------- |
| `fix:`, `perf:`, `refactor:`                                  | Patch                                          |
| `feat:`                                                       | Minor                                          |
| `feat!:` or any `type!:`, or a `BREAKING CHANGE:` footer      | Minor while the major version is 0, then major |
| Only other types: `docs:`, `test:`, `ci:`, `build:`, `chore:` | No release                                     |

A non-conventional message is ignored: its change ships with the next release, unlisted. With squash merges, only the squashed commit's message counts, usually the pull request title.

On a release, the workflow:

1. sets the version in `pyproject.toml`, `uv.lock` and `src/servergate/__init__.py`, and writes the new section of `CHANGELOG.md`;
2. commits `bump: version A → B` on `main` and tags `vB`;
3. pushes both, then publishes the GitHub release with that section as its notes.

Never edit the version or `CHANGELOG.md` by hand. After a release, merge `main` back into `develop` so that it carries the bump commit, then run a live `doctor` against the new tag and record it in `docs/verification.md`.

The workflow pushes to `main` with `GITHUB_TOKEN`: a branch protection rule or ruleset on `main` must let GitHub Actions push, or the release job fails after the tests.

To preview the next release from a checkout: `uvx --from commitizen==4.20.1 cz bump --dry-run --yes --changelog-to-stdout`. The dry run prints the new section twice: once as release notes, once as the file preview.

Leaving 0.x is a decision: remove `major_version_zero` from `pyproject.toml`, and the next breaking change releases 1.0.0.
