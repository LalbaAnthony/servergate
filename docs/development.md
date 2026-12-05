# Development

## Setup

```bash
uv sync                 # creates .venv with the package, the mcp SDK and pytest
uv run pytest           # offline tests: no network, no SSH
uv run servergate --help
```

Without `uv`: `python -m venv .venv`, `pip install -e . pytest`, then `pytest`.

## Tests

All tests in `tests/` are offline. `conftest.py` replaces the `ssh` client with `FakeHost`, which answers `ssh -G` and plays a small Linux host for the scripts.

| File                        | Covers                                                                                               |
| --------------------------- | ---------------------------------------------------------------------------------------------------- |
| `test_hosts.py`             | Allowlist, root refusal, hostile host values, the `ssh` command line, audit, `~/.ssh/config` parsing |
| `test_paths.py`             | Roots, traversal, symbolic links, secrets files, quoting, `grep`, line bounds                        |
| `test_tools.py`             | Each tool's script and result, the write tripwire, scripts run under a real local `sh`               |
| `test_redact_and_config.py` | Secret patterns, secret file names, environment parsing                                              |
| `test_install.py`           | Merging, idempotence, invalid JSON, validation, the command line                                     |

Three tests run the remote scripts under the local `sh`; they are skipped on Windows.

## Live check

`servergate doctor` is the end-to-end test. It starts the server exactly as a repository's `.mcp.json` declares it and speaks MCP to it.

```bash
mkdir /tmp/scratch && cd /tmp/scratch
uv run --project /path/to/servergate servergate install --hosts <alias> --source /path/to/servergate
uv run --project /path/to/servergate servergate doctor --host <alias>
```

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

## Releasing

1. Update the version in `pyproject.toml` and `src/servergate/__init__.py`.
2. Add the entry to `CHANGELOG.md`.
3. `uv lock`, `uv run pytest`, then a live `doctor` run.
4. Commit, tag `vX.Y.Z`, push the tag. Repositories pinned with `--source ...@vX.Y.Z` move when their `.mcp.json` is updated.
