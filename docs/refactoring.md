# Refactoring plan

Status: proposed on 8 December 2026. Lots 1 to 6 done on `refactor/node-foundations`, not merged. Scope: the code that grew with the Node.js tools of 0.2.0, so that the next tools land on a sound base.

Every lot keeps the behaviour. The text of every `Script` stays the same, so the audit log and the write tripwire do not move; the `REFUSED`, `NOT FOUND` and `exit N` replies stay identical to the character; the offline tests pass at each commit. A lot that would change a remote script is out of scope.

## Already fixed

The review that led to this plan found four bugs, fixed on `develop` before any refactoring:

- `read_config_or_log` with `from_line` returned unnumbered lines when the first line read started with `exit `: it took the line for a failed command. `SSH.read` now raises a failure as `Failed` instead of encoding it in the text; lot 1 extends it to every parsed read.
- `from_line` reached `tail -n +N` unbounded, against invariant 3 of [security.md](security.md). It is capped at 1,000,000,000.
- A systemd unit with `StandardOutput=append:<file>` and no `StandardError=` was said to log to the journal, though systemd's default `StandardError=inherit` sends both streams to the file. `nodeconfig.standard_streams` and `nodeconfig.logs_to_journal` model the defaults.
- `journal` kept one unit per name: a system service and a user service with the same name were read in whichever scope came last. It now reads the journal of each scope the name has.

## Findings

1. **Failures signalled in the text** (fixed by lot 1). `SSH.text` returns `exit N` and the output on failure, and 12 call sites in `tools/sites.py`, `tools/files.py`, `tools/logs.py` and `tools/node.py` test `startswith("exit ")`. None of them can be fooled today, because each script prints a known first line, but the next one may not: that is how the `from_line` bug happened.
2. **Tool modules import each other** (fixed by lot 2). `files` imports `node` and `sites`; `logs` imports `files`, `node` and `sites`; `node` imports `sites`. The web configuration is read in five places (`sites`, `php_effective`, `files.declared_log_directories`, `node.inspect`, `logs`): since lot 1, three let `Failed` reach the registry and two read it as declaring nothing.
3. **One SSH connection per directory** (fixed by lot 2). `files.declared_log_directories` resolves each declared log directory with its own `SSH.resolve`. On a host where many sites write an `access.log` in their own directory, reading one declared log outside the roots opens as many connections, each up to 30 s, although `SSH.resolve_all` does it in one.
4. **`nodeconfig.py` does too much** (fixed by lot 3, down to about 840 lines). About 1,080 lines and six concerns: the model, the parsing of the discovery script (processes, sockets, systemd units, installations, PM2 homes), the planning of file reads, PM2 dumps and lists, Passenger, the assembly of applications and the replies. Passenger is split with `webconfig.py`: `nodeconfig.passenger_on` repeats `webconfig.passenger_app`, and `nodeconfig.passenger_root_of` builds a throwaway `Site` to call `webconfig.passenger_root`.
5. **`webconfig.py` serves as a general library** (fixed by lot 4). `nodeconfig.py` borrows `Line`, `config_lines`, `HEADER`, `GREP_LINE`, `apache_words`, `DeclaredLog`, `declared_log`, `log_path` and `address_key` from it. Splitting an output into `@@` sections is written twice (`webconfig.parse` and `nodeconfig.section_lines`), and `SECTION` is defined in both.
6. **Declared files are typed by strings** (fixed by lot 5). `Wanted.kind` is `"app"`, `"pm2"` or `"docroot"`, `fetch` dispatches on it with `if`/`elif`, and `declared` is a `dict[str, set[str]]` keyed by the same strings. In `policy.py`, `_check_declared_file` and `check_per_directory_file` are the same check with two messages.
7. **Small duplicates.** `bounded` is defined in `tools/files.py` and `tools/node.py`; `MAX_SINCE_MINUTES` and `SCAN_LINES` in both; `MAX_TAIL_LINES` and `MAX_LINES` are the same 2000 (all fixed by lot 2, in `tools/reading.py`). `webconfig.file_of` repeats `Setting.file` (fixed by lot 4: `Setting.file` calls `confparse.file_of`).
8. **Tests do not mirror the modules** (fixed by lot 6). `tests/test_tools.py` holds about 800 lines for every tool module, while each other module has its own test file. `tests/conftest.py` carries about 460 lines, most of them sample outputs. `FakeHost.batch` finds its marker by position in the script text (`words.index("printf", 3) + 2`), so any edit of `RESOLVE_ALL` or `READ_FILES` breaks it.

## Lots

Work on a branch `refactor/node-foundations` cut from `develop`. Recommended order: 1, 2, 3, then 4 to 6 as wanted. Lot 6 comes last so that the imports of the tests move once.

### Lot 1: failures raised, never encoded in the text

Done on `refactor/node-foundations`, 8 December 2026. Every reply stays identical to the character: tests written first against the previous code, with `FakeHost.failing` (every script containing a given part fails), pass unchanged after it. `tests/test_structure.py` now fails on a `startswith` of a text starting with `exit` anywhere in the package. The checklist of [security.md](security.md) holds: no tool, script text, refusal or readable root changed, and every output still goes through `SSH.text` or `SSH.read`.

- Give `SSH.read` a `documents` parameter, as `SSH.text` has, and `PARSE_LIMIT` as its default limit, moved to `output.py` next to `MAX_OUTPUT`.
- Replace the 12 remaining `startswith("exit ")` tests with `SSH.read`. A tool that returns the failure lets `Failed` reach the registry; the three readers that go on without the data (`files.declared_log_directories`, the web configuration of `node.inspect`, `node.log_sources`) catch `Failed` explicitly.
- `ssh.py` and `output.py` change: apply the checklist of [security.md](security.md).

### Lot 2: one layer for what the host declares

Done on `refactor/node-foundations`, 8 December 2026. The 47 script templates are identical to those of the previous commit; only the names of five changed (`declared.CONFIGURATION`, `declared.LOG_SOURCES`, `declared.READ_FILES`, `reading.SCAN_FILE`, `reading.SCAN_GZIP` for `files.GZIP['scan']`). Beyond the plan, the shell fragments that `CONFIGURATION` and `LOG_SOURCES` are built from moved to `declared.py` too (the nginx, Apache and PHP file lists, `UNITS`, `PM2_HOMES`): `web_server.py`, `php.py` and `node.py` take them from there, as `declared.py` may not import a tool module. `MAX_TAIL_LINES` and `node.MAX_LINES` became `reading.MAX_LINES`. The rule of `tests/test_structure.py` flags the eight imports between tool modules of the previous code, `sites` importing `php` and `web_server` included. In the `perf` commit, `SSH.resolve_all` leaves out a declared directory whose answer is not one absolute path, or whose name holds a line break; `SSH.resolve` kept such an answer whole, which no resolved file could match: both refuse the log.

- `tools/declared.py`, a module without tools: `CONFIGURATION` and `web_configuration()`, `LOG_SOURCES` and `node_log_sources()`, `READ_FILES`, `fetch()` and `documents()`, `readable()` and `declared_log_directories()`.
- `tools/reading.py`, a module without tools: `scan`, `Scan`, `scan_notes`, `bounded` and the shared limits.
- `sites`, `files`, `logs` and `node` then import `registry`, `declared`, `reading` and the parsers, never another tool module. A rule of `tests/test_structure.py` keeps it that way.
- `declared_log_directories` resolves its directories with `SSH.resolve_all`, in one connection: a separate `perf` commit.
- Update the Layout of `CLAUDE.md` (it says `node.py` lends its log sources to `logs.py`), the Modules and Tools tables of [architecture.md](architecture.md), and the names expected by `test_every_script_is_collected`. The rendered templates are compared with the previous commit.

### Lot 3: split `nodeconfig.py`

Done on `refactor/node-foundations`, 8 December 2026. No script changed; every reply stays identical, the tests of `node_apps`, `logs`, `journal` and `pm2_status` unchanged. Two departures from the plan below, both to keep the imports one way. `passenger.py` imports nothing: `webconfig.py` needs its keys, `enabled` and `root` to parse and describe sites, so the reading of the Passenger lines of a `.htaccess` went to `webconfig.htaccess_passenger`, next to `per_directory_layer`, which reads the same `grep -n` output; and `passenger_settings` stayed in `nodeconfig.py`, since it looks up the files read. `pm2.py` holds the JSON of PM2 only (`Pm2App`, `pm2_app`, `json_list`, `text_of`): `Pm2Home` holds the daemon's `Process`, `parse_pm2` and `read_dumps` fill the `Discovery` from the discovery and the files read, and `describe_pm2_status` uses the environment rule of `nodeconfig.py`, so they stayed. `nodeconfig.py` is about 840 lines, not 650. The tests split into `test_systemd.py`, `test_pm2.py` and `test_passenger.py`; `worker_unit` moved to `conftest.py`, used by `test_systemd.py` and `test_nodeconfig.py`.

- `systemd.py`: `Unit`, `parse_units`, `joined`, `command_words`, `split_words`, `cgroup_unit`, `standard_streams`, `unit_logs`, `logs_to_journal`, `journal_name`.
- `pm2.py`: `Pm2App`, `Pm2Home`, `pm2_app`, `json_list`, `parse_pm2`, `read_dumps`, `describe_pm2_status`.
- `passenger.py`: `PASSENGER_KEYS`, `APACHE_PASSENGER`, `passenger_lines`, the settings of a site, one `enabled(settings)` and one `root(settings, docroot)`, which replace `webconfig.passenger_app`, `webconfig.passenger_root`, `nodeconfig.passenger_on` and `nodeconfig.passenger_root_of`.
- `nodeconfig.py` keeps the discovery, the planning of file reads, the assembly of applications and their replies: about 650 lines.
- `tests/test_nodeconfig.py` splits the same way.

### Lot 4: shared parsing primitives out of `webconfig.py`

Done on `refactor/node-foundations`, 8 December 2026. The 47 script templates are identical: `declared.CONFIGURATION` writes its `@@` lines with `confparse.SECTION`. Every reply stays identical. `confparse.sections` is the loop that `webconfig.parse` and `nodeconfig.section_lines` both held, unchanged; `systemd.py` takes `Line`, `config_lines` and `HEADER` from `confparse.py` too, and `Setting.file` calls `confparse.file_of`. Two names of finding 5 stayed in `webconfig.py`: `apache_words`, which `nodeconfig.py` no longer uses since lot 3, and `address_key`, the form of a FastCGI address that `nodeconfig.py` matches against the backends of the sites of `webconfig.py`, a module it imports anyway. `test_log_path` moved to `tests/test_logsource.py`; `tests/test_confparse.py` is new.

- `confparse.py`: `Line`, the line patterns, one `sections()` that replaces the two copies, and `SECTION`.
- `logsource.py`: `DeclaredLog`, `declared_log`, `log_path`, used by `webconfig.py`, the Node.js parsers and `tools/logs.py`.
- `output.redact_documents` stays as it is: it is on the redaction path and keeps the text before the first marker, which the other marker parsers drop.

### Lot 5: declared files typed in `policy.py`

Done on `refactor/node-foundations`, 8 December 2026. No script changed: the 47 templates are identical. The refusal messages stay identical to the character: `test_declared_file_refusals_keep_their_words` pins both refusals of each kind, written first against `check_app_file`, `check_pm2_file` and `check_per_directory_file`, then run unchanged against `check_declared_file`. The table is `policy.DECLARED_DIRECTORIES`, from each `DeclaredKind` to a `DeclaredDirectory` (its file names, the words of each refusal), and a test checks that it covers every kind. `fetch` looks the rule up by `Wanted.kind`, without `if`/`elif`. `APP_FILES`, `PM2_FILES` and `PER_DIRECTORY_FILES` stay, read by `nodeconfig.py`. `UNIT_NAME` moved next to `check_journal_unit`, under its own heading. The checklist of [security.md](security.md) holds: no tool, script text, readable root or refusal changed; invariant 7 and [architecture.md](architecture.md) name `check_declared_file`.

- `DeclaredKind = Literal["app", "pm2", "docroot"]` for `Wanted.kind` and the keys of `declared`.
- In `policy.py`, a table from each kind to its file names, label and refusal message, and one `check_declared_file(kind, ...)` in place of `check_app_file`, `check_pm2_file`, `check_per_directory_file` and `_check_declared_file`. The messages stay identical to the character; the checklist of [security.md](security.md) applies.

### Lot 6: tests that mirror the modules

Done on `refactor/node-foundations`, 8 December 2026. No code of the package changed. The 647 tests collected before the split are collected after it under the same names, and one test was added in `test_hosts.py`: `SSH.resolve_all` sends paths holding a quote, a space or `$(...)` as one value, which `FakeHost` reads back whole. Beyond the plan, the tests about every tool (the parameters, the schemas, a script for every choice, the reply of a failed parsed read) went to `tests/test_server.py`, next to the tool list of the server; `section`, `FAILURE` and `FAILED_REPLY` moved to `conftest.py`, shared by several files. `tools/hosts.py` has no file of its own: `list_hosts` is tested in `test_hosts.py`, and the checks of `OVERVIEW` are script checks, in `test_scripts.py`. `test_paths.py` keeps its name: it covers the path rule of the file tools (`declared.readable`), across `list_dir`, `read_config_or_log` and `log_summary`. The files of the Node.js host are one JSON document, `tests/samples/node_files.json`, not a tree: a `package.json` in the repository would be taken for a manifest by dependency scanners. `FakeHost` answers a script that matches neither batch template as an unknown command; it used to read any script starting with `printf '%s\n' ` as a batch.

- Split `tests/test_tools.py` into one file per tool module, and a `tests/test_scripts.py` for the write tripwire, the `node` and `pm2` confinement and the scripts run under `sh`.
- Move the sample outputs of `tests/conftest.py` to `tests/samples/`, read by the fixtures.
- `FakeHost.batch` recognises `RESOLVE_ALL` and `READ_FILES` by their template, not by the position of a word.
- Update the test table of [development.md](development.md).

## Checks for every lot

- `uv run pytest`, again with `uv run --with "mcp>=1.30,<2" pytest`, and `uvx ruff check --select F,E9 src tests`.
- The eight POSIX `sh` tests are skipped on Windows and CI runs only on a push to `main`: a lot that moves a `Script` constant compares the rendered templates with the previous commit, and its `sh` tests run on Linux before the merge.
- Record what was run in [verification.md](verification.md).

## Out of scope

- Rewriting the Node.js scripts as multi-line templates, as `OVERVIEW` is. They would read better, but the audited text would change, `FakeHost` would follow, and a live check on a real host would be due.
- Splitting `webconfig.apache_sites` (74 lines): a linear dispatch on directives, little to gain.
- `commands/doctor.py`: unrelated to Node.js.
