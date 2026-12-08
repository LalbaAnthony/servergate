"""Configuration and log files under the readable roots, and the log files that the configuration declares outside
them: list a directory, read the end of a file, a range of its lines, the lines of the last minutes, or search it.
A file whose resolved name ends in .gz, a rotated log, is decompressed on the host.

A path outside the readable roots costs more reads: the web server and PHP configuration, the systemd units of the
Node.js applications and the PM2 dumps, to know whether one of them declares that file (policy.is_declared_log).
"""
from __future__ import annotations

import posixpath
from dataclasses import dataclass
from datetime import timedelta

from servergate import logparse, policy, webconfig
from servergate.output import TRUNCATED_PREFIX, Failed, NotFound, clip
from servergate.script import Script
from servergate.tools.registry import Context, tool
from servergate.tools import node, sites

LIST_DIR = Script("ls -la -- {path}")
SEARCH_FILE = Script("grep -n -i -F -m 500 -e {needle} -- {path} || echo 'no match'")
TAIL_FILE = Script("tail -n {lines} -- {path}")
SEARCH_CONTEXT = Script("grep -n -i -F -m 500 -C {context} -e {needle} -- {path} || echo 'no match'")
READ_RANGE = Script("tail -n +{start} -- {path} | head -n {lines}")
# The server's clock, then the end of the file: what since_minutes and log_summary read.
SCAN_FILE = Script("date '+%s %z'; tail -n {lines} -- {path}")
PLAIN = {"tail": TAIL_FILE, "search": SEARCH_FILE, "context": SEARCH_CONTEXT, "range": READ_RANGE, "scan": SCAN_FILE}

# The same reads of a gzip file. `gzip -t` first: a file that is not gzip fails with its message, where the pipe
# would return nothing.
GZIP_CHECK = "gzip -t -- {path} || exit 1; "
GZIP = {
    "tail": Script(GZIP_CHECK + "gzip -dc -- {path} | tail -n {lines}"),
    "search": Script(GZIP_CHECK + "gzip -dc -- {path} | grep -n -i -F -m 500 -e {needle} || echo 'no match'"),
    "context": Script(GZIP_CHECK + "gzip -dc -- {path} | grep -n -i -F -m 500 -C {context} -e {needle} "
                      "|| echo 'no match'"),
    "range": Script(GZIP_CHECK + "gzip -dc -- {path} | tail -n +{start} | head -n {lines}"),
    "scan": Script("date '+%s %z'; " + GZIP_CHECK + "gzip -dc -- {path} | tail -n {lines}"),
}

MAX_TAIL_LINES = 2000
MAX_FROM_LINE = 1_000_000_000   # every int sent to a host is bounded (docs/security.md); no log has this many lines
MAX_CONTEXT = 20
MAX_SINCE_MINUTES = 7 * 24 * 60
SCAN_LINES = 20_000          # lines read to find the lines of a time window, and at most for log_summary
SCAN_LIMIT = 10_000_000      # characters of a scan parsed here; the reply is clipped as usual


@tool
def list_dir(ctx: Context, host: str, path: str) -> str:
    """List a directory under the readable roots (see read_config_or_log), to find log or config files."""
    return ctx.ssh.text(host, LIST_DIR.render(path=readable(ctx, host, path)))


@tool
def read_config_or_log(ctx: Context, host: str, path: str, grep: str = "", tail_lines: int = 200, context: int = 0,
                       from_line: int = 0, since_minutes: int = 0) -> str:
    """Read a file under /etc/nginx, /etc/apache2, /etc/httpd, /etc/php, /var/log (and the extra roots configured
    for this repository), or a log file that the nginx, Apache or PHP configuration, a systemd unit of a Node.js
    application or a PM2 dump declares elsewhere, with its rotations (`logs` lists them). A .gz file is
    decompressed.
    - By default: the last `tail_lines` lines (1 to 2000).
    - `grep`: every line containing that fixed string, case-insensitive, with line numbers (500 at most), and
      `context` lines before and after each (0 to 20).
    - `from_line`: `tail_lines` lines from that line number on, numbered; `grep` then filters them.
    - `since_minutes`: the lines written in the last N minutes (up to 10080), by the time written on each line, among
      the last 20000 lines of the file; `grep` then filters them, and the newest `tail_lines` are returned.
    Secrets files (wp-config.php, .env, private keys) are refused wherever they are."""
    real = readable(ctx, host, path, declared_logs=True)
    scripts = GZIP if real.endswith(".gz") else PLAIN
    lines = bounded(tail_lines, 1, MAX_TAIL_LINES)
    around = bounded(context, 0, MAX_CONTEXT)
    if from_line > 0:
        return read_range(ctx, host, real, bounded(from_line, 1, MAX_FROM_LINE), lines, grep, around)
    if since_minutes > 0:
        return read_since(ctx, host, real, bounded(since_minutes, 1, MAX_SINCE_MINUTES), lines, grep, around)
    if grep and around:
        return ctx.ssh.text(host, scripts["context"].render(context=around, needle=grep, path=real))
    if grep:
        return ctx.ssh.text(host, scripts["search"].render(needle=grep, path=real))
    return ctx.ssh.text(host, scripts["tail"].render(lines=lines, path=real))


def bounded(value: int, low: int, high: int) -> int:
    return max(low, min(int(value), high))


def read_range(ctx: Context, host: str, real: str, start: int, lines: int, grep: str, around: int) -> str:
    scripts = GZIP if real.endswith(".gz") else PLAIN
    text = ctx.ssh.read(host, scripts["range"].render(start=start, lines=lines, path=real))
    if not text:
        raise NotFound(f"{real} has fewer than {start} lines")
    numbered = [line if line.startswith(TRUNCATED_PREFIX) else f"{start + index}:{line}"
                for index, line in enumerate(text.splitlines())]
    if grep:
        return clip(filtered(numbered, text.splitlines(), grep, around))
    return clip("\n".join(numbered) + "\n")


def filtered(shown: list[str], raw: list[str], grep: str, around: int) -> str:
    """The lines of `shown` whose text in `raw` contains `grep`, with `around` lines of context."""
    kept = logparse.matching(raw, grep, around)
    if not kept:
        return f"no line contains {grep!r}"
    return "\n".join("--" if index < 0 else shown[index] for index in kept) + "\n"


@dataclass
class Scan:
    """The end of a file and the server's clock when it was read."""

    clock: logparse.Clock
    lines: list[str]
    complete: bool       # False when the read exceeded SCAN_LIMIT: its newest lines are missing


def scan(ctx: Context, host: str, real: str, lines: int) -> Scan | str:
    """The last `lines` lines of `real`, or the output as the reply when it does not start with the server's clock.
    A failed read raises Failed."""
    scripts = GZIP if real.endswith(".gz") else PLAIN
    text = ctx.ssh.read(host, scripts["scan"].render(lines=lines, path=real), limit=SCAN_LIMIT)
    clock, rest = logparse.read_clock(text)
    if clock is None:
        return clip(text)
    read = rest.splitlines()
    complete = not (read and read[-1].startswith(TRUNCATED_PREFIX))
    return Scan(clock, read if complete else read[:-1], complete)


def scan_notes(result: Scan, asked: int) -> list[str]:
    notes = []
    if not result.complete:
        notes.append(f"the read stopped at {SCAN_LIMIT} characters, before the newest lines: ask for fewer lines")
    if result.clock.guessed:
        notes.append(f"time zone {', '.join(sorted(result.clock.guessed))} is not in the time zone database: "
                     f"read as the server's offset, UTC{result.clock.offset()}")
    if len(result.lines) < asked and result.complete:
        notes.append(f"the file has {len(result.lines)} lines: all were read")
    return notes


def read_since(ctx: Context, host: str, real: str, minutes: int, lines: int, grep: str, around: int) -> str:
    result = scan(ctx, host, real, SCAN_LINES)
    if isinstance(result, str):
        return result
    clock = result.clock
    start = clock.now - timedelta(minutes=minutes)
    found = logparse.entries(result.lines, clock)
    oldest = logparse.first_time(found)
    if oldest is None:
        raise NotFound(f"no line of the last {len(result.lines)} lines of {real} starts with a time this tool reads; "
                       "read it without since_minutes")
    window = [line for entry in logparse.since(found, start) for line in entry.lines()]
    header = [f"{real}: lines written since {clock.show(start)}, the last {minutes} minutes "
              f"(server time, UTC{clock.offset()}), among the last {len(result.lines)} lines"]
    if oldest > start and len(result.lines) >= SCAN_LINES:
        header.append(f"the lines read start at {clock.show(oldest)}, after the start of the window: its older lines "
                      "were not read")
    header += scan_notes(result, SCAN_LINES)
    if grep:
        kept = logparse.matching(window, grep, around)
        window = ["--" if index < 0 else window[index] for index in kept]
        if not window:
            return clip("\n".join(header + [f"no line of the window contains {grep!r}"]) + "\n")
    if not window:
        return clip("\n".join(header + ["no line in this window"]) + "\n")
    if len(window) > lines:
        header.append(f"the newest {lines} of {len(window)} lines; raise tail_lines or narrow with grep")
        window = window[-lines:]
    return clip("\n".join(header + [""] + window) + "\n")


def readable(ctx: Context, host: str, path: str, declared_logs: bool = False) -> str:
    """Resolve `path` on the target ('..' and symlinks), apply the path policy, return the resolved path. With
    `declared_logs`, a file outside the readable roots is checked against the log files the configuration
    declares, which costs a read of the configuration."""
    real = ctx.ssh.resolve(host, path)
    declared: list[tuple[str, str]] = []
    if declared_logs and not policy.path_readable(ctx.config, real) and not policy.is_secret_file(real):
        declared = declared_log_directories(ctx, host, real)
    policy.check_readable(ctx.config, path, real, declared)
    return real


def declared_log_directories(ctx: Context, host: str, real: str) -> list[tuple[str, str]]:
    """The log files the configuration declares under the name of `real` or a name `real` is a rotation of, each
    with its directory resolved on the host: nginx, Apache and PHP, then the Node.js applications (systemd units,
    PM2 dumps), read only when the first declare no log of that name."""
    name = posixpath.basename(real)

    def named(logs: list[webconfig.DeclaredLog]) -> list[str]:
        return [log.path for log in logs if log.path and policy.is_rotation(posixpath.basename(log.path), name)]

    try:
        paths = named(webconfig.declared_logs(webconfig.parse(ctx.ssh.read(host, sites.CONFIGURATION.render()))))
    except Failed:   # a configuration that cannot be read declares no log
        paths = []
    if not paths:
        paths = named(node.log_sources(ctx, host).logs)
    directories: dict[str, str | None] = {}
    found: list[tuple[str, str]] = []
    for path in paths:
        directory = posixpath.dirname(path)
        if directory not in directories:
            try:
                directories[directory] = ctx.ssh.resolve(host, directory)
            except NotFound:
                directories[directory] = None
        resolved = directories[directory]
        if resolved:
            found.append((path, resolved))
    return found
