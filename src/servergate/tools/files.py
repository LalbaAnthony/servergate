"""Configuration and log files under the readable roots, and the log files that the configuration declares outside
them: list a directory, read the end of a file, a range of its lines, the lines of the last minutes, or search it.
A file whose resolved name ends in .gz, a rotated log, is decompressed on the host.

A path outside the readable roots costs more reads: the web server and PHP configuration, the systemd units of the
Node.js applications and the PM2 dumps, to know whether one of them declares that file (declared.readable,
policy.is_declared_log).
"""
from __future__ import annotations

from datetime import timedelta

from servergate import logparse
from servergate.output import TRUNCATED_PREFIX, NotFound, clip
from servergate.script import Script
from servergate.tools.declared import readable
from servergate.tools.reading import GZIP_CHECK, MAX_LINES, MAX_SINCE_MINUTES, SCAN_LINES, bounded, scan, scan_notes
from servergate.tools.registry import Context, tool

LIST_DIR = Script("ls -la -- {path}")
SEARCH_FILE = Script("grep -n -i -F -m 500 -e {needle} -- {path} || echo 'no match'")
TAIL_FILE = Script("tail -n {lines} -- {path}")
SEARCH_CONTEXT = Script("grep -n -i -F -m 500 -C {context} -e {needle} -- {path} || echo 'no match'")
READ_RANGE = Script("tail -n +{start} -- {path} | head -n {lines}")
PLAIN = {"tail": TAIL_FILE, "search": SEARCH_FILE, "context": SEARCH_CONTEXT, "range": READ_RANGE}

# The same reads of a gzip file, `gzip -t` first (reading.GZIP_CHECK).
GZIP = {
    "tail": Script(GZIP_CHECK + "gzip -dc -- {path} | tail -n {lines}"),
    "search": Script(GZIP_CHECK + "gzip -dc -- {path} | grep -n -i -F -m 500 -e {needle} || echo 'no match'"),
    "context": Script(GZIP_CHECK + "gzip -dc -- {path} | grep -n -i -F -m 500 -C {context} -e {needle} "
                      "|| echo 'no match'"),
    "range": Script(GZIP_CHECK + "gzip -dc -- {path} | tail -n +{start} | head -n {lines}"),
}

MAX_FROM_LINE = 1_000_000_000   # every int sent to a host is bounded (docs/security.md); no log has this many lines
MAX_CONTEXT = 20


@tool
def list_dir(ctx: Context, host: str, path: str) -> str:
    """List a directory under the readable roots (see read_config_or_log), to find log or config files."""
    return ctx.ssh.text(host, LIST_DIR.render(path=readable(ctx, host, path)))


@tool
def read_config_or_log(ctx: Context, host: str, path: str, grep: str = "", tail_lines: int = 200, context: int = 0,
                       from_line: int = 0, since_minutes: int = 0) -> str:
    """Read a file under /etc/nginx, /etc/apache2, /etc/httpd, /etc/php, /var/log (and the extra roots configured
    for this repository), or a log file that the nginx, Apache or PHP configuration, a systemd unit of a Node.js
    application or a PM2 dump declares elsewhere, or that an application writes next to a docroot (WordPress's
    wp-content/debug.log, Laravel's storage/logs, Symfony's var/log), with its rotations (`logs` lists them). A .gz
    file is decompressed.
    - By default: the last `tail_lines` lines (1 to 2000).
    - `grep`: every line containing that fixed string, case-insensitive, with line numbers (500 at most), and
      `context` lines before and after each (0 to 20).
    - `from_line`: `tail_lines` lines from that line number on, numbered; `grep` then filters them.
    - `since_minutes`: the lines written in the last N minutes (up to 10080), by the time written on each line, among
      the last 20000 lines of the file; `grep` then filters them, and the newest `tail_lines` are returned.
    Secrets files (wp-config.php, .env, private keys) are refused wherever they are."""
    real = readable(ctx, host, path, declared_logs=True)
    scripts = GZIP if real.endswith(".gz") else PLAIN
    lines = bounded(tail_lines, 1, MAX_LINES)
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
