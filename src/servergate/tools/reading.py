"""The end of a log, read by the file, log and journal tools: the scan of its last lines with the server's clock, the
notes that go with it, and the bounds of the numbers these tools send to a host.

A module without tools: the tool modules import it and tools/declared.py, never one another
(tests/test_structure.py).
"""
from __future__ import annotations

from dataclasses import dataclass

from servergate import logparse
from servergate.output import TRUNCATED_PREFIX, clip
from servergate.script import Script
from servergate.tools.registry import Context

MAX_LINES = 2000                 # lines a reply shows at most
MAX_SINCE_MINUTES = 7 * 24 * 60
SCAN_LINES = 20_000              # lines read to find a time window or the lines that contain a string, to summarize
SCAN_LIMIT = 10_000_000          # characters of a scan parsed here; the reply is clipped as usual

# `gzip -t` first: a file that is not gzip fails with its message, where the pipe would return nothing.
GZIP_CHECK = "gzip -t -- {path} || exit 1; "
# The server's clock, then the end of the file: what since_minutes and log_summary read.
SCAN_FILE = Script("date '+%s %z'; tail -n {lines} -- {path}")
SCAN_GZIP = Script("date '+%s %z'; " + GZIP_CHECK + "gzip -dc -- {path} | tail -n {lines}")


def bounded(value: int, low: int, high: int) -> int:
    return max(low, min(int(value), high))


@dataclass
class Scan:
    """The end of a file and the server's clock when it was read."""

    clock: logparse.Clock
    lines: list[str]
    complete: bool       # False when the read exceeded SCAN_LIMIT: its newest lines are missing


def scan(ctx: Context, host: str, real: str, lines: int) -> Scan | str:
    """The last `lines` lines of `real`, a resolved path the path rule accepted, decompressed when it ends in .gz;
    or the output as the reply when it does not start with the server's clock. A failed read raises Failed."""
    script = SCAN_GZIP if real.endswith(".gz") else SCAN_FILE
    text = ctx.ssh.read(host, script.render(lines=lines, path=real), limit=SCAN_LIMIT)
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
