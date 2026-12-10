"""Log files: which ones exist, which ones the configuration declares and what writes each, and a summary of the
end of one. Reading a log is read_config_or_log (tools/files.py), with the same path rule.

`logs` reads the configuration and the log sources of the Node.js applications (tools/declared.py: systemd units,
PM2 dumps), then lists in one call the files under /var/log and the extra roots, and the files of
each declared log, current and rotated, wherever the configuration puts them. A declared file outside the readable
roots is listed only when policy.is_declared_log would let it be read.
"""
from __future__ import annotations

import posixpath
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Literal

from servergate import logparse, logsource, policy, webconfig
from servergate.config import Config
from servergate.output import clip
from servergate.script import Script
from servergate.tools.declared import node_log_sources, readable, web_configuration
from servergate.tools.reading import MAX_SINCE_MINUTES, SCAN_LINES, bounded, scan, scan_notes
from servergate.tools.registry import Context, tool

# The server's clock; the regular files of each root, three levels deep, and the directories and files the login
# user cannot read; then, for each declared log, the files of its resolved directory whose name starts with its own,
# or every file whose name holds `.log` for a log presumed as `*.log` (policy.DOCROOT_LOGS). Roots and declared paths
# are one value each, a path per line.
LOG_FILES = Script(
    "date '+%s %z'; "
    "printf '%s\\n' {roots} | while IFS= read -r d; do "
    "[ -d \"$d\" ] || continue; "
    "echo \"@@ root $d\"; "
    "stat -c '%Y|%s|%F|%n' -- \"$d\"* \"$d\"*/* \"$d\"*/*/* 2>/dev/null; "
    "for f in \"$d\"* \"$d\"*/* \"$d\"*/*/*; do "
    "if [ -d \"$f\" ]; then [ -r \"$f\" ] && [ -x \"$f\" ] || echo \"@@ closed $f\"; "
    "elif [ -f \"$f\" ] && [ ! -r \"$f\" ]; then echo \"@@ unreadable $f\"; fi; "
    "done; done; "
    "printf '%s\\n' {declared} | while IFS= read -r p; do "
    "[ -n \"$p\" ] || continue; "
    "if r=$(readlink -f -- \"${{p%/*}}/\") && [ -d \"$r\" ]; then "
    "echo \"@@ declared $r|$p\"; n=${{p##*/}}; "
    "case \"$n\" in '*.log') set -- \"$r\"/*.log*;; *) set -- \"$r/$n\"* \"$r/${{n%.log}}__\"*;; esac; "
    "stat -c '%Y|%s|%F|%n' -- \"$@\" 2>/dev/null; "
    "for f in \"$@\"; do if [ -f \"$f\" ] && [ ! -r \"$f\" ]; then "
    "echo \"@@ unreadable $f\"; fi; done; "
    "else echo \"@@ absent $p\"; fi; "
    "done; true")

LOG_ROOT = "/var/log/"
ROTATED = re.compile(r"^(?P<base>.+?)" + policy.LOG_ROTATION + "$")
PM2_ROTATED = re.compile(r"^(?P<stem>.+?)" + policy.PM2_ROTATION + "$")
BINARY = re.compile(r"(?:^|/)(?:wtmp|btmp|utmp|lastlog|faillog)(?:\.\d+)?$|\.journal~?$")
MAX_OTHER_GROUPS = 150


@dataclass
class File:
    path: str
    modified: int    # epoch seconds
    size: int


@dataclass
class Listing:
    clock: logparse.Clock
    files: dict[str, File] = field(default_factory=dict)                 # every file listed, by resolved path
    declared: dict[str, list[str]] = field(default_factory=dict)        # declared path -> its files
    absent: set[str] = field(default_factory=set)                        # declared paths whose directory is missing
    closed: list[str] = field(default_factory=list)                      # directories the login user cannot list
    unreadable: set[str] = field(default_factory=set)                    # files the login user cannot read
    binary: int = 0


@tool
def logs(ctx: Context, host: str) -> str:
    """Every log file of the host: those the nginx, Apache, PHP-FPM and PHP configuration declares (site access and
    error logs, pool slow logs and PHP error_log, PHP-FPM's own log, Passenger's log), those an application writes
    next to a docroot (WordPress wp-content/debug.log, Laravel storage/logs, Symfony var/log: the PHP errors behind a
    white screen) and those the Node.js applications declare (output files of systemd units, PM2 out and error logs),
    each with what writes it, then the other files under /var/log and the extra roots, most recently written first.
    Size, last write and rotations for each; then the Node.js services that log to the systemd journal. A declared log
    outside /var/log is readable too. Read one with read_config_or_log, summarize it with log_summary, read the journal
    with journal."""
    configuration = web_configuration(ctx, host)
    sources = node_log_sources(ctx, host)
    declared = webconfig.declared_logs(configuration) + sources.logs
    paths = sorted({log.path for log in declared if log.path})
    roots = (LOG_ROOT,) + tuple(root for root in ctx.config.extra_roots if root != LOG_ROOT)
    listing_text = ctx.ssh.read(host, LOG_FILES.render(roots="\n".join(roots), declared="\n".join(paths)))
    clock, rest = logparse.read_clock(listing_text)
    if clock is None:
        return clip(listing_text)
    listing = parse_listing(ctx.config, clock, rest)
    out = describe(ctx.config, listing, declared, roots)
    if sources.journal_units:
        out += ["", "Node.js services that log to the systemd journal: "
                + ", ".join(f"journal unit=\"{unit}\"" for unit in sources.journal_units)]
    return clip("\n".join(out) + "\n")


def parse_listing(config: Config, clock: logparse.Clock, text: str) -> Listing:
    listing = Listing(clock)
    current: tuple[str, str] | None = None   # (resolved directory, declared path) of a declared section
    for line in text.splitlines():
        if line.startswith("@@ root "):
            current = None
        elif line.startswith("@@ declared "):
            directory, _, declared = line[len("@@ declared "):].partition("|")
            current = (directory, declared)
            listing.declared.setdefault(declared, [])
        elif line.startswith("@@ absent "):
            listing.absent.add(line[len("@@ absent "):])
            current = None
        elif line.startswith("@@ closed "):
            listing.closed.append(line[len("@@ closed "):])
        elif line.startswith("@@ unreadable "):
            listing.unreadable.add(line[len("@@ unreadable "):])
        else:
            parts = line.split("|", 3)
            if len(parts) != 4 or not parts[0].isdigit() or not parts[1].isdigit() or not parts[2].startswith("regular"):
                continue
            path = parts[3]
            if policy.is_secret_file(path):
                continue
            if current is not None:
                directory, declared = current
                if not shown_as_declared(config, declared, directory, path):
                    continue
                listing.declared[declared].append(path)
            elif BINARY.search(path):
                listing.binary += 1
                continue
            listing.files[path] = File(path, int(parts[0]), int(parts[1]))
    return listing


def shown_as_declared(config: Config, declared: str, directory: str, path: str) -> bool:
    """`path`, listed in the resolved directory of the declared log `declared`, is that log or one of its rotations,
    and read_config_or_log would read it."""
    if posixpath.dirname(path) != directory:
        return False
    if not policy.is_rotation(posixpath.basename(declared), posixpath.basename(path)):
        return False
    return policy.path_readable(config, path) or policy.is_declared_log(declared, directory, path)


def group(paths: list[str], files: dict[str, File]) -> dict[str, list[File]]:
    """Files grouped under the log they rotate from: /var/log/syslog for syslog.1 and syslog.2.gz."""
    groups: dict[str, list[File]] = defaultdict(list)
    for path in paths:
        name = posixpath.basename(path)
        pm2 = PM2_ROTATED.match(name)
        match = ROTATED.match(name)
        if pm2:
            base = pm2.group("stem") + ".log"
        elif match:
            base = match.group("base")
        else:
            base = name
        groups[posixpath.join(posixpath.dirname(path), base)].append(files[path])
    return groups


def size(count: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if count < 1024 or unit == "GB":
            return f"{count:.0f} {unit}" if unit == "B" else f"{count:.1f} {unit}"
        count /= 1024
    return f"{count:.1f} GB"


def age(clock: logparse.Clock, modified: int) -> str:
    seconds = (clock.now - datetime.fromtimestamp(modified, clock.zone)).total_seconds()
    if seconds < 60:
        return "under a minute ago"
    if seconds < 3600:
        return f"{seconds // 60:.0f} min ago"
    if seconds < 86400:
        return f"{seconds // 3600:.0f} h ago"
    return f"{seconds // 86400:.0f} days ago"


def describe_group(listing: Listing, base: str, members: list[File]) -> str:
    """One line: the current file (or the newest rotation), then the rotations."""
    current = next((member for member in members if member.path == base), None)
    rotations = sorted((member for member in members if member is not current), key=lambda member: member.modified)
    clock = listing.clock
    if current:
        written = datetime.fromtimestamp(current.modified, clock.zone).strftime("%Y-%m-%d %H:%M")
        line = f"{base}  {size(current.size)}, written {age(clock, current.modified)} ({written})"
        if current.path in listing.unreadable:
            line += ", no read permission for the login user"
    else:
        line = f"{base}  no current file"
    if rotations:
        oldest = datetime.fromtimestamp(rotations[0].modified, clock.zone).strftime("%Y-%m-%d")
        line += (f"; {len(rotations)} rotation{'s' if len(rotations) > 1 else ''}, "
                 f"{size(sum(member.size for member in rotations))}, oldest {oldest}")
    return line


def describe(config: Config, listing: Listing, declared: list[logsource.DeclaredLog],
             roots: tuple[str, ...]) -> list[str]:
    clock = listing.clock
    out = [f"server time {clock.show(clock.now)} (UTC{clock.offset()})", ""]
    by_path: dict[str, list[logsource.DeclaredLog]] = defaultdict(list)
    for log in declared:
        if log.path:
            by_path[log.path].append(log)
    shown: set[str] = set()
    if by_path:
        out.append("declared by the configuration:")
    for path, owners in by_path.items():
        members = listing.declared.get(path, [])
        shown.update(members)
        groups = group(members, listing.files)
        if (not groups or path in listing.absent) and all(log.presumed for log in owners):
            continue   # where an application would write next to a docroot, and has not
        if not groups or path in listing.absent:
            out.append(f"{path}  no such file on the host")
        for base, files in groups.items():
            outside = "" if policy.path_readable(config, base) else "  [outside the readable roots, declared]"
            out.append(describe_group(listing, base, files) + outside)
        for log in owners:
            note = f"; {log.note}" if log.note else ""
            out.append(f"  {log.owner} ({log.source}{note}): log_summary kind=\"{log.kind}\"")
    unlisted = [log for log in declared if not log.path]
    if unlisted:
        out += ["", "declared without a file servergate can find:"]
        out += [f"  {log.written}: {log.note} -- {log.owner} ({log.source})" for log in unlisted]
    other = sorted((path for path in listing.files if path not in shown), key=lambda p: -listing.files[p].modified)
    groups = group(other, listing.files)
    ordered = sorted(groups.items(), key=lambda item: -max(member.modified for member in item[1]))
    out += ["", f"other files under {', '.join(roots)}, most recently written first:"]
    out += [describe_group(listing, base, files) for base, files in ordered[:MAX_OTHER_GROUPS]]
    if len(ordered) > MAX_OTHER_GROUPS:
        out.append(f"{len(ordered) - MAX_OTHER_GROUPS} more; list_dir shows a directory")
    if not ordered:
        out.append("none")
    if listing.closed:
        out += ["", "directories the login user cannot list: " + ", ".join(sorted(listing.closed))]
    if listing.binary:
        out.append(f"binary logs left out (journal, wtmp, btmp, lastlog): {listing.binary} "
                   f"file{'s' if listing.binary > 1 else ''}")
    return out


@tool
def log_summary(ctx: Context, host: str, path: str, kind: Literal["errors", "access"], lines: int = 5000,
                since_minutes: int = 0) -> str:
    """Summarize the end of a log file instead of reading it: its last `lines` lines (1 to 20000), or among them
    those written in the last `since_minutes` minutes. kind="errors": the entries grouped by message once times,
    process ids and changing numbers are removed, most frequent first, with their count, first and last time and
    the latest line; reads nginx, Apache, PHP, PHP-FPM and its slow log, Laravel and Monolog, syslog, PM2 with
    timestamps, Node.js JSON logs (pino, bunyan, winston) and Node.js stack traces.
    kind="access": requests by status, the paths that answer 5xx and 4xx, clients, user agents, the busiest minute,
    and the slowest requests when each line ends with the request time. Same files as read_config_or_log; `logs`
    gives the kind of each declared log."""
    real = readable(ctx, host, path, declared_logs=True)
    asked = bounded(lines, 1, SCAN_LINES)
    result = scan(ctx, host, real, asked)
    if isinstance(result, str):
        return result
    clock = result.clock
    minutes = bounded(since_minutes, 0, MAX_SINCE_MINUTES)
    start = clock.now - timedelta(minutes=minutes) if minutes else None
    header = [f"{real}: the last {len(result.lines)} lines, server time UTC{clock.offset()}"]
    if kind == "errors":
        found = logparse.entries(result.lines, clock)
        times = [entry.time for entry in found if entry.time]
        if start:
            found = logparse.since(found, start)
        body = logparse.describe_errors(found, clock)
    else:
        hits, other = logparse.hits(result.lines)
        times = [hit.time for hit in hits]
        if start:
            hits = [hit for hit in hits if hit.time >= start]
        body = logparse.describe_access(hits, other, clock)
    if times:
        header[0] += f", written from {clock.show(min(times))} to {clock.show(max(times))}"
    if start:
        header.append(f"window: since {clock.show(start)}, the last {minutes} minutes")
        if times and min(times) > start and len(result.lines) >= asked:
            header.append("the lines read start after the start of the window: raise `lines` to cover it")
    header += scan_notes(result, asked)
    return clip("\n".join(header + [""] + body) + "\n")
