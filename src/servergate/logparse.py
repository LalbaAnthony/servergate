"""Read log lines on this machine: when each one was written, what an error says once its variable parts are removed,
and the fields of an access log line. Pure functions over text that already went through `SSH.text()`, redaction
included: nothing here reaches a host or decides a refusal.

Times are compared on the server's clock, which the scripts print before the log (`date '+%s %z'`). A line written
without a time zone (nginx and Apache error logs, syslog) is read in the server's offset. A PHP line names its zone:
it is read with the IANA time zone database, the system's or the `tzdata` package's where the system has none
(Windows). A name the database does not know is read as the server's offset, and the reply says so.
"""
from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone, tzinfo
from functools import lru_cache
from typing import Callable, Iterable
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

MONTHS = {name: number for number, name in enumerate(
    ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"), 1)}
CLOCK = re.compile(r"^(\d+) ([+-])(\d{2})(\d{2})$")
SAMPLE = 300       # characters of a line shown as a sample
SIGNATURE = 240    # characters of an error signature
TOP = 10           # rows of each ranking


# -- the server's clock ------------------------------------------------------------------------------------------

@dataclass
class Clock:
    """The server's time when the script ran, its UTC offset, and the PHP zone names read as that offset."""

    now: datetime
    zone: timezone
    guessed: set[str] = field(default_factory=set)

    def show(self, moment: datetime) -> str:
        return moment.astimezone(self.zone).strftime("%Y-%m-%d %H:%M:%S")

    def offset(self) -> str:
        return self.now.strftime("%z")


def read_clock(text: str) -> tuple[Clock | None, str]:
    """The `date '+%s %z'` line that starts `text`, and the text after it."""
    first, _, rest = text.partition("\n")
    match = CLOCK.match(first.strip())
    if not match:
        return None, text
    sign = 1 if match.group(2) == "+" else -1
    zone = timezone(sign * timedelta(hours=int(match.group(3)), minutes=int(match.group(4))))
    return Clock(datetime.fromtimestamp(int(match.group(1)), zone), zone), rest


@lru_cache(maxsize=64)
def named_zone(name: str) -> tzinfo | None:
    if name.upper() in ("UTC", "GMT", "Z"):
        return timezone.utc
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError):   # not a zone of the database, or not a zone name
        return None


def fixed_zone(text: str) -> timezone:
    """+0100, +01:00 or Z."""
    if text.upper() == "Z":
        return timezone.utc
    digits = text[1:].replace(":", "")
    delta = timedelta(hours=int(digits[:2]), minutes=int(digits[2:4]))
    return timezone(delta if text[0] == "+" else -delta)


# -- timestamps --------------------------------------------------------------------------------------------------

def month(name: str) -> int:
    return MONTHS[name.lower()]


def nginx_time(m: re.Match[str], clock: Clock) -> datetime:
    return datetime(int(m[1]), int(m[2]), int(m[3]), int(m[4]), int(m[5]), int(m[6]), tzinfo=clock.zone)


def apache_time(m: re.Match[str], clock: Clock) -> datetime:
    return datetime(int(m[6]), month(m[1]), int(m[2]), int(m[3]), int(m[4]), int(m[5]), tzinfo=clock.zone)


def php_time(m: re.Match[str], clock: Clock) -> datetime:
    zone: tzinfo = clock.zone
    if m[7]:
        named = named_zone(m[7])
        if named is None:
            clock.guessed.add(m[7])
        else:
            zone = named
    return datetime(int(m[3]), month(m[2]), int(m[1]), int(m[4]), int(m[5]), int(m[6]), tzinfo=zone)


def iso_time(m: re.Match[str], clock: Clock) -> datetime:
    zone = fixed_zone(m[7]) if m[7] else clock.zone
    return datetime(int(m[1]), int(m[2]), int(m[3]), int(m[4]), int(m[5]), int(m[6]), tzinfo=zone)


def syslog_time(m: re.Match[str], clock: Clock) -> datetime:
    """Syslog writes no year: the server's year, or the year before for a date after now."""
    moment = datetime(clock.now.year, month(m[1]), int(m[2]), int(m[3]), int(m[4]), int(m[5]), tzinfo=clock.zone)
    return moment.replace(year=moment.year - 1) if moment > clock.now + timedelta(days=1) else moment


def access_time(m: re.Match[str]) -> datetime:
    """05/Dec/2026:10:00:00 +0100: the line carries its own offset."""
    return datetime(int(m[3]), month(m[2]), int(m[1]), int(m[4]), int(m[5]), int(m[6]), tzinfo=fixed_zone(m[7]))


def combined_time(m: re.Match[str], clock: Clock) -> datetime:
    return access_time(m)


# ISO 8601, Laravel and Monolog: [2026-12-05 10:00:00] production.ERROR: ...   2026-12-05T10:00:00+01:00 ...
# PM2 with --time: 2026-12-05T10:00:00: ...   journalctl -o short-iso: 2026-12-05T10:00:00+0100 host app[1]: ...
ISO = re.compile(r"\[?(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:[.,]\d+)?(Z|[+-]\d{2}:?\d{2})?\]?")

# The formats a line may start with, tried in this order.
STARTS: list[tuple[re.Pattern[str], Callable[[re.Match[str], Clock], datetime]]] = [
    # nginx error log: 2026/12/05 10:00:00 [error] ...
    (re.compile(r"(\d{4})/(\d{2})/(\d{2}) (\d{2}):(\d{2}):(\d{2})\b"), nginx_time),
    # Apache error log: [Sat Dec 05 10:00:00.123456 2026] [proxy_fcgi:error] ...
    (re.compile(r"\[(?:[A-Za-z]{3} )?([A-Za-z]{3}) +(\d{1,2}) (\d{2}):(\d{2}):(\d{2})(?:\.\d+)? (\d{4})\]"), apache_time),
    # PHP and PHP-FPM: [05-Dec-2026 10:00:00 UTC] PHP Warning: ...   [05-Dec-2026 10:00:00] WARNING: [pool www] ...
    (re.compile(r"\[(\d{1,2})-([A-Za-z]{3})-(\d{4}) (\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(?: ([^\]\s]+))?\]"), php_time),
    (ISO, iso_time),
    # syslog: Dec  5 10:00:00 host program[pid]: ...
    (re.compile(r"([A-Za-z]{3}) +(\d{1,2}) (\d{2}):(\d{2}):(\d{2})\b"), syslog_time),
]
# Access logs: [05/Dec/2026:10:00:00 +0100] after the client address (PHP-FPM writes it without brackets).
COMBINED = re.compile(r"\[?(\d{1,2})/([A-Za-z]{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-]\d{4})\]?")


# Node.js JSON loggers. pino: {"level":50,"time":1796461200000,"msg":"..."}; bunyan: "time":"2026-12-05T09:00:00.000Z";
# winston: {"level":"error","message":"...","timestamp":"2026-12-05T09:00:00.000Z"}. The time is epoch seconds,
# epoch milliseconds or ISO 8601.
JSON_TIME = re.compile(r'"(?:time|timestamp|@timestamp|ts)"\s*:\s*(?:(?P<ms>\d{13})(?![\d.])|(?P<s>\d{10}(?:\.\d+)?)\b'
                       r'|"(?P<iso>[^"]+)")')


def json_time(line: str, clock: Clock) -> tuple[datetime, int] | None:
    """The time of a JSON log line, which is its whole text: the body starts at 0."""
    match = JSON_TIME.search(line)
    if not match:
        return None
    if match.group("ms") or match.group("s"):
        seconds = int(match.group("ms")) / 1000 if match.group("ms") else float(match.group("s"))
        try:
            return datetime.fromtimestamp(seconds, clock.zone), 0
        except (OverflowError, OSError, ValueError):
            return None
    written = ISO.match(match.group("iso"))
    return moment(iso_time, written, clock, 0) if written else None


def stamp(line: str, clock: Clock) -> tuple[datetime, int] | None:
    """When `line` was written, and where its text after the time starts; None for a line without a time."""
    if line.startswith("{"):
        found = json_time(line, clock)
        if found:
            return found
    for pattern, build in STARTS:
        match = pattern.match(line)
        if match:
            return moment(build, match, clock, match.end())
    match = COMBINED.search(line, 0, 200)
    return moment(combined_time, match, clock, 0) if match else None


def moment(build: Callable[[re.Match[str], Clock], datetime], match: re.Match[str], clock: Clock,
           end: int) -> tuple[datetime, int] | None:
    try:
        return build(match, clock), end
    except (KeyError, ValueError):   # an unknown month name or an impossible date: not a time
        return None


# -- entries -----------------------------------------------------------------------------------------------------

@dataclass
class Entry:
    """A line with a time, and the lines without one that follow it: a stack trace, the frames of a slow log."""

    time: datetime | None
    line: str
    body: int = 0                                     # where the text after the time starts in `line`
    more: list[str] = field(default_factory=list)

    def lines(self) -> list[str]:
        return [self.line, *self.more]


def entries(lines: Iterable[str], clock: Clock) -> list[Entry]:
    found: list[Entry] = []
    for line in lines:
        if not line.strip():
            continue
        stamped = stamp(line, clock)
        if stamped:
            found.append(Entry(stamped[0], line, stamped[1]))
        elif found and (found[-1].time is not None or line[:1].isspace()):
            # an indented line continues the entry above, timed or not: the `    at ...` frames of a Node.js stack
            found[-1].more.append(line)
        else:
            found.append(Entry(None, line))
    return found


def since(found: list[Entry], start: datetime) -> list[Entry]:
    """The entries written at `start` or later. An entry without a time cannot be placed: it is left out."""
    return [entry for entry in found if entry.time is not None and entry.time >= start]


def first_time(found: list[Entry]) -> datetime | None:
    return next((entry.time for entry in found if entry.time is not None), None)


def matching(lines: list[str], needle: str, context: int) -> list[int]:
    """The indexes of the lines that contain `needle` (case-insensitive) and of `context` lines around each, in
    order; -1 between two groups that do not touch, where grep prints `--`."""
    wanted = needle.lower()
    kept: list[int] = []
    end = -1
    for index in (index for index, line in enumerate(lines) if wanted in line.lower()):
        start = max(index - context, end + 1)
        if kept and context and start > end + 1:
            kept.append(-1)
        kept += range(start, min(index + context, len(lines) - 1) + 1)
        end = max(end, index + context)
    return kept


# -- errors ------------------------------------------------------------------------------------------------------

NGINX_PREFIX = re.compile(r"\s*\[(\w+)\] \d+#\d+: (?:\*\d+ )?")
APACHE_PREFIX = re.compile(r"\s*\[(?:[\w.-]+:)?(\w+)\] (?:\[pid [^\]]*\] )?(?:\[client [^\]]*\] )?(?:\[remote [^\]]*\] )?")
PHP_LEVEL = re.compile(r"\s*PHP ((?:Fatal|Parse|Recoverable fatal|Catchable fatal) error|Warning|Notice|Deprecated|"
                       r"Strict Standards):?\s*")
FPM_LEVEL = re.compile(r"\s*(ALERT|ERROR|WARNING|NOTICE|DEBUG): ")
MONOLOG_LEVEL = re.compile(r"\s*[\w-]+\.(EMERGENCY|ALERT|CRITICAL|ERROR|WARNING|NOTICE|INFO|DEBUG): ")
MONOLOG_CONTEXT = re.compile(r' (?:\{".*|\[\] \[\]|\{\} \[\])$')
SYSLOG_PREFIX = re.compile(r"\s*\S+ ([\w./@-]+)(?:\[\d+\])?: ")
NGINX_DETAILS = ", client: "
JSON_LEVEL = re.compile(r'"level"\s*:\s*(?:(\d+)|"(\w+)")')
# The first message of the line: pino writes the error object, with its own message, before `msg`.
JSON_MESSAGE = re.compile(r'"(?:msg|message)"\s*:\s*"((?:[^"\\]|\\.)*)"')
NUMERIC_LEVELS = {10: "trace", 20: "debug", 30: "info", 40: "warn", 50: "error", 60: "fatal"}   # pino, bunyan
SLOW_SCRIPT = re.compile(r"^script_filename = (.*)$")
SLOW_FRAME = re.compile(r"^\[0x[0-9a-fA-F]+\] (.+)$")

# Parts of a message that change from one occurrence to the next. A PHP line number stays: it tells errors apart.
VARIABLE_PARTS = [
    (re.compile(r"0x[0-9a-fA-F]+"), "0xN"),
    (re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"), "<uuid>"),
    (re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b"), "<ip>"),
    (re.compile(r"(?<!line )(?<!\.php:)(?<!\.php\()(?<![\w.])\d+(?:\.\d+)?\b"), "N"),
]


def normalize(message: str) -> str:
    for pattern, replacement in VARIABLE_PARTS:
        message = pattern.sub(replacement, message)
    return " ".join(message.split())[:SIGNATURE]


def signature(entry: Entry) -> tuple[str, str]:
    """(level, signature) of an error entry: its message without the time, process ids, client details and the
    numbers that change from one occurrence to the next."""
    script = next((m.group(1) for m in map(SLOW_SCRIPT.match, entry.more) if m), None)
    if script is not None:
        frame = next((m.group(1) for m in map(SLOW_FRAME.match, entry.more) if m), "no frame")
        return "slow", normalize(f"slow request: {script}, at {frame}")
    text = entry.line[entry.body:]
    if text.startswith("{"):
        message = JSON_MESSAGE.search(text)
        if message:
            return json_level(text), normalize(json_string(message.group(1)))
    level = ""
    for pattern in (NGINX_PREFIX, APACHE_PREFIX, PHP_LEVEL, FPM_LEVEL, MONOLOG_LEVEL):
        match = pattern.match(text)
        if match:
            level = match.group(1).lower()
            text = text[match.end():] if pattern is not PHP_LEVEL else f"PHP {match.group(1)}: {text[match.end():]}"
            break
    else:
        syslog = SYSLOG_PREFIX.match(text) if entry.body else None
        if syslog:
            text = f"{syslog.group(1)}: {text[syslog.end():]}"
    if level and NGINX_DETAILS in text:
        text = text.split(NGINX_DETAILS, 1)[0]
    text = MONOLOG_CONTEXT.sub("", text)
    return level, normalize(text)


def json_level(text: str) -> str:
    """The level of a JSON log line: a pino or bunyan number, or a name (winston)."""
    match = JSON_LEVEL.search(text)
    if not match:
        return ""
    if match.group(1):
        number = int(match.group(1))
        return NUMERIC_LEVELS.get(number - number % 10, f"level {number}")
    return match.group(2).lower()


def json_string(raw: str) -> str:
    """The text of a JSON string as written between its quotes, escapes decoded when they can be."""
    try:
        return json.loads(f'"{raw}"')
    except ValueError:
        return raw


@dataclass
class Group:
    level: str
    signature: str
    count: int = 0
    first: datetime | None = None
    last: datetime | None = None
    sample: str = ""   # the first line of its latest entry


def error_groups(found: list[Entry]) -> list[Group]:
    """Entries grouped by signature, the most frequent first."""
    groups: dict[tuple[str, str], Group] = {}
    for entry in found:
        level, text = signature(entry)
        group = groups.setdefault((level, text), Group(level, text))
        group.count += 1
        if entry.time is not None:
            group.first = group.first or entry.time
            group.last = entry.time
        group.sample = entry.line
    return sorted(groups.values(), key=lambda group: -group.count)


def describe_errors(found: list[Entry], clock: Clock, top: int = 25) -> list[str]:
    if not found:
        return ["no entry in these lines"]
    groups = error_groups(found)
    levels: Counter[str] = Counter()
    for group in groups:
        levels[group.level or "no level"] += group.count
    out = [f"{len(found)} {'entry' if len(found) == 1 else 'entries'}, {len(groups)} distinct "
           f"message{'s' if len(groups) > 1 else ''}; by level: "
           + ", ".join(f"{level} {count}" for level, count in levels.most_common())]
    for number, group in enumerate(groups[:top], 1):
        when = ""
        if group.first and group.last:
            when = f", first {clock.show(group.first)}, last {clock.show(group.last)}"
        out += ["", f"{number}. {group.count} x [{group.level or 'no level'}]{when}", f"   {group.signature}",
                f"   latest: {group.sample[:SAMPLE]}"]
    if len(groups) > top:
        out += ["", f"{len(groups) - top} more distinct messages, {sum(g.count for g in groups[top:])} entries: "
                "narrow the window with since_minutes, or search with read_config_or_log and grep"]
    return out


# -- access logs -------------------------------------------------------------------------------------------------

# combined, vhost_combined (Apache), and the default access.format of PHP-FPM. Extra fields may follow.
ACCESS = re.compile(
    r'^(?:(?P<vhost>[^\s:]+:\d+) )?(?P<client>\S+) +\S+ +(?P<user>\S*) *'
    r'\[?(?P<time>\d{1,2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4})\]? +'
    r'"(?P<request>(?:[^"\\]|\\.)*)" +(?P<status>\d{3})(?: +(?P<size>\d+|-))?'
    r'(?: +"(?P<referer>(?:[^"\\]|\\.)*)" +"(?P<agent>(?:[^"\\]|\\.)*)")?(?P<rest>.*)$')
REQUEST_TIME = re.compile(r'\b(?:rt|request_time|req_time)[=:]"?(\d+(?:\.\d+)?)')
LAST_FIELD_TIME = re.compile(r'"?(\d+\.\d{3})"?\s*$')


@dataclass(frozen=True)
class Hit:
    time: datetime
    client: str
    method: str
    path: str
    status: int
    agent: str
    seconds: float | None
    line: str


def hit(line: str) -> Hit | None:
    match = ACCESS.match(line)
    if not match:
        return None
    parts = match["request"].split()
    method, target = (parts[0], parts[1]) if len(parts) >= 2 else ("-", match["request"] or "-")
    timed = REQUEST_TIME.search(match["rest"]) or LAST_FIELD_TIME.search(match["rest"])
    written = COMBINED.match(match["time"])
    try:
        time = access_time(written) if written else None
    except (KeyError, ValueError):   # an unknown month name or an impossible date
        time = None
    if time is None:
        return None
    return Hit(time, match["client"], method, target.split("?", 1)[0], int(match["status"]),
               match["agent"] or "-", float(timed.group(1)) if timed else None, line)


def hits(lines: Iterable[str]) -> tuple[list[Hit], list[str]]:
    """The lines read as access log lines, and the lines that are not."""
    parsed: list[Hit] = []
    other: list[str] = []
    for line in lines:
        if not line.strip():
            continue
        found = hit(line)
        if found:
            parsed.append(found)
        else:
            other.append(line)
    return parsed, other


def ranking(title: str, counter: Counter[str], top: int = TOP) -> list[str]:
    if not counter:
        return []
    return [title] + [f"  {count:>7}  {key[:SAMPLE]}" for key, count in counter.most_common(top)]


def describe_access(found: list[Hit], other: list[str], clock: Clock) -> list[str]:
    if not found:
        out = ["no line of this window reads as an access log line (combined, vhost_combined or PHP-FPM format)"]
        return out + ([f"first line: {other[0][:SAMPLE]}", "for an error log, use kind=\"errors\""] if other else [])
    statuses = Counter(h.status for h in found)
    classes = Counter(f"{h.status // 100}xx" for h in found)
    per_minute = Counter(h.time.replace(second=0) for h in found)
    peak, peak_count = per_minute.most_common(1)[0]
    span = max((max(h.time for h in found) - min(h.time for h in found)).total_seconds() / 60, 1)
    out = [f"{len(found)} request{'s' if len(found) > 1 else ''}",
           "status: " + ", ".join(f"{name} {classes[name]}" for name in sorted(classes))
           + "; most frequent: " + ", ".join(f"{code} {count}" for code, count in statuses.most_common(6)),
           f"requests per minute: {len(found) / span:.1f} on average, peak {peak_count} at "
           f"{clock.show(peak)[:16]}"]
    out += ranking("most requested:", Counter(f"{h.method} {h.path}" for h in found))
    out += ranking("server errors (5xx) by path:", Counter(f"{h.status} {h.method} {h.path}"
                                                          for h in found if h.status >= 500))
    out += ranking("client errors (4xx) by path:", Counter(f"{h.status} {h.method} {h.path}"
                                                          for h in found if 400 <= h.status < 500))
    out += ranking("clients:", Counter(h.client for h in found))
    out += ranking("user agents:", Counter(h.agent for h in found), 5)
    timed = sorted((h for h in found if h.seconds is not None), key=lambda h: -(h.seconds or 0))
    if timed:
        out.append("slowest (the request time written at the end of each line):")
        out += [f"  {h.seconds:>8.3f} s  {clock.show(h.time)}  {h.status} {h.method} {h.path[:SAMPLE]}"
                for h in timed[:TOP]]
    else:
        out.append("no request time in these lines: the log format does not end with $request_time")
    if other:
        plural = "lines not read as access lines" if len(other) > 1 else "line not read as an access line"
        out.append(f"{len(other)} {plural}; first: {other[0][:SAMPLE]}")
    return out
