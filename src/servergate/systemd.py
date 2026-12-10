"""systemd units read from their files: their directives with systemd's rules (drop-ins after the unit file, `\\`
continuations, an empty value that resets a list), where their standard output and standard error go, the name to
give `journal`, the unit of a process's cgroup, and the unit files of the services behind the websites with the
unit each one resolves to (an alias, a masked unit).

Pure functions over text that already went through `SSH.read`, redaction included: nothing here reaches a host or
decides a refusal. The lines are `file:line:content`, as the unit scripts of tools/declared.py print them.
"""
from __future__ import annotations

import itertools
import posixpath
import re
import shlex
from dataclasses import dataclass, field

from servergate import confparse
from servergate.confparse import Line
from servergate.policy import unit_template


@dataclass
class Unit:
    """A systemd service that starts Node.js: its unit file, then its drop-ins, as `file:line:content`."""

    name: str                    # acme-api.service; a template keeps its @: app@.service
    scope: str                   # "system" or "user"
    files: list[str] = field(default_factory=list)
    directives: list[tuple[str, str, str]] = field(default_factory=list)   # (section, name, value), in order
    sources: dict[str, str] = field(default_factory=dict)                 # directive name -> file:line of the last

    def values(self, name: str) -> list[str]:
        """Every value of a [Service] directive, in order; an empty value resets the list, as systemd does."""
        found: list[str] = []
        for section, key, value in self.directives:
            if section == "Service" and key == name:
                found = [] if value == "" else [*found, value]
        return found

    def last(self, name: str, section: str = "Service") -> str | None:
        found = [value for where, key, value in self.directives if where == section and key == name]
        return found[-1] if found else None

    @property
    def command(self) -> str | None:
        starts = self.values("ExecStart")
        return starts[-1] if starts else None

    def environment(self) -> dict[str, str]:
        variables: dict[str, str] = {}
        for value in self.values("Environment"):
            for word in split_words(value):
                name, separator, setting = word.partition("=")
                name = name.strip("\"'")   # a quote left by redaction, which masks up to the end of the word
                if separator and name:
                    variables[name] = setting
        return variables

    def is_pm2_daemon(self) -> bool:
        """The unit `pm2 startup` writes: it starts the PM2 daemon, which starts the applications."""
        words = command_words(self.command or "")
        return bool(words) and posixpath.basename(words[0]) in ("pm2", "pm2-runtime") and "resurrect" in words

    def instance_of(self, unit: str | None) -> bool:
        """`unit`, the unit of a process's cgroup, is this service or an instance of this template."""
        return unit is not None and (unit == self.name or unit_template(unit) == self.name)


def split_words(value: str) -> list[str]:
    try:
        return shlex.split(value)
    except ValueError:   # an unbalanced quote
        return value.split()


def command_words(command: str) -> list[str]:
    """The words of a systemd ExecStart, without its prefixes (- @ : + !) and the `env` in front of a program."""
    words = split_words(command.lstrip("-@:+!"))
    if words and posixpath.basename(words[0]) == "env":
        words = list(itertools.dropwhile(lambda word: "=" in word or word.startswith("-"), words[1:]))
    return words


def parse_units(lines: list[str]) -> list[Unit]:
    """The units of the `file:line:content` lines: unit files, then drop-ins (<unit>.d/*.conf)."""
    units: dict[tuple[str, str], Unit] = {}
    parsed, _ = confparse.config_lines(lines)
    for file, file_lines in itertools.groupby(parsed, key=lambda line: line.file):
        directory, name = posixpath.split(file)
        dropin = directory.endswith(".service.d")
        unit_name = posixpath.basename(directory)[:-len(".d")] if dropin else name
        unit_dir = posixpath.dirname(directory) if dropin else directory
        scope = "user" if "/systemd/user" in unit_dir else "system"
        key = (unit_dir if scope == "user" else "", unit_name)
        unit = units.setdefault(key, Unit(unit_name, scope))
        unit.files.append(file)
        section = ""
        for line in joined(list(file_lines)):
            text = line.text.strip()
            header = confparse.HEADER.match(text)
            if header:
                section = header.group(1).strip()
                continue
            name_part, separator, value = text.partition("=")
            if separator and name_part.strip():
                unit.directives.append((section, name_part.strip(), value.strip()))
                unit.sources[name_part.strip()] = line.source
    return list(units.values())


def joined(lines: list[Line]) -> list[Line]:
    """systemd lines with their `\\` continuations joined."""
    out: list[Line] = []
    carry: Line | None = None
    for line in lines:
        if carry is not None:
            line = Line(carry.file, carry.number, carry.text[:-1].rstrip() + " " + line.text.strip())
            carry = None
        if line.text.rstrip().endswith("\\"):
            carry = Line(line.file, line.number, line.text.rstrip())
            continue
        out.append(line)
    if carry is not None:
        out.append(Line(carry.file, carry.number, carry.text[:-1]))
    return out


def service_files(lines: list[str]) -> dict[str, str]:
    """The unit files that the services script of tools/node.py lists, `<name>|<where its file resolves>`: each name
    with the name of the unit file it leads to, its own unless it is an alias (mysql.service -> mariadb.service), or
    /dev/null for a masked unit. A name whose file resolves to nothing, a dangling link, is left out."""
    found: dict[str, str] = {}
    for raw in lines:
        name, separator, real = raw.partition("|")
        if not separator or not name.endswith(".service") or "/" in name or not real.startswith("/"):
            continue
        found.setdefault(name, real if real == "/dev/null" else posixpath.basename(real))
    return found


def cgroup_unit(path: str) -> str | None:
    """The innermost unit of a cgroup path: /system.slice/acme.service, .../user@1000.service/app.slice/x.service,
    /user.slice/user-1000.slice/session-3.scope, /system.slice/docker-<id>.scope."""
    for part in reversed(path.strip().split("/")):
        if part.endswith((".service", ".scope")):
            return part
    return None


# -- where a unit's output goes ------------------------------------------------------------------------------------

OUTPUT_FILE = re.compile(r"^(?:append|file|truncate):(/.+)$")


def standard_streams(unit: Unit) -> tuple[str, str]:
    """Where a unit sends its standard output and its standard error, as systemd writes it. With systemd's defaults,
    an unset or empty StandardOutput= is the journal, and an unset, empty or `inherit` StandardError= goes where
    standard output goes."""
    output = unit.last("StandardOutput") or "journal"
    error = unit.last("StandardError") or "inherit"
    return output, output if error == "inherit" else error


def unit_logs(unit: Unit) -> list[tuple[str, str, str]]:
    """(path, what writes it, file:line) of the files a unit sends its output to: one entry when standard error goes
    to the file of standard output."""
    output, error = standard_streams(unit)
    logs: list[tuple[str, str, str]] = []
    written = OUTPUT_FILE.match(output)
    if written:
        label = "standard output and standard error" if error == output else "standard output"
        logs.append((written.group(1), f"{label} of systemd unit {unit.name}",
                     unit.sources.get("StandardOutput", unit.files[0])))
    written = OUTPUT_FILE.match(error)
    if written and error != output:
        logs.append((written.group(1), f"standard error of systemd unit {unit.name}",
                     unit.sources.get("StandardError", unit.files[0])))
    return logs


def logs_to_journal(unit: Unit) -> bool:
    """Standard output or standard error of the unit is not sent to a file: by default, it goes to the journal."""
    return not all(OUTPUT_FILE.match(stream) for stream in standard_streams(unit))


def journal_name(unit: str) -> str:
    """The name to give `journal` for a unit: its own, or for a template the form of its instances."""
    return f"{unit[:-len('@.service')]}@<instance>.service" if unit.endswith("@.service") else unit
