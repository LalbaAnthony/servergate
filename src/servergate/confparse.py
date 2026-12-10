"""The shapes of what the reading scripts print, shared by the parsers: sections that a line `@@ <name>` opens,
`file:line:content` lines, `grep -n` lines and `[section]` headers.

Pure functions over text that already went through `SSH.read`; never connects. output.redact_documents keeps its
own reading of the marker lines: it is on the redaction path and keeps the text before the first marker.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable

SECTION = "@@ "            # a line `@@ <name>` opens a section of a script's output
# The last character of each line that the scripts of tools/deployed.py and declared.matching print. Redaction masks
# the value after a name that suggests a secret, and when that name ends its line (`"node_modules/jsonwebtoken"`, a
# directory named `tokens`) the value it masks is the start of the next line. A last character that is neither a space
# nor a separator ends the mask on its own line: a line that lost its seal was masked, the lines after it are whole.
SEAL = "|"

LINE = re.compile(r"^(/[^:]*):(\d+):(.*)$")
HEADER = re.compile(r"^\[([^\]]+)\]$")
GREP_LINE = re.compile(r"^(\d+):(.*)$")


@dataclass(frozen=True)
class Line:
    """One active line of a configuration file."""

    file: str
    number: int
    text: str

    @property
    def source(self) -> str:
        return f"{self.file}:{self.number}"


def file_of(source: str) -> str:
    """The file of a `file:line` source."""
    return source.rsplit(":", 1)[0]


def sections(text: str) -> dict[str, list[str]]:
    """The lines of each section, by name. Lines before the first section belong to none and are left out."""
    found: dict[str, list[str]] = {}
    current: list[str] | None = None
    for raw in text.splitlines():
        if raw.startswith(SECTION):
            current = found.setdefault(raw[len(SECTION):].strip(), [])
        elif current is not None:
            current.append(raw)
    return found


def config_lines(raws: Iterable[str]) -> tuple[list[Line], list[str]]:
    """The `file:line:content` lines, and the others (NOT FOUND, the Apache module listing)."""
    lines: list[Line] = []
    other: list[str] = []
    for raw in raws:
        match = LINE.match(raw)
        if match:
            lines.append(Line(match.group(1), int(match.group(2)), match.group(3)))
        else:
            other.append(raw)
    return lines, other


def unseal(line: str) -> tuple[str, bool]:
    """A line without its SEAL, and whether it had it: one without it was masked at its end by redaction."""
    if line.endswith(SEAL):
        return line[:-len(SEAL)], True
    return line, False
