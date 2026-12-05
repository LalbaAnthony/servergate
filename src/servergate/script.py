"""Remote scripts: the only way a value reaches a command that runs on a host.

A `Script` is a POSIX sh template declared as a module-level constant. `render()` fills its `{placeholders}`: a
`str` is passed through `shlex.quote`, an `int` is written as a number, nothing else is accepted. `SSH` runs only
the `Rendered` result, so a command assembled by hand cannot reach a host. A literal brace in the shell code is
written `{{` or `}}`.
"""
from __future__ import annotations

import shlex
import string
from dataclasses import dataclass


@dataclass(frozen=True)
class Rendered:
    """A script whose placeholders were filled by `Script.render`. Built nowhere else."""

    text: str


@dataclass(frozen=True)
class Script:
    template: str

    def __post_init__(self) -> None:
        for _, name, spec, conversion in string.Formatter().parse(self.template):
            if name is not None and (not name.isidentifier() or spec or conversion):
                raise ValueError(f"placeholder {{{name}}} of {self.template!r} must be a bare name")

    @property
    def placeholders(self) -> frozenset[str]:
        return frozenset(name for _, name, _, _ in string.Formatter().parse(self.template) if name)

    def render(self, **values: str | int) -> Rendered:
        if set(values) != self.placeholders:
            raise ValueError(f"{self.template!r} takes {sorted(self.placeholders)}, got {sorted(values)}")
        quoted: dict[str, str] = {}
        for name, value in values.items():
            if isinstance(value, bool) or not isinstance(value, (str, int)):
                raise TypeError(f"{name}: only str and int values enter a script, not {type(value).__name__}")
            quoted[name] = shlex.quote(value) if isinstance(value, str) else str(value)
        return Rendered(self.template.format(**quoted))
