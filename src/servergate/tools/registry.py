"""The tool registry. A tool is a function decorated with `@tool`, in a module of this package.

Its first parameter receives the `Context`; the others are what the agent sends, and their annotations are the
tool's schema. `create_server`, `servergate doctor` and the tests read the registry: declaring a tool is enough
to expose, check and test it.
"""
from __future__ import annotations

import functools
import inspect
import typing
from dataclasses import dataclass
from typing import Any, Callable

from servergate.config import Config
from servergate.output import Reply
from servergate.ssh import SSH


@dataclass(frozen=True)
class Context:
    """What a tool may use: the configuration of this repository and the single path to a host."""

    config: Config
    ssh: SSH


def always(_: Config) -> bool:
    return True


@dataclass(frozen=True)
class ToolSpec:
    name: str
    function: Callable[..., Any]
    enabled: Callable[[Config], bool]   # False keeps the tool out of the server for this configuration

    def bind(self, context: Context) -> Callable[..., Any]:
        """The tool as the MCP server calls it: the context filled in, its signature without that parameter, and
        a `Refused`, `NotFound` or `Failed` raised anywhere below it returned as its text."""
        function = self.function

        @functools.wraps(function)
        def call(*args: Any, **kwargs: Any) -> Any:
            try:
                return function(context, *args, **kwargs)
            except Reply as reply:
                return str(reply)

        hints = typing.get_type_hints(function)
        signature = inspect.signature(function)
        parameters = [parameter.replace(annotation=hints.get(parameter.name, parameter.annotation))
                      for parameter in list(signature.parameters.values())[1:]]
        returns = hints.get("return", signature.return_annotation)
        call.__signature__ = signature.replace(parameters=parameters, return_annotation=returns)  # type: ignore[attr-defined]
        call.__annotations__ = {**{p.name: p.annotation for p in parameters}, "return": returns}
        del call.__wrapped__  # type: ignore[attr-defined]  # nothing may see the context parameter
        return call


REGISTRY: dict[str, ToolSpec] = {}


def tool(function: Callable[..., Any] | None = None, *, enabled: Callable[[Config], bool] = always) -> Any:
    """Register a tool. `@tool` for one that is always on, `@tool(enabled=...)` for one that is opt-in."""

    def register(function: Callable[..., Any]) -> Callable[..., Any]:
        name = function.__name__
        if name in REGISTRY:
            raise ValueError(f"tool {name!r} is registered twice")
        first = next(iter(inspect.signature(function).parameters), None)
        if first != "ctx":
            raise TypeError(f"tool {name!r}: the first parameter must be `ctx: Context`")
        REGISTRY[name] = ToolSpec(name, function, enabled)
        return function

    return register(function) if function is not None else register


def registered() -> list[ToolSpec]:
    """Every tool, in declaration order."""
    return list(REGISTRY.values())


def enabled_tools(config: Config) -> list[ToolSpec]:
    """The tools a server started with `config` exposes."""
    return [spec for spec in REGISTRY.values() if spec.enabled(config)]
