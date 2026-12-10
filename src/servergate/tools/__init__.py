"""The MCP tools. Each one is a business question with closed parameters; none accepts a command.

One module per family of tools. What several of them share lives in three modules without tools: declared.py (the
configuration, units, PM2 homes and files the host declares, the path rule of the file tools), reading.py (the end
of a log, the shared bounds) and active_lines.py (the shell code that prints the active lines of configuration
files). A tool module imports those, never another tool module (tests/test_structure.py).

Rules for every module of this package (docs/security.md has the checklist):
- every remote script is a module-level `Script` constant;
- a variable part is a Literal choosing among constants, or a value given to `Script.render` (a bounded int,
  or a str that it quotes);
- a path is resolved on the target, then checked, and only the resolved path is read;
- every output goes through `SSH.text`, or `SSH.read` for an output the tool parses (redaction, clipping, audit).

Importing this package registers every tool, in the order of the imports below.
"""
from servergate.tools.registry import Context, ToolSpec, enabled_tools, registered, tool

from servergate.tools import hosts, system, capacity, php, web_server, sites, node, files, logs, deployed, wordpress  # noqa: E402,F401  isort: skip

__all__ = ["Context", "ToolSpec", "enabled_tools", "registered", "tool"]
