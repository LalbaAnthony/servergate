"""servergate: typed, scoped, read-only access to PHP/WordPress and Node.js servers for coding agents, over SSH."""

import shlex

__version__ = "0.1.0"

# The one place that names where servergate is published. Every spec this package writes or prints derives
# from it, and tests/test_spec.py fails when the documentation names another repository.
REPOSITORY = "git+https://github.com/LalbaAnthony/servergate.git"

# The release tag of this code: what `servergate install` pins in .mcp.json unless --source says otherwise.
SPEC = f"{REPOSITORY}@v{__version__}"

# The name of the MCP server: its key in .mcp.json, the prefix of its tools in Claude Code, its serverInfo name.
SERVER_NAME = "servergate"


def command(arguments: str, spec: str = SPEC) -> str:
    """The command line that runs `servergate <arguments>` from `spec` through uvx, for messages to the user."""
    return f"uvx --from {shlex.quote(spec)} servergate {arguments}"
