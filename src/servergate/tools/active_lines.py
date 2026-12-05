"""Shared shell code: print the active lines of configuration files."""


def active_lines(files: str, what: str) -> str:
    """Shell code that prints the active lines (no comment, no blank) of every readable file of `files`, as
    file:line:content, or `NOT FOUND: <what>` when none is readable.

    Returns a template for a `Script` constant. `files` (shell globs, left unquoted on purpose) and `what` must be
    constants written in the calling module, never a value received by a tool.
    """
    return (
        f"n=0; for f in {files}; do [ -r \"$f\" ] || continue; n=$((n+1)); "
        "grep -H -n -v -E '^[[:space:]]*(;|#|$)' \"$f\"; done; "
        f"[ \"$n\" -gt 0 ] || echo \"NOT FOUND: {what}\"; true"
    )
