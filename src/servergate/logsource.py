"""A log file that a line of the host's configuration declares, and where it really is: shared by the web server and
PHP parser (webconfig.py), the Node.js parsers (systemd units and PM2 homes, through nodeconfig.py) and the `logs`
tool.

Pure functions; never connects. A declared log outside the readable roots becomes readable only through
policy.is_declared_log, after its directory is resolved on the host.
"""
from __future__ import annotations

import posixpath
from dataclasses import dataclass

APACHE_LOG_DIR = "/var/log/apache2"   # its value in Debian's /etc/apache2/envvars
SERVER_ROOTS = ("/etc/httpd", "/etc/apache2")


@dataclass(frozen=True)
class DeclaredLog:
    """A log file that a line of the configuration names."""

    written: str          # the path as the configuration writes it
    path: str | None      # the absolute path on the host; None when the line names no file servergate can find
    kind: str             # "access" or "errors": the `kind` of log_summary that reads it
    owner: str            # what writes it: "access log of nginx site acme.example"
    source: str           # file:line
    note: str = ""        # why `path` is None, or what was assumed to build it
    presumed: bool = False   # named by no line: where an application writes next to a docroot (policy.DOCROOT_LOGS)


def log_path(written: str, file: str) -> tuple[str | None, str]:
    """The absolute path of a log file that a line of `file` names, and what was assumed to build it; or None and
    why the line names no file that servergate can find."""
    value = written.strip().strip("\"'")
    lowered = value.lower()
    if value.startswith("|"):
        return None, "piped to a program"
    if lowered.startswith(("syslog", "memory:")) or lowered in ("stderr", "stdout"):
        return None, "not written to a file"
    note = ""
    if "${APACHE_LOG_DIR}" in value:
        value = value.replace("${APACHE_LOG_DIR}", APACHE_LOG_DIR)
        note = f"${{APACHE_LOG_DIR}} read as {APACHE_LOG_DIR}, its value in Debian's /etc/apache2/envvars"
    if "$" in value:
        return None, "written with a variable"
    if "*" in value or "?" in value:
        return None, "written with a wildcard"
    if not value.startswith("/"):
        root = next((root for root in SERVER_ROOTS if file.startswith(root + "/")), None)
        if root is None:
            return None, "a relative path, not resolved"
        value = f"{root}/{value}"
        note = f"relative to the Apache ServerRoot, read as {root}"
    path = posixpath.normpath(value)
    if path.startswith(("/dev/", "/proc/")):
        return None, "not a regular file"
    return path, note


def declared_log(written: str, file: str, source: str, kind: str, owner: str) -> DeclaredLog:
    path, note = log_path(written, file)
    return DeclaredLog(written, path, kind, owner, source, note)
