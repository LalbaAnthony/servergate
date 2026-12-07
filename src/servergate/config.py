"""Configuration, read from the environment. `servergate install` writes these variables into .mcp.json.

Secure defaults: no host is reachable until SERVERGATE_HOSTS names it, and root logins are refused. What the values
allow is decided in policy.py.
"""
from __future__ import annotations

import os
import posixpath
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping


class ConfigError(ValueError):
    """A SERVERGATE_* variable holds a value the server refuses to run with."""


def split_list(value: str | None) -> tuple[str, ...]:
    return tuple(item.strip() for item in (value or "").split(",") if item.strip())


def normalize_dir(path: str, variable: str) -> str:
    """Return an absolute remote directory with one trailing slash, or raise ConfigError."""
    clean = "/" + posixpath.normpath(path).lstrip("/")   # normpath keeps a leading '//'
    if not path.startswith("/") or ".." in path.split("/") or clean == "/":
        raise ConfigError(f"{variable}: {path!r} must be an absolute directory, not '/', without '..'")
    return clean + "/"


@dataclass(frozen=True)
class Config:
    host_patterns: tuple[str, ...] = ()   # exact aliases or glob patterns; empty means no host at all
    allow_root: bool = False
    extra_roots: tuple[str, ...] = ()     # extra readable directories, e.g. an application's log folder
    wp_docroots: tuple[str, ...] = ()     # non-empty enables the wordpress tool, for these docroots only
    pm2_status: bool = False              # enables the pm2_status tool, which runs the pm2 command line
    audit_path: Path = Path.home() / ".local/state/servergate/audit.jsonl"

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "Config":
        env = os.environ if env is None else env
        audit = env.get("SERVERGATE_AUDIT")
        return cls(
            host_patterns=split_list(env.get("SERVERGATE_HOSTS")),
            allow_root=env.get("SERVERGATE_ALLOW_ROOT") == "1",
            extra_roots=tuple(normalize_dir(p, "SERVERGATE_EXTRA_ROOTS") for p in split_list(env.get("SERVERGATE_EXTRA_ROOTS"))),
            wp_docroots=tuple(normalize_dir(p, "SERVERGATE_WP_DOCROOTS") for p in split_list(env.get("SERVERGATE_WP_DOCROOTS"))),
            pm2_status=env.get("SERVERGATE_PM2_STATUS") == "1",
            audit_path=Path(audit) if audit else cls.audit_path,
        )
