"""Configuration, read from the environment. `servergate install` writes these variables into .mcp.json.

Secure defaults: no host is reachable until SERVERGATE_HOSTS names it, and root logins are refused.
"""
from __future__ import annotations

import fnmatch
import os
import posixpath
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

# Directories (trailing slash) and exact files the read tools may open on a target.
DEFAULT_ROOTS = ("/etc/nginx/", "/etc/apache2/", "/etc/httpd/", "/etc/php/", "/etc/php.d/", "/etc/php-fpm.d/",
                 "/var/log/")
DEFAULT_FILES = ("/etc/php.ini", "/etc/php-fpm.conf")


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
            audit_path=Path(audit) if audit else cls.audit_path,
        )

    @property
    def roots(self) -> tuple[str, ...]:
        return DEFAULT_ROOTS + self.extra_roots

    def host_allowed(self, alias: str) -> bool:
        return any(fnmatch.fnmatchcase(alias, pattern) for pattern in self.host_patterns)

    def path_readable(self, real: str) -> bool:
        """`real` is a path already resolved on the target (no '..', no symlink)."""
        return real in DEFAULT_FILES or any(real.startswith(root) or real + "/" == root for root in self.roots)
