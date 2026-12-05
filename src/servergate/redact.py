"""Best-effort masking of secrets in remote output. A heuristic, not a guarantee: see docs/security.md."""
from __future__ import annotations

import re

# A key name that suggests a secret, then a separator, then the value (quoted, or up to the next delimiter).
SECRET = re.compile(
    r"""(?ix)
    ( (?:pass(?:word|wd)?|secret|token|\w*_key|salt|authorization|credential) \w* ['"\]]* [\s,=:>]+ )
    (?: '[^']*' | "[^"]*" | [^\s,;)]+ )
    """
)
# Files refused by name wherever they live, even under a readable root.
SECRET_FILE = re.compile(
    r"""(?ix) (?:^|/) (?:
        \.env[^/]* | wp-config[^/]*\.php | \.htpasswd | \.my\.cnf | \.pgpass | \.netrc | auth\.json
        | id_(?:rsa|dsa|ecdsa|ed25519)[^/]* | [^/]*\.(?:pem|key|p12|pfx|kdbx) | g?shadow-?
    ) $"""
)
MAX_OUTPUT = 60_000
TRUNCATED = "\n[truncated: output exceeded {limit} characters; narrow it with `grep` or fewer lines]"


def redact(text: str) -> str:
    return SECRET.sub(r"\1[REDACTED]", text)


def clip(text: str, limit: int = MAX_OUTPUT) -> str:
    return text if len(text) <= limit else text[:limit] + TRUNCATED.format(limit=limit)


def is_secret_file(path: str) -> bool:
    return bool(SECRET_FILE.search(path))
