"""What a tool hands back: the status replies, and the filters every remote output goes through.

A reply that is not data starts with `REFUSED`, `NOT FOUND` or `exit N`. The first two are raised as `Refused` and
`NotFound` anywhere below a tool; the tool registry turns them into their text. `exit N` prefixes the output of a
remote command that failed.

Redaction is best-effort masking of secrets: a heuristic, not a guarantee (docs/security.md).
"""
from __future__ import annotations

import re


class Reply(Exception):
    """A reply that is not data. Its text is `<PREFIX>: <message>`."""

    prefix = ""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message

    def __str__(self) -> str:
        return f"{self.prefix}: {self.message}"


class Refused(Reply):
    """Policy said no: host, path, secrets file, docroot. Final: the agent must not look for another route."""

    prefix = "REFUSED"


class NotFound(Reply):
    """The thing is not on this host."""

    prefix = "NOT FOUND"


def failure(rc: int, output: str) -> str:
    """The reply for a remote command that exited with `rc`."""
    return f"exit {rc}\n{output}"


STATUS_PREFIXES = (Refused.prefix, NotFound.prefix, "exit ")

# A key name that suggests a secret, then a separator, then the value (quoted, or up to the next delimiter).
# `routing` comes first and is kept as it is: the nginx and Apache directives that send a request to a backend
# (fastcgi_pass, proxy_pass, ProxyPass...) contain `pass`, but their value is an address. Credentials written in
# that address are masked by URL_CREDENTIALS, whatever the directive.
# Linear on long words (base64, minified JSON, a long line of an application log): `\w*_key` starts at a word
# boundary only, and the rest of a key name after `pass`, `token`... is at most 100 characters, taken whole (a
# lookahead and its backreference: an atomic group in Python 3.10). Unbounded, every `pass` of a long word read up to
# the end of the word, and a 300 KB word took minutes.
SECRET = re.compile(
    r"""(?ix)
    (?P<routing> \b (?: (?:fastcgi|proxy|uwsgi|scgi|grpc|memcached)_pass
                      | proxypass (?:match|reverse|reversecookiedomain|reversecookiepath|inherit|interpolateenv)? ) \b )
    | (?P<key> (?:pass(?:word|wd)?|secret|token|\b\w*_key|salt|authorization|credential)
               (?=(?P<rest>\w{0,100}))(?P=rest) ['"\]]* [\s,=:>]+ )
      (?: '[^']*' | "[^"]*" | [^\s,;)]+ )
    """
)
# The user and password of a URL: scheme://user:password@host. The user part may be empty (redis://:pw@host).
# A scheme has at most 32 characters: unbounded, a long run of `a.a.a.` read to its end from each of its dots.
URL_CREDENTIALS = re.compile(r"""(?i)\b([a-z][a-z0-9+.-]{0,31}://)[^\s/?#@:'"]*:[^\s/?#'"]*@""")
MAX_OUTPUT = 60_000
TRUNCATED_PREFIX = "[truncated"
TRUNCATED = "\n" + TRUNCATED_PREFIX + ": output exceeded {limit} characters; narrow it with `grep` or fewer lines]"


def redact(text: str) -> str:
    return SECRET.sub(_mask, URL_CREDENTIALS.sub(r"\1[REDACTED]@", text))


def _mask(match: re.Match[str]) -> str:
    if match.group("routing"):
        return match.group(0)
    return match.group("key") + "[REDACTED]"


def clip(text: str, limit: int = MAX_OUTPUT) -> str:
    return text if len(text) <= limit else text[:limit] + TRUNCATED.format(limit=limit)


def keep(text: str, grep: str) -> str:
    """Local, case-insensitive line filter. Status lines (NOT FOUND, exit N, truncation) always pass."""
    if not grep:
        return text
    lines = [line for line in text.splitlines()
             if grep.lower() in line.lower() or line.startswith((*STATUS_PREFIXES, TRUNCATED_PREFIX))]
    return "\n".join(lines) if lines else f"no line contains {grep!r}"
