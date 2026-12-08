"""What a tool hands back: the status replies, and the filters every remote output goes through.

A reply that is not data starts with `REFUSED`, `NOT FOUND` or `exit N`. The first two are raised as `Refused` and
`NotFound` anywhere below a tool; the tool registry turns them into their text. `exit N` prefixes the output of a
remote command that failed: `SSH.text` returns it, `SSH.read` raises it as `Failed`.

Redaction is best-effort masking of secrets: a heuristic, not a guarantee (docs/security.md).
"""
from __future__ import annotations

import json
import re
from typing import Any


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


class Failed(Reply):
    """A remote command whose output a tool parses exited with a non-zero code (SSH.read). Its text is the whole reply,
    `exit N` and the output, redacted and clipped: what SSH.text would have returned."""

    prefix = "exit"

    def __str__(self) -> str:
        return self.message


def failure(rc: int, output: str) -> str:
    """The reply for a remote command that exited with `rc`."""
    return f"exit {rc}\n{output}"


STATUS_PREFIXES = (Refused.prefix, NotFound.prefix, "exit ")

# A key name that suggests a secret, then a separator, then the value (quoted, or up to the next delimiter).
# `routing` comes first and is kept as it is: the nginx and Apache directives that send a request to a backend
# (fastcgi_pass, proxy_pass, ProxyPass...) contain `pass`, but their value is an address. Credentials written in
# that address are masked by URL_CREDENTIALS, whatever the directive. So do the directives of Passenger
# (passenger_app_root, PassengerNodejs...) and the titles of its processes (Passenger NodeApp: /path). Only the name
# is kept: the text after it is searched like any other, so `passenger_env_var DB_PASSWORD x` is still masked.
# Linear on long words (base64, minified JSON, a long line of an application log): `\w*_key` starts at a word
# boundary only, and the rest of a key name after `pass`, `token`... is at most 100 characters, taken whole (a
# lookahead and its backreference: an atomic group in Python 3.10). Unbounded, every `pass` of a long word read up to
# the end of the word, and a 300 KB word took minutes.
SECRET = re.compile(
    r"""(?ix)
    (?P<routing> \b (?: (?:fastcgi|proxy|uwsgi|scgi|grpc|memcached)_pass
                      | proxypass (?:match|reverse|reversecookiedomain|reversecookiepath|inherit|interpolateenv)?
                      | passenger \w* ) \b )
    | (?P<key> (?:pass(?:word|wd)?|secret|token|\b\w*_key|salt|authorization|credential)
               (?=(?P<rest>\w{0,100}))(?P=rest) ['"\]]* [\s,=:>]+ )
      (?: '[^']*' | "[^"]*" | [^\s,;)]+ )
    """
)
# The user and password of a URL: scheme://user:password@host. The user part may be empty (redis://:pw@host).
# A scheme has at most 32 characters: unbounded, a long run of `a.a.a.` read to its end from each of its dots.
URL_CREDENTIALS = re.compile(r"""(?i)\b([a-z][a-z0-9+.-]{0,31}://)[^\s/?#@:'"]*:[^\s/?#'"]*@""")
# The key names of SECRET, searched anywhere in the key of a JSON object, except the `pass` of passport and passenger:
# a dependency of a package.json (passport, passport-local) or a Passenger setting. PASSENGER_PASSWORD still matches.
SECRET_KEY = re.compile(r"(?i)pass(?!port|enger)(?:word|wd)?|secret|token|_key|salt|authorization|credential")
REDACTED = "[REDACTED]"
MAX_OUTPUT = 60_000
# What SSH.read hands to a tool that parses an output instead of returning it: a configuration or a listing may exceed
# the reply limit. The tool clips its own reply at MAX_OUTPUT.
PARSE_LIMIT = 2_000_000
TRUNCATED_PREFIX = "[truncated"
TRUNCATED = "\n" + TRUNCATED_PREFIX + ": output exceeded {limit} characters; narrow it with `grep` or fewer lines]"


def redact(text: str) -> str:
    return SECRET.sub(_mask, URL_CREDENTIALS.sub(r"\1" + REDACTED + "@", text))


def _mask(match: re.Match[str]) -> str:
    if match.group("routing"):
        return match.group(0)
    return match.group("key") + REDACTED


def redact_document(text: str) -> str:
    """Redact one document. A JSON document, after the lines of text a command may print before it, stays valid
    JSON: the value of a key that names a secret is replaced whole, and every key and string is redacted as text.
    Redacting its serialized text instead could cut a string in two (`"--password=x"`), and the document would no
    longer parse. Anything else is redacted as text."""
    found = json_document(text)
    if found is not None:
        start, data = found
        try:
            return redact(text[:start]) + json.dumps(redact_json(data), ensure_ascii=False) + "\n"
        except RecursionError:   # nested deeper than Python recurses: redacted as text below
            pass
    return redact(text)


JSON_DECODER = json.JSONDecoder()
TRAILING_SPACE = re.compile(r"\s*\Z")
JSON_START_LINES = 20   # lines a command may print before its JSON: pm2 prints a few warnings


def json_document(text: str) -> tuple[int, Any] | None:
    """(where it starts, its value) of the JSON document of `text`: the first line starting with { or [ from which
    the rest of the text is one JSON value, among its first JSON_START_LINES lines. Each line is tried in place, and
    only those: trying every line of a long file of such lines would be quadratic."""
    position = 0
    for line in text.splitlines(keepends=True)[:JSON_START_LINES]:
        stripped = line.lstrip()
        if stripped.startswith(("{", "[")):
            start = position + len(line) - len(stripped)
            try:
                data, end = JSON_DECODER.raw_decode(text, start)
            except (ValueError, RecursionError):   # not JSON from here, or nested deeper than Python recurses
                end = -1
            if end >= 0 and TRAILING_SPACE.match(text, end):
                return start, data
        position += len(line)
    return None


def redact_json(value: Any, key: str = "") -> Any:
    """A parsed JSON value, redacted: see redact_document."""
    if key and SECRET_KEY.search(key):
        return REDACTED
    if isinstance(value, dict):
        return {redact(str(name)): redact_json(item, str(name)) for name, item in value.items()}
    if isinstance(value, list):
        return [redact_json(item) for item in value]
    if isinstance(value, str):
        return redact(value)
    return value


def redact_documents(text: str, marker: str) -> str:
    """Redact the output of a script that prints several documents, each after a line starting with `marker`: each
    document on its own with redact_document, the marker lines as text."""
    out: list[str] = []
    body: list[str] = []
    for line in text.splitlines(keepends=True):
        if line.startswith(marker):
            if body:
                out.append(redact_document("".join(body)))
                body = []
            out.append(redact(line))
        else:
            body.append(line)
    if body:
        out.append(redact_document("".join(body)))
    return "".join(out)


def clip(text: str, limit: int = MAX_OUTPUT) -> str:
    return text if len(text) <= limit else text[:limit] + TRUNCATED.format(limit=limit)


def keep(text: str, grep: str) -> str:
    """Local, case-insensitive line filter. Status lines (NOT FOUND, exit N, truncation) always pass."""
    if not grep:
        return text
    lines = [line for line in text.splitlines()
             if grep.lower() in line.lower() or line.startswith((*STATUS_PREFIXES, TRUNCATED_PREFIX))]
    return "\n".join(lines) if lines else f"no line contains {grep!r}"
