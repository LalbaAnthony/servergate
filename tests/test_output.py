"""The reply contract: REFUSED, NOT FOUND and exit N, and how a refusal raised below a tool reaches the agent."""
import pytest

from servergate.config import Config
from servergate.output import STATUS_PREFIXES, NotFound, Refused, clip, failure, keep, redact
from servergate.ssh import SSH
from servergate.tools import Context, tool
from servergate.tools.registry import REGISTRY


@pytest.mark.parametrize("line, secret", [
    ("define('DB_PASSWORD', 'TOP-SECRET');", "TOP-SECRET"),
    ("define( 'AUTH_KEY',  'put your unique phrase here' );", "unique phrase"),
    ("fastcgi_param DB_PASSWORD 'hunter2';", "hunter2"),
    ("env[DB_PASSWORD] = hunter2", "hunter2"),
    ("php_admin_value[smtp_password] = hunter2", "hunter2"),
    ("DB_PASSWORD => hunter2", "hunter2"),
    ("APP_KEY=base64:abc123", "base64:abc123"),
    ('api_key: "xyz789"', "xyz789"),
    ('proxy_set_header Authorization "Bearer abc123";', "abc123"),
    ("0 3 * * * backup --token=abc123 --quiet", "abc123"),
    ("mysql://user:x@host?password=hunter2&ssl=1", "hunter2"),
])
def test_known_secret_shapes_are_masked(line, secret):
    out = redact(line)
    assert secret not in out and "[REDACTED]" in out


@pytest.mark.parametrize("line", ["memory_limit => 256M => 256M", "session.save_path = /var/lib/php/sessions",
                                  "listen 443 ssl;", "DocumentRoot /var/www/html", "user = www-data"])
def test_ordinary_lines_are_untouched(line):
    assert redact(line) == line


def test_clip_marks_truncation():
    assert clip("short") == "short"
    out = clip("x" * 100, limit=10)
    assert out.startswith("x" * 10 + "\n[truncated") and "10 characters" in out


def test_status_replies_carry_their_prefix():
    assert str(Refused("host 'x' is not allowed here")) == "REFUSED: host 'x' is not allowed here"
    assert str(NotFound("no nginx")) == "NOT FOUND: no nginx"
    assert failure(127, "sh: php: not found") == "exit 127\nsh: php: not found"
    assert all(reply.startswith(STATUS_PREFIXES) for reply in (str(Refused("x")), str(NotFound("x")), failure(1, "")))


def test_keep_reports_an_empty_filter_and_passes_status_lines():
    assert keep("a\nb\n", "") == "a\nb\n"
    assert keep("alpha\nbeta", "zzz") == "no line contains 'zzz'"
    assert keep("exit 127\nsh: php: not found", "memory") == "exit 127"
    assert keep("NOT FOUND: no readable PHP fpm ini file", "memory") == "NOT FOUND: no readable PHP fpm ini file"
    assert keep("x" * 5 + "\n[truncated: output exceeded 5 characters]", "memory").startswith("[truncated")


@pytest.fixture
def scratch_tool():
    """A tool registered for one test only."""
    names = set(REGISTRY)
    yield tool
    for name in set(REGISTRY) - names:
        del REGISTRY[name]


@pytest.mark.parametrize("reply", [Refused("nope"), NotFound("nothing here")])
def test_a_reply_raised_below_a_tool_is_returned_as_text(scratch_tool, tmp_path, reply):
    @scratch_tool
    def probe(ctx: Context, host: str) -> str:
        raise reply

    config = Config(audit_path=tmp_path / "audit.jsonl")
    assert REGISTRY["probe"].bind(Context(config, SSH(config)))(host="acme-prod") == str(reply)


def test_other_exceptions_are_not_swallowed(scratch_tool, tmp_path):
    @scratch_tool
    def broken(ctx: Context) -> str:
        raise KeyError("bug")

    config = Config(audit_path=tmp_path / "audit.jsonl")
    with pytest.raises(KeyError):
        REGISTRY["broken"].bind(Context(config, SSH(config)))()


def test_a_tool_takes_the_context_first_and_is_registered_once(scratch_tool):
    with pytest.raises(TypeError):
        @scratch_tool
        def no_context(host: str) -> str:
            return host

    with pytest.raises(ValueError):
        @scratch_tool
        def system(ctx: Context) -> str:
            return ""
