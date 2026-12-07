"""The reply contract: REFUSED, NOT FOUND and exit N, and how a refusal raised below a tool reaches the agent."""
import time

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
    ("proxy_pass http://admin:hunter2@127.0.0.1:8080;", "hunter2"),
    ("ProxyPass /app http://admin:hunter2@backend/", "hunter2"),
    ('session.save_path = "tcp://:hunter2@127.0.0.1:6379"', "hunter2"),
    ("proxy_password = hunter2", "hunter2"),
    ("fastcgi_param DB_PASS hunter2;", "hunter2"),
    ("ProxyPassword hunter2", "hunter2"),
])
def test_known_secret_shapes_are_masked(line, secret):
    out = redact(line)
    assert secret not in out and "[REDACTED]" in out


@pytest.mark.parametrize("line", ["memory_limit => 256M => 256M", "session.save_path = /var/lib/php/sessions",
                                  "listen 443 ssl;", "DocumentRoot /var/www/html", "user = www-data",
                                  "fastcgi_pass unix:/run/php/php8.3-fpm.sock;", "proxy_pass http://127.0.0.1:8080;",
                                  "/etc/nginx/sites-enabled/acme:11:        fastcgi_pass 127.0.0.1:9000;",
                                  "uwsgi_pass unix:///tmp/app.sock;", "grpc_pass grpc://127.0.0.1:50051;",
                                  "ProxyPassMatch ^/(.*\\.php)$ fcgi://127.0.0.1:9000/var/www/html/$1",
                                  "ProxyPassReverse / http://backend.internal:8080/",
                                  "proxy_pass http://backend.internal:8080/path@v2;"])
def test_ordinary_lines_are_untouched(line):
    assert redact(line) == line


def test_a_url_keeps_its_host_when_its_credentials_are_masked():
    assert redact("proxy_pass http://admin:hunter2@127.0.0.1:8080;") == "proxy_pass http://[REDACTED]@127.0.0.1:8080;"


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


@pytest.mark.parametrize("text", ["y" * 300_000, "pass" * 75_000, "a_key" * 60_000, "secret_" * 40_000,
                                  ("x" * 5000 + " ") * 60, "a." * 100_000, "a://b:" * 30_000, "a-" * 100_000])
def test_redaction_is_linear_on_long_words(text):
    started = time.perf_counter()
    assert redact(text) == text
    assert time.perf_counter() - started < 2
