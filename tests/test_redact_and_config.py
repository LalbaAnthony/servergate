"""Redaction heuristics and environment parsing."""
from pathlib import Path

import pytest

from servergate.config import Config, ConfigError
from servergate.redact import clip, is_secret_file, redact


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


@pytest.mark.parametrize("path, secret", [
    ("/var/www/acme/.env", True), ("/var/www/acme/.env.local", True), ("/var/www/acme/wp-config.php", True),
    ("/var/www/acme/wp-config-sample.php", True), ("/etc/ssl/private/site.key", True), ("/home/x/.ssh/id_ed25519", True),
    ("/etc/shadow", True), ("/root/.my.cnf", True),
    ("/var/log/nginx/error.log", False), ("/etc/php/8.3/fpm/php.ini", False), ("/var/log/environment.log", False),
    ("/etc/nginx/sites-enabled/keys.conf", False),
])
def test_secret_file_names(path, secret):
    assert is_secret_file(path) is secret


def test_config_from_env():
    config = Config.from_env({"SERVERGATE_HOSTS": " acme-prod , acme-pre* ,", "SERVERGATE_ALLOW_ROOT": "1",
                              "SERVERGATE_EXTRA_ROOTS": "/var/www/acme/logs,/srv/app/log/",
                              "SERVERGATE_WP_DOCROOTS": "/var/www/acme", "SERVERGATE_AUDIT": "/tmp/a.jsonl"})
    assert config.host_patterns == ("acme-prod", "acme-pre*")
    assert config.allow_root is True
    assert config.extra_roots == ("/var/www/acme/logs/", "/srv/app/log/")
    assert config.wp_docroots == ("/var/www/acme/",)
    assert config.audit_path == Path("/tmp/a.jsonl")


def test_defaults_are_closed():
    config = Config.from_env({})
    assert config.host_patterns == () and config.allow_root is False and config.wp_docroots == ()
    assert not config.host_allowed("acme-prod")


@pytest.mark.parametrize("value", ["/", "var/log", "/var/www/../etc", "~/logs", "//"])
def test_unsafe_roots_are_rejected(value):
    with pytest.raises(ConfigError):
        Config.from_env({"SERVERGATE_EXTRA_ROOTS": value})


def test_host_patterns_are_case_sensitive_globs():
    config = Config(host_patterns=("acme-*", "beta-prod"))
    assert config.host_allowed("acme-prod") and config.host_allowed("beta-prod")
    assert not config.host_allowed("ACME-prod") and not config.host_allowed("beta-prod-2")


def test_path_readable():
    config = Config(extra_roots=("/srv/app/log/",))
    assert config.path_readable("/var/log/nginx/error.log") and config.path_readable("/var/log")
    assert config.path_readable("/srv/app/log/app.log") and config.path_readable("/etc/php.ini")
    assert not config.path_readable("/var/logs/x") and not config.path_readable("/srv/app/logs/x")
    assert not config.path_readable("/etc/php.ini.bak") and not config.path_readable("/")
