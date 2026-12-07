"""Environment parsing."""
from pathlib import Path

import pytest

from servergate.config import Config, ConfigError


def test_config_from_env():
    config = Config.from_env({"SERVERGATE_HOSTS": " acme-prod , acme-pre* ,", "SERVERGATE_ALLOW_ROOT": "1",
                              "SERVERGATE_EXTRA_ROOTS": "/var/www/acme/logs,/srv/app/log/",
                              "SERVERGATE_WP_DOCROOTS": "/var/www/acme", "SERVERGATE_AUDIT": "/tmp/a.jsonl",
                              "SERVERGATE_PM2_STATUS": "1"})
    assert config.host_patterns == ("acme-prod", "acme-pre*")
    assert config.allow_root is True
    assert config.extra_roots == ("/var/www/acme/logs/", "/srv/app/log/")
    assert config.wp_docroots == ("/var/www/acme/",)
    assert config.audit_path == Path("/tmp/a.jsonl")
    assert config.pm2_status is True


def test_defaults_are_closed():
    config = Config.from_env({})
    assert config.host_patterns == () and config.allow_root is False and config.wp_docroots == ()
    assert config.pm2_status is False and Config.from_env({"SERVERGATE_PM2_STATUS": "yes"}).pm2_status is False


@pytest.mark.parametrize("value", ["/", "var/log", "/var/www/../etc", "~/logs", "//"])
def test_unsafe_roots_are_rejected(value):
    with pytest.raises(ConfigError):
        Config.from_env({"SERVERGATE_EXTRA_ROOTS": value})
