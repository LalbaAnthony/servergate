"""The rules of policy.py, without a host: host patterns, readable paths, secrets files, docroots."""
import pytest

from servergate import policy
from servergate.config import Config
from servergate.output import Refused


def test_defaults_allow_no_host():
    assert not policy.host_allowed(Config.from_env({}), "acme-prod")


def test_host_patterns_are_case_sensitive_globs():
    config = Config(host_patterns=("acme-*", "beta-prod"))
    assert policy.host_allowed(config, "acme-prod") and policy.host_allowed(config, "beta-prod")
    assert not policy.host_allowed(config, "ACME-prod") and not policy.host_allowed(config, "beta-prod-2")


def test_path_readable():
    config = Config(extra_roots=("/srv/app/log/",))
    assert policy.path_readable(config, "/var/log/nginx/error.log") and policy.path_readable(config, "/var/log")
    assert policy.path_readable(config, "/srv/app/log/app.log") and policy.path_readable(config, "/etc/php.ini")
    assert not policy.path_readable(config, "/var/logs/x") and not policy.path_readable(config, "/srv/app/logs/x")
    assert not policy.path_readable(config, "/etc/php.ini.bak") and not policy.path_readable(config, "/")


@pytest.mark.parametrize("path, secret", [
    ("/var/www/acme/.env", True), ("/var/www/acme/.env.local", True), ("/var/www/acme/wp-config.php", True),
    ("/var/www/acme/wp-config-sample.php", True), ("/etc/ssl/private/site.key", True), ("/home/x/.ssh/id_ed25519", True),
    ("/etc/shadow", True), ("/root/.my.cnf", True),
    ("/var/log/nginx/error.log", False), ("/etc/php/8.3/fpm/php.ini", False), ("/var/log/environment.log", False),
    ("/etc/nginx/sites-enabled/keys.conf", False),
])
def test_secret_file_names(path, secret):
    assert policy.is_secret_file(path) is secret


def test_check_readable_says_why():
    config = Config()
    policy.check_readable(config, "/var/log/current", "/var/log/app.log")
    with pytest.raises(Refused, match="outside the readable roots"):
        policy.check_readable(config, "/var/log/current", "/etc/passwd")
    with pytest.raises(Refused, match="secrets file"):
        policy.check_readable(config, "/var/log/x", "/var/log/.env")


def test_per_directory_file_only_directly_inside_a_declared_docroot():
    declared = {"/var/www/acme/current/public", "/"}
    policy.check_per_directory_file(declared, "/var/www/acme/current/public", "/var/www/acme/releases/42/public",
                                    ".user.ini", "/var/www/acme/releases/42/public/.user.ini")
    policy.check_per_directory_file(declared, "/", "/", ".htaccess", "/.htaccess")
    with pytest.raises(Refused, match="not a docroot declared"):
        policy.check_per_directory_file(declared, "/etc", "/etc", ".htaccess", "/etc/.htaccess")
    for name, real in ((".user.ini", "/etc/shadow"), (".user.ini", "/var/www/acme/releases/42/public/sub/.user.ini"),
                       (".user.ini", "/var/www/acme/releases/42/public/.htaccess"),
                       (".env", "/var/www/acme/releases/42/public/.env"),
                       ("wp-config.php", "/var/www/acme/releases/42/public/wp-config.php")):
        with pytest.raises(Refused, match="directly inside the docroot"):
            policy.check_per_directory_file(declared, "/var/www/acme/current/public",
                                            "/var/www/acme/releases/42/public", name, real)


def test_check_docroot_needs_a_resolved_configured_docroot():
    config = Config(wp_docroots=("/var/www/acme/",))
    policy.check_docroot(config, "/var/www/current", "/var/www/acme")
    for real in (None, "/var/www", "/var/www/acme/sub", "/var/www/acme2"):
        with pytest.raises(Refused, match="not a WordPress docroot"):
            policy.check_docroot(config, "/var/www/x", real)


DECLARED = "/var/www/acme/shared/logs/acme.error.log"


@pytest.mark.parametrize("real, readable", [
    ("/srv/logs/acme.error.log", True), ("/srv/logs/acme.error.log.1", True), ("/srv/logs/acme.error.log.12.gz", True),
    ("/srv/logs/acme.error.log.gz", True), ("/srv/logs/acme.error.log-20261204", True),
    ("/srv/logs/acme.error.log-2026120412.gz", True),
    ("/srv/logs/acme.error.log.bak", False), ("/srv/logs/acme.error.logx", False), ("/srv/logs/other.log", False),
    ("/srv/logs/sub/acme.error.log", False), ("/srv/acme.error.log", False), ("/etc/passwd", False),
])
def test_a_declared_log_is_its_file_or_a_rotation_in_its_resolved_directory(real, readable):
    """The declared directory /var/www/acme/shared/logs resolves to /srv/logs on the host."""
    assert policy.is_declared_log(DECLARED, "/srv/logs", real) is readable


def test_a_declared_name_without_log_or_a_relative_path_opens_nothing():
    assert not policy.is_declared_log("/etc/passwd", "/etc", "/etc/passwd")
    assert not policy.is_declared_log("/var/www/acme/access", "/var/www/acme", "/var/www/acme/access")
    assert not policy.is_declared_log("logs/error.log", "/etc/nginx/logs", "/etc/nginx/logs/error.log")


def test_check_readable_takes_the_declared_logs():
    config = Config()
    declared = [(DECLARED, "/srv/logs")]
    policy.check_readable(config, DECLARED, "/srv/logs/acme.error.log.1", declared)
    with pytest.raises(Refused, match="not a log file that the web server or PHP configuration declares"):
        policy.check_readable(config, "/srv/logs/other.log", "/srv/logs/other.log", declared)
    with pytest.raises(Refused, match="secrets file"):
        policy.check_readable(config, "/srv/logs/id_rsa.log", "/srv/logs/id_rsa.log",
                              [("/srv/logs/id_rsa.log", "/srv/logs")])
