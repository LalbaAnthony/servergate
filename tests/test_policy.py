"""The rules of policy.py, without a host: host patterns, readable paths, secrets files, docroots."""
import fnmatch
import typing

import pytest

from servergate import policy
from servergate.config import Config
from servergate.output import NotFound, Refused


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


@pytest.mark.parametrize("real, readable", [
    ("/var/www/vhosts/system/acme.example/conf/nginx.conf", True),
    ("/var/www/vhosts/system/acme.example/conf/vhost_nginx.conf", True),
    ("/var/www/vhosts/system/acme.example/etc/php.ini", True),
    ("/var/www/vhosts/system/acme.example/conf", True),
    ("/opt/plesk/php/8.3/etc/php.ini", True), ("/opt/plesk/php/8.3/etc/php-fpm.d/acme.example.conf", True),
    ("/opt/cpanel/ea-php82/root/etc/php.ini", True), ("/opt/cpanel/ea-php82/root/etc/php.d/10-opcache.ini", True),
    ("/opt/cpanel/ea-php/root/etc/php.ini", True),
    # the vhost directories themselves, and what a `*` must not reach
    ("/var/www/vhosts/acme.example/httpdocs/index.php", False), ("/var/www/vhosts/system/acme.example/logs/x", False),
    ("/var/www/vhosts/system/conf/x", False), ("/var/www/vhosts/system/../conf/x", False),
    ("/var/www/vhosts/system/./conf/x", False), ("/var/www/vhosts/system/a/b/conf/x", False),
    ("/var/www/vhosts/system/acme.example/confx/x", False), ("/opt/plesk/php/8.3/bin/php", False),
    ("/opt/cpanel/ea-php82/root/usr/bin/php", False), ("/opt/cpanel/ea-ruby27/root/etc/x", False),
])
def test_the_panel_roots_are_conf_and_etc_directories_only(real, readable):
    assert policy.path_readable(Config(), real) is readable


def test_a_root_with_a_star_matches_one_component_per_star():
    assert policy.under_root("/opt/cpanel/ea-php82/root/etc", "/opt/cpanel/ea-php*/root/etc/")
    assert not policy.under_root("/opt/cpanel/ea-php8/2/root/etc/x", "/opt/cpanel/ea-php*/root/etc/")
    assert policy.under_root("/var/log/x", "/var/log/") and not policy.under_root("/var/logs", "/var/log/")
    assert policy.under_root("/srv/a.b+c/x", "/srv/a.b+c/") and not policy.under_root("/srv/aXb/x", "/srv/a.b/x/")


def test_an_included_file_is_read_only_under_a_root_and_never_a_secrets_file():
    config = Config()
    policy.check_included_file(config, "/etc/nginx/snippets/a.conf", "/etc/nginx/snippets/a.conf")
    policy.check_included_file(config, "/etc/nginx/conf.d/zz010_psa_nginx.conf",
                               "/var/www/vhosts/system/acme.example/conf/nginx.conf")
    with pytest.raises(Refused, match=r"^REFUSED: /etc/nginx/x.conf resolves to /home/deploy/x.conf, which is outside the "
                                      r"readable roots$"):
        policy.check_included_file(config, "/etc/nginx/x.conf", "/home/deploy/x.conf")
    with pytest.raises(Refused, match=r"^REFUSED: /home/deploy/x.conf is outside the readable roots$"):
        policy.check_included_file(config, "/home/deploy/x.conf", "/home/deploy/x.conf")
    with pytest.raises(Refused, match="secrets file"):
        policy.check_included_file(config, "/etc/nginx/ssl.conf", "/etc/nginx/ssl/site.key")


@pytest.mark.parametrize("path, secret", [
    ("/var/www/acme/.env", True), ("/var/www/acme/.env.local", True), ("/var/www/acme/wp-config.php", True),
    ("/var/www/acme/wp-config-sample.php", True), ("/etc/ssl/private/site.key", True), ("/home/x/.ssh/id_ed25519", True),
    ("/etc/shadow", True), ("/root/.my.cnf", True), ("/srv/acme-api/.npmrc", True), ("/srv/acme-api/.yarnrc.yml", True),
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
    policy.check_declared_file("docroot", declared, "/var/www/acme/current/public", "/var/www/acme/releases/42/public",
                               ".user.ini", "/var/www/acme/releases/42/public/.user.ini")
    policy.check_declared_file("docroot", declared, "/", "/", ".htaccess", "/.htaccess")
    with pytest.raises(Refused, match="not a docroot declared"):
        policy.check_declared_file("docroot", declared, "/etc", "/etc", ".htaccess", "/etc/.htaccess")
    for name, real in ((".user.ini", "/etc/shadow"), (".user.ini", "/var/www/acme/releases/42/public/sub/.user.ini"),
                       (".user.ini", "/var/www/acme/releases/42/public/.htaccess"),
                       (".env", "/var/www/acme/releases/42/public/.env"),
                       ("wp-config.php", "/var/www/acme/releases/42/public/wp-config.php")):
        with pytest.raises(Refused, match="directly inside the docroot"):
            policy.check_declared_file("docroot", declared, "/var/www/acme/current/public",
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
    with pytest.raises(Refused, match="not a log file that the web server or PHP configuration, a systemd unit of a "
                                      "Node.js application or a PM2 dump declares"):
        policy.check_readable(config, "/srv/logs/other.log", "/srv/logs/other.log", declared)
    with pytest.raises(Refused, match="secrets file"):
        policy.check_readable(config, "/srv/logs/id_rsa.log", "/srv/logs/id_rsa.log",
                              [("/srv/logs/id_rsa.log", "/srv/logs")])


@pytest.mark.parametrize("name, readable", [
    ("acme-web-out.log", True), ("acme-web-out__2026-12-05_00-00-00.log", True),
    ("acme-web-out__2026-12-05_00-00-00.log.gz", True), ("acme-web-out__2026-12-05.log", False),
    ("acme-web-out__2026-12-05_00-00-00.log.bak", False), ("other-out__2026-12-05_00-00-00.log", False),
])
def test_pm2_logrotate_rotations_are_rotations(name, readable):
    assert policy.is_rotation("acme-web-out.log", name) is readable
    assert not policy.is_rotation("acme-web-out", "acme-web-out__2026-12-05_00-00-00.log")


def test_an_application_file_only_at_its_place_inside_a_declared_root():
    declared = {"/srv/acme-api"}
    policy.check_declared_file("app", declared, "/srv/acme-api", "/srv/releases/7", "package.json",
                               "/srv/releases/7/package.json")
    policy.check_declared_file("app", declared, "/srv/acme-api", "/srv/acme-api", ".nvmrc", "/srv/acme-api/.nvmrc")
    with pytest.raises(Refused, match="not an application root declared"):
        policy.check_declared_file("app", declared, "/etc", "/etc", "package.json", "/etc/package.json")
    for name, real in (("package.json", "/etc/shadow"), ("package.json", "/srv/acme-api/sub/package.json"),
                       ("server.js", "/srv/acme-api/server.js"), (".env", "/srv/acme-api/.env"),
                       ("package.json", "/srv/acme-api/.nvmrc")):
        with pytest.raises(Refused, match="at their place under the application root"):
            policy.check_declared_file("app", declared, "/srv/acme-api", "/srv/acme-api", name, real)


def test_a_pm2_file_only_directly_inside_a_declared_pm2_home():
    declared = {"/home/deploy/.pm2"}
    policy.check_declared_file("pm2", declared, "/home/deploy/.pm2", "/home/deploy/.pm2", "dump.pm2",
                               "/home/deploy/.pm2/dump.pm2")
    with pytest.raises(Refused, match="not a PM2 home declared"):
        policy.check_declared_file("pm2", declared, "/root/.pm2", "/root/.pm2", "dump.pm2", "/root/.pm2/dump.pm2")
    for name, real in (("dump.pm2", "/root/.pm2/dump.pm2"), ("module_conf.json", "/home/deploy/.pm2/module_conf.json"),
                       ("dump.pm2.bak", "/home/deploy/.pm2/dump.pm2.bak")):
        with pytest.raises(Refused, match="directly inside the PM2 home"):
            policy.check_declared_file("pm2", declared, "/home/deploy/.pm2", "/home/deploy/.pm2", name, real)


@pytest.mark.parametrize("kind, directory, name, real, message", [
    ("app", "/etc", "package.json", "/etc/package.json", "'/etc' is not an application root declared on this host"),
    ("app", "/srv/acme-api", "server.js", "/srv/acme-api/server.js",
     "'server.js' of '/srv/acme-api' resolves to '/srv/acme-api/server.js': only package.json, .nvmrc, .node-version "
     "and the lockfiles of npm, yarn and pnpm at their place under the application root are read"),
    ("pm2", "/root/.pm2", "dump.pm2", "/root/.pm2/dump.pm2", "'/root/.pm2' is not a PM2 home declared on this host"),
    ("pm2", "/srv/acme-api", "dump.pm2.bak", "/srv/acme-api/dump.pm2.bak",
     "'dump.pm2.bak' of '/srv/acme-api' resolves to '/srv/acme-api/dump.pm2.bak': only dump.pm2 directly inside the "
     "PM2 home are read"),
    ("docroot", "/etc", ".htaccess", "/etc/.htaccess",
     "'/etc' is not a docroot declared by the web server configuration"),
    ("docroot", "/srv/acme-api", ".env", "/srv/acme-api/.env",
     "'.env' of '/srv/acme-api' resolves to '/srv/acme-api/.env': only .user.ini, .htaccess directly inside the "
     "docroot are read"),
])
def test_declared_file_refusals_keep_their_words(kind, directory, name, real, message):
    with pytest.raises(Refused) as refusal:
        policy.check_declared_file(kind, {"/srv/acme-api"}, directory, directory, name, real)
    assert refusal.value.args[0] == message


def test_every_declared_kind_has_its_rule():
    assert set(policy.DECLARED_DIRECTORIES) == set(typing.get_args(policy.DeclaredKind))


@pytest.mark.parametrize("unit, template", [
    ("acme-api.service", "acme-api.service"), ("acme-jobs@nightly.service", "acme-jobs@.service"),
    ("acme-jobs@.service", "acme-jobs@.service"), ("app@a@b.service", "app@a@.service"),
])
def test_unit_template(unit, template):
    assert policy.unit_template(unit) == template


def test_the_journal_of_a_node_unit_only():
    units = {"acme-api.service", "acme-jobs@.service"}
    policy.check_journal_unit(units, "acme-api.service")
    policy.check_journal_unit(units, "acme-jobs@nightly.service")
    for unit in ("sshd.service", "acme-api", "acme-api.socket", "other@nightly.service"):
        with pytest.raises(Refused, match="starts Node.js|not a systemd service name"):
            policy.check_journal_unit(units, unit)
    for unit in ("--vacuum-size=1", "-acme-api.service", "acme-api.service\n", "acme api.service", "../x.service",
                 "acme-api.service;id", "*.service", ""):
        with pytest.raises(Refused, match="not a systemd service name"):
            policy.check_journal_unit(units, unit)


SERVICES = {"php8.3-fpm.service": "php8.3-fpm.service", "nginx.service": "nginx.service",
            "mysql.service": "mariadb.service", "mariadb.service": "mariadb.service",
            "redis.service": "redis-server.service", "redis-server.service": "redis-server.service",
            "apache2@.service": "apache2@.service", "mysql@.service": "mariadb@.service",
            "memcached.service": "/dev/null", "cron.service": "acme-cron.service",
            "postfix@.service": "postfix.service"}


@pytest.mark.parametrize("unit, read", [
    ("php8.3-fpm.service", "php8.3-fpm.service"), ("nginx.service", "nginx.service"),
    ("mysql.service", "mariadb.service"), ("redis.service", "redis-server.service"),
    ("apache2@acme.service", "apache2@acme.service"), ("mysql@replica.service", "mariadb@replica.service"),
    ("acme-api.service", "acme-api.service"),
])
def test_the_journal_of_a_service_behind_the_websites_follows_its_alias(unit, read):
    assert policy.check_journal_unit({"acme-api.service"}, unit, SERVICES) == read


def test_the_journal_of_a_service_must_be_on_the_list_and_on_the_host():
    with pytest.raises(Refused, match=r"'sshd\.service' is neither .* nor a service behind the websites \(PHP-FPM, "
                                      r"nginx, .*\) on this host; the units whose journal is readable here: "
                                      r"acme-api\.service, apache2@\.service, cron\.service"):
        policy.check_journal_unit({"acme-api.service"}, "sshd.service", SERVICES)
    with pytest.raises(Refused, match="nor a service behind the websites"):
        policy.check_journal_unit(set(), "httpd.service", SERVICES)   # on the list, not on this host
    with pytest.raises(NotFound, match=r"'memcached\.service' is masked on this host .*: it never runs"):
        policy.check_journal_unit(set(), "memcached.service", SERVICES)
    with pytest.raises(Refused, match=r"'cron\.service' is an alias of 'acme-cron\.service', which is not a service "
                                      r"behind the websites"):
        policy.check_journal_unit(set(), "cron.service", SERVICES)
    with pytest.raises(Refused, match=r"'postfix@\.service' is an alias of 'postfix\.service', which is not a "
                                      r"template: 'postfix@main\.service' has no journal"):
        policy.check_journal_unit(set(), "postfix@main.service", SERVICES)
    assert "memcached.service" not in str(pytest.raises(Refused, policy.check_journal_unit, set(), "x.service",
                                                        SERVICES).value)


@pytest.mark.parametrize("unit", ["php8.3-fpm.service", "plesk-php83-fpm.service", "ea-php82-php-fpm.service",
                                  "apache2@site.service", "httpd.service", "mariadb@a.service", "mysqld.service",
                                  "redis-server@6380.service", "varnishncsa.service", "supervisord.service",
                                  "crond.service"])
def test_the_services_behind_the_websites(unit):
    assert policy.site_service(unit)


@pytest.mark.parametrize("unit", ["sshd.service", "php8.3-fpm.socket", "docker.service", "systemd-journald.service",
                                  "phpmyadmin.service", "nginx-debug.service"])
def test_other_services_are_not_behind_the_websites(unit):
    assert not policy.site_service(unit)


def test_a_template_is_refused_with_the_form_of_its_instances():
    with pytest.raises(Refused, match=r"is a template, which logs nothing itself: name one of its instances, "
                                      r"acme-jobs@<instance>\.service"):
        policy.check_journal_unit({"acme-jobs@.service"}, "acme-jobs@.service")


# -- the code deployed in a docroot ----------------------------------------------------------------------------------

@pytest.mark.parametrize("name", [
    ".env", ".ENV.local", "wp-config.php", "WP-Config-sample.php", ".htpasswd", ".my.cnf", ".pgpass", ".netrc",
    "auth.json", ".npmrc", ".yarnrc", ".yarnrc.yml", "id_rsa", "id_ed25519.pub", "site.pem", "server.KEY",
    "cert.p12", "cert.pfx", "vault.kdbx", "shadow", "gshadow-",
    "environment.php", "wp-config", "auth.json.bak", "keys.conf", "shadows", "readme.md", "id_rs",
])
def test_the_secret_globs_name_the_secrets_files(name):
    """The walk of drift skips secrets files on the host with SECRET_GLOBS, case-insensitive: the same names as
    SECRET_FILE."""
    by_glob = any(fnmatch.fnmatchcase(name.lower(), glob.lower()) for glob in policy.SECRET_GLOBS)
    assert by_glob is policy.is_secret_file(f"/srv/app/{name}"), name


@pytest.mark.parametrize("docroot, project", [
    ("/var/www/acme/current/public", "/var/www/acme/current"), ("/var/www/acme/current/public/", "/var/www/acme/current"),
    ("/var/www/legacy", "/var/www/legacy"), ("/var/www/publicity", "/var/www/publicity"), ("/public", "/"),
])
def test_the_project_of_a_docroot_is_the_parent_of_public(docroot, project):
    assert policy.project_directory(docroot) == project


def test_the_logs_an_application_writes_next_to_a_docroot():
    assert policy.docroot_logs("/var/www/acme/current/public/") == [
        ("/var/www/acme/current/public/wp-content/debug.log", "WordPress debug.log"),
        ("/var/www/acme/current/public/app/debug.log", "WordPress debug.log (Bedrock layout)"),
        ("/var/www/acme/current/public/wp/wp-content/debug.log", "WordPress debug.log (WordPress in wp/)"),
        ("/var/www/acme/current/storage/logs/*.log", "Laravel log"),
        ("/var/www/acme/current/var/log/*.log", "Symfony log"),
    ]


@pytest.mark.parametrize("real, readable", [
    ("/srv/logs/laravel.log", True), ("/srv/logs/laravel-2026-12-05.log", True), ("/srv/logs/laravel.log.1", True),
    ("/srv/logs/worker.log.2.gz", True), ("/srv/logs/.log", True),
    ("/srv/logs/laravel.txt", False), ("/srv/logs/sub/laravel.log", False), ("/srv/laravel.log", False),
    ("/srv/logs/laravel.log.bak", False),
])
def test_a_log_presumed_with_a_wildcard_is_any_log_of_its_directory(real, readable):
    """storage/logs/*.log resolves to /srv/logs: a `*` stands for any part of a name, never for a `/`."""
    assert policy.is_declared_log("/var/www/acme/storage/logs/*.log", "/srv/logs", real) is readable


def test_a_name_pattern_is_literal_but_for_its_wildcard():
    assert policy.is_rotation("acme.error.log", "acme.error.log") and not policy.is_rotation("acme.error.log", "acmeXerror.log")
    assert policy.is_rotation("*.log", "x.log") and not policy.is_rotation("*.log", "x.logs")


def test_wordpress_files_only_at_their_place_in_a_declared_docroot():
    declared = {"/var/www/acme/current/public"}
    real = "/var/www/acme/releases/42/public"
    for name in ("wp-includes/version.php", "wp/wp-includes/version.php", "wp-content/plugins/hello.php",
                 "wp-content/plugins/akismet/akismet.php", "app/mu-plugins/loader.php",
                 "wp/wp-content/themes/acme/style.css", "app/object-cache.php", "wp-content/db.php"):
        policy.check_declared_file("wordpress", declared, "/var/www/acme/current/public", real, name, f"{real}/{name}")
    with pytest.raises(Refused, match="not a docroot declared"):
        policy.check_declared_file("wordpress", declared, "/var/www", "/var/www", "wp-content/db.php",
                                   "/var/www/wp-content/db.php")
    for name, resolved in (
            ("wp-content/plugins/akismet/akismet.php", "/opt/plugins/akismet/akismet.php"),   # leads elsewhere
            ("wp-content/plugins/a/b/c.php", f"{real}/wp-content/plugins/a/b/c.php"),          # too deep
            ("wp-content/plugins/../../wp-config.php", f"{real}/wp-config.php"),
            ("wp-content/plugins/wp-config-backup.php", f"{real}/wp-content/plugins/wp-config-backup.php"),
            ("wp-content/uploads/shell.php", f"{real}/wp-content/uploads/shell.php"),
            ("wp-content/themes/acme/functions.php", f"{real}/wp-content/themes/acme/functions.php")):
        with pytest.raises(Refused, match="only the version.php of WordPress, the headers of its plugins, themes and "
                                          "drop-ins at their place under the docroot are read"):
            policy.check_declared_file("wordpress", declared, "/var/www/acme/current/public", real, name, resolved)


def test_an_uploads_directory_may_lead_to_the_uploads_a_release_shares():
    declared = {"/var/www/acme/current/public"}
    real = "/var/www/acme/releases/42/public"
    policy.check_declared_file("uploads", declared, "/var/www/acme/current/public", real, "wp-content/uploads",
                               f"{real}/wp-content/uploads")
    policy.check_declared_file("uploads", declared, "/var/www/acme/current/public", real, "app/uploads",
                               "/var/www/acme/shared/uploads")
    for name, resolved in (("wp-content/uploads", "/etc"), ("wp-content/uploads", "/"),
                           ("wp-content/plugins", f"{real}/wp-content/plugins"), ("uploads", f"{real}/uploads")):
        with pytest.raises(Refused, match="the docroot, or a directory named uploads that they lead to"):
            policy.check_declared_file("uploads", declared, "/var/www/acme/current/public", real, name, resolved)


def test_composer_files_only_in_a_declared_directory_and_never_auth_json():
    declared = {"/var/www/acme/current"}
    policy.check_declared_file("composer", declared, "/var/www/acme/current", "/srv/42", "composer.lock",
                               "/srv/42/composer.lock")
    policy.check_declared_file("composer", declared, "/var/www/acme/current", "/srv/42",
                               "vendor/composer/installed.json", "/srv/42/vendor/composer/installed.json")
    for name, resolved in (("auth.json", "/srv/42/auth.json"), ("composer.json", "/srv/42/composer.json"),
                           ("composer.lock", "/home/deploy/.composer/auth.json")):
        with pytest.raises(Refused, match="only composer.lock, vendor/composer/installed.json at their place under "
                                          "that directory are read"):
            policy.check_declared_file("composer", declared, "/var/www/acme/current", "/srv/42", name, resolved)


def test_node_lockfiles_at_their_place_in_an_application_root():
    for name in policy.NODE_LOCKFILES:
        policy.check_declared_file("app", {"/srv/acme-api"}, "/srv/acme-api", "/srv/acme-api", name,
                                   f"/srv/acme-api/{name}")
    for name in (".npmrc", ".yarnrc.yml", "node_modules/express/package.json", "node_modules/.package-lock.json.bak"):
        with pytest.raises(Refused, match="at their place under the application root"):
            policy.check_declared_file("app", {"/srv/acme-api"}, "/srv/acme-api", "/srv/acme-api", name,
                                       f"/srv/acme-api/{name}")


# -- the directories drift compares ----------------------------------------------------------------------------------

def test_drift_compares_a_declared_root_only():
    declared = {"/var/www/acme/current/public", "/var/www/acme/current", "/srv/acme-api"}
    for root in ("/var/www/acme/current/public", "/var/www/acme/current/public/", "/var/www/acme/current",
                 "/srv/acme-api", "/srv/acme-api/./"):
        policy.check_drift_root(declared, root)
    for root in ("/", "/etc", "/var/www", "/var/www/acme/current/public/wp-content", "/srv/acme-api/../..",
                 "srv/acme-api", "", "-rf"):
        with pytest.raises(Refused, match="is not a docroot, the project directory of a public docroot or an "
                                          "application root declared on this host"):
            policy.check_drift_root(declared, root)
    policy.check_drift_real("/srv/acme-api", "/srv/releases/7")
    with pytest.raises(Refused, match="resolves to /: the whole file system is never walked"):
        policy.check_drift_real("/srv/acme-api", "/")


def test_drift_reads_a_directory_of_the_repository_only(tmp_path):
    repository = tmp_path / "repo"
    (repository / "web" / "app").mkdir(parents=True)
    (repository / "README.md").write_text("x")
    with pytest.raises(Refused, match="does not run in a repository: no .mcp.json"):
        policy.check_repository_path(repository, ".")
    (repository / ".mcp.json").write_text("{}")
    assert policy.check_repository_path(repository, ".") == repository.resolve()
    assert policy.check_repository_path(repository, "web/app") == (repository / "web" / "app").resolve()
    assert policy.check_repository_path(repository, "web/../web/app/") == (repository / "web" / "app").resolve()
    for path in ("/etc", "\\Windows", "C:\\Windows", "C:Windows", "//server/share", ""):
        with pytest.raises(Refused, match="must be a directory relative to the repository"):
            policy.check_repository_path(repository, path)
    for path in ("..", "../repo2", "web/../../.."):
        with pytest.raises(Refused, match="leads out of the repository"):
            policy.check_repository_path(repository, path)
    with pytest.raises(NotFound, match="is not a directory of the repository"):
        policy.check_repository_path(repository, "README.md")
    with pytest.raises(NotFound):
        policy.check_repository_path(repository, "absent")
