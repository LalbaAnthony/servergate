"""The path policy of list_dir and read_config_or_log."""
import pytest


def test_file_under_a_root_is_read(tools, host):
    host.files["/etc/php/8.3/fpm/php.ini"] = "memory_limit = 256M\n"
    assert tools.read_config_or_log("acme-prod", "/etc/php/8.3/fpm/php.ini") == "memory_limit = 256M\n"
    assert host.calls[-1] == "tail -n 200 -- /etc/php/8.3/fpm/php.ini"


@pytest.mark.parametrize("path", ["/etc/passwd", "/var/www/acme/index.php", "/home/deploy/.bashrc", "/",
                                  "/etc/nginx/../../etc/shadow", "/var/logs/app.log", "/etc/phpfoo/x.ini"])
def test_paths_outside_the_roots_are_refused(tools, host, path):
    assert tools.read_config_or_log("acme-prod", path).startswith("REFUSED")
    assert tools.list_dir("acme-prod", path).startswith("REFUSED")
    assert set(host.commands()) == {"readlink"}


def test_symlink_is_resolved_before_the_check(tools, host):
    host.links["/var/log/innocent.log"] = "/var/www/acme/wp-config.php"
    assert tools.read_config_or_log("acme-prod", "/var/log/innocent.log").startswith("REFUSED")
    assert set(host.commands()) == {"readlink"}


def test_the_resolved_path_is_the_one_that_is_read(tools, host):
    host.links["/var/log/current"] = "/var/log/app/2026-12-05.log"
    host.files["/var/log/app/2026-12-05.log"] = "line\n"
    assert tools.read_config_or_log("acme-prod", "/var/log/current") == "line\n"
    assert host.calls[-1] == "tail -n 200 -- /var/log/app/2026-12-05.log"


@pytest.mark.parametrize("path", ["/etc/nginx/ssl/server.key", "/etc/apache2/.htpasswd", "/var/log/id_rsa",
                                  "/etc/nginx/certs/site.pem", "/var/log/backup/.env", "/var/log/wp-config.php",
                                  "/var/log/.env.production", "/etc/php/8.3/auth.json"])
def test_secrets_files_are_refused_by_name_even_under_a_root(tools, host, path):
    out = tools.read_config_or_log("acme-prod", path)
    assert out.startswith("REFUSED") and "secrets file" in out
    assert set(host.commands()) == {"readlink"}


def test_extra_root_is_readable_but_its_secrets_are_not(make_tools, host):
    tools = make_tools(extra_roots=("/var/www/acme/logs/",))
    host.files["/var/www/acme/logs/app.log"] = "started\n"
    assert tools.read_config_or_log("acme-prod", "/var/www/acme/logs/app.log") == "started\n"
    assert tools.read_config_or_log("acme-prod", "/var/www/acme/logs/.env").startswith("REFUSED")
    assert tools.read_config_or_log("acme-prod", "/var/www/acme/wp-config.php").startswith("REFUSED")


def test_single_files_outside_the_roots_that_are_allowed(tools, host):
    host.files["/etc/php.ini"] = "memory_limit = 128M\n"
    assert tools.read_config_or_log("acme-prod", "/etc/php.ini") == "memory_limit = 128M\n"


def test_a_root_itself_can_be_listed(tools, host):
    assert "error.log" in tools.list_dir("acme-prod", "/var/log")
    assert host.calls[-1] == "ls -la -- /var/log"


def test_unresolvable_path_is_reported_as_not_found(tools, host):
    host.missing.add("/var/log/nope/app.log")
    assert tools.read_config_or_log("acme-prod", "/var/log/nope/app.log").startswith("NOT FOUND")
    assert set(host.commands()) == {"readlink"}


def test_shell_syntax_in_a_path_is_quoted_never_executed(tools, host):
    hostile = "/var/log/a.log; touch /tmp/pwn"
    host.missing.add(hostile)
    tools.read_config_or_log("acme-prod", hostile)
    assert host.calls == ["readlink -f -- '/var/log/a.log; touch /tmp/pwn'"]


def test_grep_is_a_quoted_fixed_string(tools, host):
    host.files["/var/log/app.log"] = "ok\nPHP Fatal error: boom\n"
    assert tools.read_config_or_log("acme-prod", "/var/log/app.log", grep="fatal") == "2:PHP Fatal error: boom"
    tools.read_config_or_log("acme-prod", "/var/log/app.log", grep="x'; touch /tmp/pwn; '")
    assert host.calls[-1] == ("grep -n -i -F -m 500 -e 'x'\"'\"'; touch /tmp/pwn; '\"'\"'' -- /var/log/app.log"
                              " || echo 'no match'")
    tools.read_config_or_log("acme-prod", "/var/log/app.log", grep="-f /etc/shadow")
    assert "-e '-f /etc/shadow' --" in host.calls[-1]


@pytest.mark.parametrize("asked, sent", [(0, 1), (-5, 1), (50, 50), (99999, 2000)])
def test_tail_lines_is_bounded(tools, host, asked, sent):
    host.files["/var/log/app.log"] = "x\n"
    tools.read_config_or_log("acme-prod", "/var/log/app.log", tail_lines=asked)
    assert host.calls[-1] == f"tail -n {sent} -- /var/log/app.log"
