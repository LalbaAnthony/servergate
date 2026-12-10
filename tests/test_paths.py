"""The path policy of list_dir, read_config_or_log and log_summary: the readable roots, secrets files, and the log
files that the configuration declares outside the roots."""
import shlex

import pytest
from conftest import INCLUDE_MATCHES_TEXT, NODE_CONFIGURATION, NODE_FILES

from servergate.tools.declared import CONFIGURATION, LOG_SOURCES


def test_file_under_a_root_is_read(tools, host):
    host.files["/etc/php/8.3/fpm/php.ini"] = "memory_limit = 256M\n"
    assert tools.read_config_or_log("acme-prod", "/etc/php/8.3/fpm/php.ini") == "memory_limit = 256M\n"
    assert host.calls[-1] == "tail -n 200 -- /etc/php/8.3/fpm/php.ini"


@pytest.mark.parametrize("path", ["/etc/passwd", "/var/www/acme/index.php", "/home/deploy/.bashrc", "/",
                                  "/etc/nginx/../../etc/shadow", "/var/logs/app.log", "/etc/phpfoo/x.ini"])
def test_paths_outside_the_roots_are_refused(tools, host, path, site_configuration):
    """Outside the roots, a read looks for the file among the declared logs, in the configuration: the file itself
    is never read. list_dir does not look."""
    host.scripts[CONFIGURATION.render().text] = (0, site_configuration)
    assert tools.read_config_or_log("acme-prod", path).startswith("REFUSED")
    # printf: ssh.RESOLVE_ALL of the directories where a docroot presumes logs (storage/logs/*.log matches app.log)
    assert set(host.commands()) <= {"readlink", "echo", "printf"}
    host.calls.clear()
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
    assert tools.read_config_or_log("acme-prod", "/var/log/app.log", grep="fatal") == "2:PHP Fatal error: boom\n"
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


# -- log files the configuration declares outside the roots --------------------------------------------------------

SHARED = "/var/www/acme/shared/logs"
# The directories where the docroots of conftest presume a `*.log` (policy.DOCROOT_LOGS: Laravel, Symfony), resolved
# after the logs the configuration declares.
PRESUMED = [f"{project}/{logs}" for project in ("/var/www/acme/current", "/var/www/legacy", "/var/www/remote")
            for logs in ("storage/logs", "var/log")]


def declare_outside(host, site_configuration, line="error_log /var/www/acme/shared/logs/acme.error.log;"):
    """The acme site of conftest, its error log moved out of /var/log."""
    host.scripts[CONFIGURATION.render().text] = (
        0, site_configuration.replace("error_log /var/log/nginx/acme.error.log;", line))


@pytest.mark.parametrize("name", ["acme.error.log", "acme.error.log.1", "acme.error.log.2.gz",
                                  "acme.error.log-20261204"])
def test_a_log_declared_outside_the_roots_is_read_with_its_rotations(tools, host, site_configuration, name):
    declare_outside(host, site_configuration)
    host.files[f"{SHARED}/{name}"] = "PHP Fatal error: boom\n"
    assert tools.read_config_or_log("acme-prod", f"{SHARED}/{name}") == "PHP Fatal error: boom\n"
    assert host.calls[:2] == [f"readlink -f -- {SHARED}/{name}", CONFIGURATION.render().text]
    # then the include line of the configuration (declared.INCLUDE_MATCHES), and ssh.RESOLVE_ALL of the directories
    # that declare a log of that name: the site's, the PHP-FPM pool's, then those where a docroot presumes a *.log
    assert INCLUDE_MATCHES_TEXT.fullmatch(host.calls[2])
    assert shlex.split(host.calls[3])[2].split("\n") == [SHARED, "/var/log/php", *PRESUMED]
    assert host.calls[-1].endswith(f"tail -n 200 -- {SHARED}/{name}") or host.calls[-1].endswith("| tail -n 200")


def test_the_directories_of_the_logs_declared_under_a_name_are_resolved_in_one_connection(tools, host,
                                                                                           site_configuration):
    """Two sites write an error.log, each in its own directory: one connection resolves both directories."""
    host.scripts[CONFIGURATION.render().text] = (0, site_configuration.replace(
        "error_log /var/log/nginx/acme.error.log;", "error_log /var/www/acme/shared/logs/error.log;").replace(
        "/etc/nginx/sites-enabled/legacy:3:", "/etc/nginx/sites-enabled/legacy:3:    error_log "
        "/var/www/legacy/logs/error.log;\n/etc/nginx/sites-enabled/legacy:3:"))
    host.files["/var/www/legacy/logs/error.log"] = "legacy boom\n"
    assert tools.read_config_or_log("acme-prod", "/var/www/legacy/logs/error.log") == "legacy boom\n"
    assert len(host.calls) == 5
    assert host.calls[:2] == ["readlink -f -- /var/www/legacy/logs/error.log", CONFIGURATION.render().text]
    assert INCLUDE_MATCHES_TEXT.fullmatch(host.calls[2])
    assert set(shlex.split(host.calls[3])[2].split("\n")) == {"/var/www/acme/shared/logs", "/var/www/legacy/logs",
                                                              *PRESUMED}
    assert host.calls[4] == "tail -n 200 -- /var/www/legacy/logs/error.log"


def test_a_declared_directory_is_compared_once_resolved(tools, host, site_configuration):
    """The configuration names a symbolic link to a release: the file read is in the release."""
    declare_outside(host, site_configuration)
    host.links[SHARED] = "/var/www/acme/releases/42/logs"
    host.links["/var/www/acme/current/logs/acme.error.log"] = "/var/www/acme/releases/42/logs/acme.error.log"
    host.files["/var/www/acme/releases/42/logs/acme.error.log"] = "line\n"
    assert tools.read_config_or_log("acme-prod", "/var/www/acme/current/logs/acme.error.log") == "line\n"


@pytest.mark.parametrize("path, link", [
    (f"{SHARED}/notes.txt", None),                                # same directory, another name
    (f"{SHARED}/acme.error.log.bak", None),                       # not a rotation
    (f"{SHARED}/old/acme.error.log", None),                       # a sub-directory
    (f"{SHARED}/acme.error.log", "/home/deploy/.bash_history"),   # the declared file leads elsewhere
    (f"{SHARED}/acme.error.log.1", "/etc/shadow"),
])
def test_only_the_declared_file_and_its_rotations_are_read(tools, host, site_configuration, path, link):
    declare_outside(host, site_configuration)
    if link:
        host.links[path] = link
    host.files[link or path] = "secret\n"
    assert tools.read_config_or_log("acme-prod", path).startswith("REFUSED")
    assert tools.log_summary("acme-prod", path, "errors").startswith("REFUSED")
    assert not set(host.commands()) & {"tail", "grep", "gzip", "date"}


def test_a_declared_name_without_log_in_it_is_not_read(tools, host, site_configuration):
    declare_outside(host, site_configuration, line="error_log /var/www/acme/shared/errors;")
    host.files["/var/www/acme/shared/errors"] = "x\n"
    assert tools.read_config_or_log("acme-prod", "/var/www/acme/shared/errors").startswith("REFUSED")


def test_a_secrets_file_is_refused_before_the_configuration_is_read(tools, host, site_configuration):
    declare_outside(host, site_configuration, line="error_log /var/www/acme/shared/logs/id_rsa.log;")
    out = tools.read_config_or_log("acme-prod", f"{SHARED}/id_rsa.log")
    assert out.startswith("REFUSED") and "secrets file" in out and host.commands() == ["readlink"]


def test_a_declared_log_cannot_be_listed(tools, host, site_configuration):
    declare_outside(host, site_configuration)
    assert tools.list_dir("acme-prod", SHARED).startswith("REFUSED")
    assert tools.list_dir("acme-prod", f"{SHARED}/acme.error.log").startswith("REFUSED")


# -- reading modes -----------------------------------------------------------------------------------------------

LOG = "/var/log/nginx/acme.error.log"
LINES = "".join(f"2026/12/05 09:{minute:02d}:00 [error] 812#812: *{minute} line {minute}\n" for minute in range(60))


def test_grep_with_context(tools, host):
    host.files[LOG] = LINES
    tools.read_config_or_log("acme-prod", LOG, grep="line 30", context=2)
    assert host.calls[-1] == f"grep -n -i -F -m 500 -C 2 -e 'line 30' -- {LOG} || echo 'no match'"
    tools.read_config_or_log("acme-prod", LOG, grep="x", context=99)
    assert " -C 20 " in host.calls[-1]


def test_from_line_reads_a_numbered_range(tools, host):
    host.files[LOG] = LINES
    out = tools.read_config_or_log("acme-prod", LOG, from_line=10, tail_lines=3)
    assert host.calls[-1] == f"tail -n +10 -- {LOG} | head -n 3"
    assert out.splitlines() == ["10:2026/12/05 09:09:00 [error] 812#812: *9 line 9",
                                "11:2026/12/05 09:10:00 [error] 812#812: *10 line 10",
                                "12:2026/12/05 09:11:00 [error] 812#812: *11 line 11"]
    assert tools.read_config_or_log("acme-prod", LOG, from_line=10, tail_lines=50, grep="line 13").splitlines() == [
        "14:2026/12/05 09:13:00 [error] 812#812: *13 line 13"]
    assert tools.read_config_or_log("acme-prod", LOG, from_line=500).startswith("NOT FOUND")


@pytest.mark.parametrize("asked, sent", [(1, 1), (10**9, 10**9), (10**9 + 1, 10**9), (10**40, 10**9)])
def test_from_line_is_bounded(tools, host, asked, sent):
    host.files[LOG] = LINES
    assert tools.read_config_or_log("acme-prod", LOG, from_line=asked, tail_lines=1).startswith(
        "1:" if sent == 1 else f"NOT FOUND: {LOG} has fewer than {sent} lines")
    assert host.calls[-1] == f"tail -n +{sent} -- {LOG} | head -n 1"


def test_from_line_tells_a_line_that_starts_with_exit_from_a_failure(tools, host):
    host.files[LOG] = "starting\nexit 0 from worker 3\nnext line\n"
    assert tools.read_config_or_log("acme-prod", LOG, from_line=2, tail_lines=2) == (
        "2:exit 0 from worker 3\n3:next line\n")
    host.scripts[f"tail -n +2 -- {LOG} | head -n 2"] = (255, "ssh: connect to host 203.0.113.10 port 22: timed out")
    assert tools.read_config_or_log("acme-prod", LOG, from_line=2, tail_lines=2) == (
        "exit 255\nssh: connect to host 203.0.113.10 port 22: timed out")


def test_since_minutes_keeps_the_lines_of_the_window(tools, host):
    """The fake server clock reads 10:00 +0100: the last 15 minutes start at 09:45."""
    host.files[LOG] = LINES + "stack line without a time\n"
    out = tools.read_config_or_log("acme-prod", LOG, since_minutes=15)
    assert host.calls[-1] == f"date '+%s %z'; tail -n 20000 -- {LOG}"
    lines = out.splitlines()
    assert lines[0].startswith(f"{LOG}: lines written since 2026-12-05 09:45:00, the last 15 minutes")
    assert lines[lines.index("") + 1].endswith("line 45") and lines[-1] == "stack line without a time"
    assert len(lines[lines.index("") + 1:]) == 16
    newest = tools.read_config_or_log("acme-prod", LOG, since_minutes=15, tail_lines=2, grep="line 5")
    assert newest.splitlines()[-2:] == ["2026/12/05 09:58:00 [error] 812#812: *58 line 58",
                                        "2026/12/05 09:59:00 [error] 812#812: *59 line 59"]
    assert "the newest 2 of 10 lines" in newest


def test_since_minutes_on_a_file_without_times(tools, host):
    host.files["/var/log/app.log"] = "started\nstopped\n"
    assert tools.read_config_or_log("acme-prod", "/var/log/app.log", since_minutes=5).startswith("NOT FOUND")


def test_a_gzip_file_is_decompressed_on_the_host(tools, host):
    host.files[f"{LOG}.2.gz"] = LINES
    assert tools.read_config_or_log("acme-prod", f"{LOG}.2.gz", tail_lines=1).endswith("line 59\n")
    assert host.calls[-1] == f"gzip -t -- {LOG}.2.gz || exit 1; gzip -dc -- {LOG}.2.gz | tail -n 1"
    tools.read_config_or_log("acme-prod", f"{LOG}.2.gz", grep="line 7")
    assert host.calls[-1] == (f"gzip -t -- {LOG}.2.gz || exit 1; gzip -dc -- {LOG}.2.gz | "
                              "grep -n -i -F -m 500 -e 'line 7' || echo 'no match'")
    assert tools.read_config_or_log("acme-prod", "/var/log/not-gzip.gz").startswith("exit 1\ngzip:")


@pytest.mark.parametrize("arguments", [
    {"grep": "x'; touch /tmp/pwn; '", "context": 3}, {"grep": "$(touch /tmp/pwn)", "from_line": 4},
    {"grep": "`touch /tmp/pwn`", "since_minutes": 5},
])
def test_reading_modes_never_run_their_arguments(tools, host, arguments):
    host.files[LOG] = LINES
    tools.read_config_or_log("acme-prod", LOG, **arguments)
    assert host.commands()[0] == "readlink" and len(host.calls) == 2
    assert "touch" not in shlex.split(host.calls[-1])   # quoted into one word, or never sent


# -- logs that the Node.js applications declare --------------------------------------------------------------------

PM2_HOME = "/home/deploy/.pm2"


def declare_pm2(host):
    """No web log of the names below: the log sources of the Node.js applications are read, then the PM2 dump."""
    host.scripts[CONFIGURATION.render().text] = (0, NODE_CONFIGURATION)
    host.scripts[LOG_SOURCES.render().text] = (0, f"@@ units\n@@ pm2\nhome {PM2_HOME}\n")
    host.files[f"{PM2_HOME}/dump.pm2"] = NODE_FILES[f"{PM2_HOME}/dump.pm2"]


@pytest.mark.parametrize("path", [f"{PM2_HOME}/logs/acme-web-out.log", f"{PM2_HOME}/logs/acme-web-error.log.1",
                                  f"{PM2_HOME}/logs/acme-web-out__2026-12-04_00-00-00.log", f"{PM2_HOME}/pm2.log"])
def test_a_log_that_a_pm2_dump_declares_is_read(tools, host, path):
    declare_pm2(host)
    host.files[path] = "Error: boom\n"
    assert tools.read_config_or_log("acme-prod", path) == "Error: boom\n"
    assert host.calls[:3] == [f"readlink -f -- {path}", CONFIGURATION.render().text, LOG_SOURCES.render().text]
    assert host.calls[-1] == f"tail -n 200 -- {path}"


@pytest.mark.parametrize("path", [f"{PM2_HOME}/dump.pm2", f"{PM2_HOME}/logs/other-out.log",
                                  f"{PM2_HOME}/module_conf.json", "/home/deploy/.bash_history"])
def test_nothing_else_of_a_pm2_home_is_read(tools, host, path):
    declare_pm2(host)
    host.files[path] = "secret\n"
    assert tools.read_config_or_log("acme-prod", path).startswith("REFUSED")
    assert not set(host.commands()) & {"tail", "grep", "gzip", "date"}


def test_a_path_outside_the_roots_is_refused_when_nothing_that_declares_logs_can_be_read(tools, host):
    failure = (255, "ssh: connect to host 203.0.113.10 port 22: timed out")
    host.failing[CONFIGURATION.render().text] = host.failing[LOG_SOURCES.render().text] = failure
    assert tools.read_config_or_log("acme-prod", "/srv/acme/logs/app.log").startswith("REFUSED")
    assert host.calls == ["readlink -f -- /srv/acme/logs/app.log", CONFIGURATION.render().text,
                          LOG_SOURCES.render().text]


def test_the_node_log_sources_are_read_only_when_the_web_configuration_declares_no_log_of_that_name(
        tools, host, site_configuration):
    host.scripts[CONFIGURATION.render().text] = (0, site_configuration.replace(
        "error_log /var/log/nginx/acme.error.log;", "error_log /var/www/acme/shared/logs/acme.error.log;"))
    host.files["/var/www/acme/shared/logs/acme.error.log"] = "x\n"
    tools.read_config_or_log("acme-prod", "/var/www/acme/shared/logs/acme.error.log")
    assert LOG_SOURCES.render().text not in host.calls
