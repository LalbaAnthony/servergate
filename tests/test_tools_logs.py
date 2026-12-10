"""tools/logs.py: logs and log_summary."""
import shlex

import pytest
from conftest import (FAILED_REPLY, FAILURE, INCLUDE_MATCHES_TEXT, NODE_CONFIGURATION, NODE_FILES, SERVER_CLOCK,
                      section)

from servergate import policy
from servergate.tools.declared import CONFIGURATION, LOG_SOURCES
from servergate.tools.logs import LOG_FILES


NOW = int(SERVER_CLOCK.split()[0])


DECLARED = ["/var/log/nginx/acme.access.log", "/var/log/nginx/acme.error.log", "/var/log/php/acme.error.log",
            "/var/log/php8.3-fpm.log"]


def presumed(*docroots: str) -> list[str]:
    """The logs an application writes next to these docroots (policy.DOCROOT_LOGS), which logs looks for too."""
    return [path for docroot in docroots for path, _ in policy.docroot_logs(docroot)]


# The docroots of conftest's site configuration, and every log that logs sends for it.
PRESUMED = presumed("/var/www/acme/current/public", "/var/www/legacy", "/var/www/remote")
SENT = sorted({*DECLARED, *PRESUMED})


def stat(age: int, size: int, path: str, kind: str = "regular file") -> str:
    return f"{NOW - age}|{size}|{kind}|{path}\n"


def answer_listing(host, configuration, listing, roots="/var/log/", declared=SENT):
    host.scripts[CONFIGURATION.render().text] = (0, configuration)
    script = LOG_FILES.render(roots=roots, declared="\n".join(declared)).text
    host.scripts[script] = (0, f"{SERVER_CLOCK}\n{listing}")
    return script


ACCESS_FILES = (stat(60, 1200, "/var/log/nginx/acme.access.log") + stat(86400, 5000, "/var/log/nginx/acme.access.log.1")
                + stat(2 * 86400, 3000, "/var/log/nginx/acme.access.log.2.gz"))


def test_logs_joins_the_files_to_what_writes_them(tools, host, site_configuration):
    script = answer_listing(host, site_configuration, (
        "@@ root /var/log/\n" + ACCESS_FILES + stat(30, 100, "/var/log/syslog") + stat(0, 4096, "/var/log/nginx", "directory")
        + stat(0, 8000, "/var/log/wtmp") + stat(0, 10, "/var/log/backup/.env")
        + "@@ closed /var/log/private\n@@ unreadable /var/log/syslog\n"
        "@@ declared /var/log/nginx|/var/log/nginx/acme.access.log\n" + ACCESS_FILES
        + "@@ declared /var/log/nginx|/var/log/nginx/acme.error.log\n@@ absent /var/log/php/acme.error.log\n"
        "@@ declared /var/log|/var/log/php8.3-fpm.log\n" + stat(7200, 0, "/var/log/php8.3-fpm.log", "regular empty file")))
    out = tools.logs("acme-prod")
    assert host.calls[:1] + host.calls[2:] == [CONFIGURATION.render().text, LOG_SOURCES.render().text, script]
    assert INCLUDE_MATCHES_TEXT.fullmatch(host.calls[1])   # the include line of the configuration
    assert out.startswith("server time 2026-12-05 10:00:00 (UTC+0100)\n\ndeclared by the configuration:\n")
    assert ("/var/log/nginx/acme.access.log  1.2 KB, written 1 min ago (2026-12-05 09:59); 2 rotations, 7.8 KB, "
            "oldest 2026-12-03\n  access log of nginx site acme.example www.acme.example "
            "(/etc/nginx/sites-enabled/acme:7): log_summary kind=\"access\"\n") in out
    assert "/var/log/nginx/acme.error.log  no such file on the host\n" in out
    assert "/var/log/php/acme.error.log  no such file on the host\n  PHP error_log of pool acme (PHP 8.3)" in out
    assert "/var/log/php8.3-fpm.log  0 B, written 2 h ago (2026-12-05 08:00)\n" in out
    other = out[out.index("other files under /var/log/"):]
    assert other.splitlines()[1] == ("/var/log/syslog  100 B, written under a minute ago (2026-12-05 09:59), "
                                     "no read permission for the login user")
    assert "acme.access" not in other and ".env" not in out and "/var/log/nginx " not in out
    assert "directories the login user cannot list: /var/log/private" in out
    assert "binary logs left out (journal, wtmp, btmp, lastlog): 1 file" in out


def test_logs_shows_a_declared_log_outside_the_roots_and_only_its_rotations(make_tools, host, site_configuration):
    tools = make_tools(extra_roots=("/srv/app/log/",))
    shared = "/var/www/acme/shared/logs/acme.error.log"
    configuration = site_configuration.replace("error_log /var/log/nginx/acme.error.log;", f"error_log {shared};")
    answer_listing(host, configuration, (
        f"@@ declared /srv/releases/42/logs|{shared}\n" + stat(10, 2048, "/srv/releases/42/logs/acme.error.log")
        + stat(86400, 2048, "/srv/releases/42/logs/acme.error.log.1")
        + stat(10, 99, "/srv/releases/42/logs/acme.error.log.bak")),
        roots="/var/log/\n/srv/app/log/", declared=sorted({*SENT, shared} - {"/var/log/nginx/acme.error.log"}))
    out = tools.logs("acme-prod")
    assert ("/srv/releases/42/logs/acme.error.log  2.0 KB, written under a minute ago (2026-12-05 09:59); 1 rotation, "
            "2.0 KB, oldest 2026-12-04  [outside the readable roots, declared]\n"
            "  error log of nginx site acme.example www.acme.example (/etc/nginx/sites-enabled/acme:8): "
            "log_summary kind=\"errors\"") in out
    assert ".bak" not in out and "other files under /var/log/, /srv/app/log/" in out


def test_logs_sends_the_declared_paths_as_one_quoted_value(tools, host, site_configuration):
    hostile = "/var/log/nginx/x'; touch /tmp/pwn; '.log"
    configuration = site_configuration.replace("/var/log/nginx/acme.access.log", f'"{hostile}"')
    host.scripts[CONFIGURATION.render().text] = (0, configuration)
    tools.logs("acme-prod")
    assert host.calls[-1].startswith("date '+%s %z'; printf '%s\\n' /var/log/ | while")
    assert shlex.quote("\n".join(sorted({*DECLARED[1:], hostile, *PRESUMED}))) in host.calls[-1]


def test_logs_without_a_connection(tools, host):
    host.scripts[CONFIGURATION.render().text] = (255, "ssh: connect to host 203.0.113.10 port 22: timed out")
    assert tools.logs("acme-prod").startswith("exit 255\n")


NGINX_ERRORS = (
    '2026/12/05 09:50:00 [error] 812#812: *1 upstream timed out (110: Connection timed out) while reading response '
    'header from upstream, client: 203.0.113.5, server: acme.example, request: "GET /a HTTP/1.1"\n'
    '2026/12/05 09:55:00 [error] 813#813: *7 upstream timed out (110: Connection timed out) while reading response '
    'header from upstream, client: 203.0.113.9, server: acme.example, request: "GET /b HTTP/1.1"\n'
    '2026/12/05 09:58:00 [warn] 812#812: *9 an upstream response is buffered to a temporary file '
    '/var/cache/nginx/fastcgi_temp/1/00/0000000001 while reading upstream, client: 203.0.113.5\n')


def test_log_summary_groups_errors_by_message(tools, host):
    host.files["/var/log/nginx/acme.error.log"] = NGINX_ERRORS
    out = tools.log_summary("acme-prod", "/var/log/nginx/acme.error.log", "errors")
    assert host.calls[-1] == "date '+%s %z'; tail -n 5000 -- /var/log/nginx/acme.error.log"
    assert out.startswith("/var/log/nginx/acme.error.log: the last 3 lines, server time UTC+0100, written from "
                          "2026-12-05 09:50:00 to 2026-12-05 09:58:00\n")
    assert "3 entries, 2 distinct messages; by level: error 2, warn 1" in out
    assert ("1. 2 x [error], first 2026-12-05 09:50:00, last 2026-12-05 09:55:00\n"
            "   upstream timed out (N: Connection timed out) while reading response header from upstream\n"
            "   latest: 2026/12/05 09:55:00 [error] 813#813") in out
    recent = tools.log_summary("acme-prod", "/var/log/nginx/acme.error.log", "errors", since_minutes=4)
    assert "window: since 2026-12-05 09:56:00, the last 4 minutes" in recent and "1 entry, 1 distinct message" in recent


ACCESS_LINES = (
    '203.0.113.5 - - [05/Dec/2026:09:58:10 +0100] "GET /wp-login.php HTTP/1.1" 200 512 "-" "curl/8.0" 0.120\n'
    '203.0.113.5 - - [05/Dec/2026:09:58:20 +0100] "POST /wp-login.php HTTP/1.1" 502 0 "-" "curl/8.0" 30.001\n'
    '203.0.113.9 - - [05/Dec/2026:09:59:00 +0100] "GET /missing?token=x HTTP/1.1" 404 10 "-" "Mozilla/5.0" 0.002\n'
    'garbage\n')


def test_log_summary_of_an_access_log(tools, host):
    host.files["/var/log/nginx/acme.access.log"] = ACCESS_LINES
    out = tools.log_summary("acme-prod", "/var/log/nginx/acme.access.log", "access", lines=99999)
    assert host.calls[-1] == "date '+%s %z'; tail -n 20000 -- /var/log/nginx/acme.access.log"
    assert "\n3 requests\nstatus: 2xx 1, 4xx 1, 5xx 1;" in out
    assert "server errors (5xx) by path:\n        1  502 POST /wp-login.php\n" in out
    assert "client errors (4xx) by path:\n        1  404 GET /missing\n" in out
    assert "clients:\n        2  203.0.113.5\n" in out
    assert "  30.001 s  2026-12-05 09:58:20  502 POST /wp-login.php" in out
    assert "1 line not read as an access line; first: garbage" in out and "token" not in out
    recent = tools.log_summary("acme-prod", "/var/log/nginx/acme.access.log", "access", since_minutes=1)
    assert "\n1 request\n" in recent and "404 GET /missing" in recent and "wp-login" not in recent


def test_log_summary_reads_a_rotated_gzip_file(tools, host):
    host.files["/var/log/nginx/acme.error.log.2.gz"] = NGINX_ERRORS
    out = tools.log_summary("acme-prod", "/var/log/nginx/acme.error.log.2.gz", "errors", lines=10)
    assert host.calls[-1] == ("date '+%s %z'; gzip -t -- /var/log/nginx/acme.error.log.2.gz || exit 1; "
                              "gzip -dc -- /var/log/nginx/acme.error.log.2.gz | tail -n 10")
    assert "3 entries" in out


@pytest.mark.parametrize("path", ["/var/log/x.log; touch /tmp/pwn", "$(touch /tmp/pwn)", "-f /etc/shadow"])
def test_log_summary_quotes_its_path(tools, host, path):
    host.missing.add(path)
    assert tools.log_summary("acme-prod", path, "errors").startswith("NOT FOUND")
    assert host.calls == [f"readlink -f -- {shlex.quote(path)}"]


def test_logs_lists_the_logs_the_node_applications_declare(tools, host):
    host.scripts[CONFIGURATION.render().text] = (0, NODE_CONFIGURATION)
    host.scripts[LOG_SOURCES.render().text] = (0, section("units") + section("pm2"))
    host.files.update(NODE_FILES)
    out_log = "/home/deploy/.pm2/logs/acme-web-out.log"
    declared = sorted([out_log, "/home/deploy/.pm2/logs/acme-web-error.log", "/home/deploy/.pm2/pm2.log",
                       "/var/log/acme/api.err.log",
                       *presumed("/var/www/vhosts/acme.example/httpdocs", "/home/acme/app/public")])
    script = LOG_FILES.render(roots="/var/log/", declared="\n".join(declared)).text
    host.scripts[script] = (0, f"{SERVER_CLOCK}\n@@ root /var/log/\n"
                               f"@@ declared /home/deploy/.pm2/logs|{out_log}\n" + stat(60, 2048, out_log)
                               + stat(86400, 1024, "/home/deploy/.pm2/logs/acme-web-out__2026-12-04_00-00-00.log")
                               + stat(86400, 1024, "/home/deploy/.pm2/logs/acme-web-out.log.bak")
                               + "@@ absent /home/deploy/.pm2/logs/acme-web-error.log\n"
                               "@@ declared /home/deploy/.pm2|/home/deploy/.pm2/pm2.log\n"
                               + stat(600, 4096, "/home/deploy/.pm2/pm2.log")
                               + stat(600, 4096, "/home/deploy/.pm2/pm2.log.bak")
                               + "@@ declared /var/log/acme|/var/log/acme/api.err.log\n"
                               + stat(30, 512, "/var/log/acme/api.err.log"))
    out = tools.logs("acme-prod")
    assert host.calls[-1] == script
    assert ("/home/deploy/.pm2/pm2.log  4.0 KB, written 10 min ago (2026-12-05 09:50)  [outside the readable roots, "
            "declared]\n  log of the PM2 daemon of /home/deploy/.pm2: crashes and restarts of its apps") in out
    assert (f"{out_log}  2.0 KB, written 1 min ago (2026-12-05 09:59); 1 rotation, 1.0 KB, oldest 2026-12-04  "
            "[outside the readable roots, declared]\n  output of PM2 app acme-web (/home/deploy/.pm2) "
            "(/home/deploy/.pm2/dump.pm2): log_summary kind=\"errors\"\n") in out
    assert "/var/log/acme/api.err.log  512 B" in out and ".bak" not in out
    assert out.endswith("Node.js services that log to the systemd journal: journal unit=\"acme-api.service\", "
                        "journal unit=\"pm2-deploy.service\", "
                        "journal unit=\"acme-jobs@<instance>.service\"\n")


def test_logs_returns_a_failed_listing(tools, host, site_configuration):
    host.scripts[CONFIGURATION.render().text] = (0, site_configuration)
    host.failing["stat -c '%Y|%s|%F|%n'"] = FAILURE
    assert tools.logs("acme-prod") == FAILED_REPLY
