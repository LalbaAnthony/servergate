import pytest

from servergate import logsource


@pytest.mark.parametrize("written, file, path, note", [
    ("/var/log/nginx/acme.log", "/etc/nginx/nginx.conf", "/var/log/nginx/acme.log", ""),
    ('"/var/log/x/../nginx/a.log"', "/etc/nginx/nginx.conf", "/var/log/nginx/a.log", ""),
    ("syslog:server=unix:/dev/log", "/etc/nginx/nginx.conf", None, "not written to a file"),
    ("stderr", "/etc/nginx/nginx.conf", None, "not written to a file"),
    ("|/usr/bin/rotatelogs /var/log/apache2/x 86400", "/etc/apache2/apache2.conf", None, "piped to a program"),
    ("/var/log/nginx/$host.access.log", "/etc/nginx/nginx.conf", None, "written with a variable"),
    ("${OTHER_DIR}/x.log", "/etc/apache2/apache2.conf", None, "written with a variable"),
    ("logs/error.log", "/etc/nginx/nginx.conf", None, "a relative path, not resolved"),
    ("/dev/stdout", "/etc/nginx/nginx.conf", None, "not a regular file"),
    ("/var/log/nginx/*.log", "/etc/nginx/nginx.conf", None, "written with a wildcard"),   # only DOCROOT_LOGS has one
    ("/var/log/nginx/acme?.log", "/etc/nginx/nginx.conf", None, "written with a wildcard"),
])
def test_log_path(written, file, path, note):
    assert logsource.log_path(written, file) == (path, note)


def test_declared_log_keeps_the_written_path_and_why_it_has_no_file():
    log = logsource.declared_log("${APACHE_LOG_DIR}/acme.log", "/etc/apache2/sites-enabled/acme.conf",
                                 "/etc/apache2/sites-enabled/acme.conf:7", "access", "access log of Apache site acme")
    assert log == logsource.DeclaredLog(
        "${APACHE_LOG_DIR}/acme.log", "/var/log/apache2/acme.log", "access", "access log of Apache site acme",
        "/etc/apache2/sites-enabled/acme.conf:7",
        "${APACHE_LOG_DIR} read as /var/log/apache2, its value in Debian's /etc/apache2/envvars")
    piped = logsource.declared_log("|/usr/bin/logger", "/etc/nginx/nginx.conf", "/etc/nginx/nginx.conf:3", "errors",
                                   "error log of nginx")
    assert (piped.written, piped.path, piped.note) == ("|/usr/bin/logger", None, "piped to a program")


def test_relative_path_reads_against_the_apache_server_root():
    assert logsource.log_path("logs/error_log", "/etc/httpd/conf/httpd.conf") == (
        "/etc/httpd/logs/error_log", "relative to the Apache ServerRoot, read as /etc/httpd")
