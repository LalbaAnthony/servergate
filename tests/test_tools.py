"""The tools themselves: what they send, what they return, and what their scripts do under a real `sh`."""
import asyncio
import importlib
import inspect
import pkgutil
import re
import shlex
import subprocess
import sys
import typing

import pytest
from conftest import SERVER_CLOCK

import servergate
from servergate.config import Config
from servergate.script import Script
from servergate.server import create_server
from servergate.tools import registered
from servergate.tools.active_lines import active_lines
from servergate.tools.files import GZIP, READ_RANGE, SCAN_FILE
from servergate.tools.hosts import OVERVIEW
from servergate.tools.logs import LOG_FILES
from servergate.tools.php import PHP_INI
from servergate.tools.sites import CONFIGURATION, PER_DIRECTORY
from servergate.tools.web_server import WEB_SERVER

posix_sh = pytest.mark.skipif(sys.platform == "win32", reason="runs the remote scripts under a local POSIX sh")


def all_scripts() -> dict[str, str]:
    """The template of every Script constant of the package: module attributes and the values of module-level
    dicts, lists and tuples. tests/test_structure.py makes sure no Script is built anywhere else."""
    found: dict[int, tuple[str, str]] = {}
    for info in pkgutil.walk_packages(servergate.__path__, "servergate."):
        if info.name.endswith("__main__"):
            continue
        for attribute, value in vars(importlib.import_module(info.name)).items():
            if isinstance(value, Script):
                found.setdefault(id(value), (f"{info.name}.{attribute}", value.template))
            elif isinstance(value, (dict, list, tuple)):
                items = value.items() if isinstance(value, dict) else enumerate(value)
                for key, item in items:
                    if isinstance(item, Script):
                        found.setdefault(id(item), (f"{info.name}.{attribute}[{key!r}]", item.template))
    return dict(found.values())


def test_every_script_is_collected():
    names = all_scripts()
    for expected in ("servergate.tools.hosts.OVERVIEW", "servergate.ssh.RESOLVE",
                     "servergate.tools.files.LIST_DIR", "servergate.tools.files.SEARCH_FILE",
                     "servergate.tools.files.TAIL_FILE", "servergate.tools.wordpress.WP_CLI['plugin list']",
                     "servergate.tools.system.SYSTEM['disk']", "servergate.tools.php.PHP_INI['fpm']",
                     "servergate.tools.web_server.WEB_SERVER['apache']", "servergate.tools.sites.CONFIGURATION",
                     "servergate.tools.sites.PER_DIRECTORY['.user.ini']",
                     "servergate.tools.sites.PER_DIRECTORY['.htaccess']", "servergate.tools.files.SEARCH_CONTEXT",
                     "servergate.tools.files.READ_RANGE", "servergate.tools.files.SCAN_FILE",
                     "servergate.tools.files.GZIP['tail']", "servergate.tools.files.GZIP['search']",
                     "servergate.tools.files.GZIP['context']", "servergate.tools.files.GZIP['range']",
                     "servergate.tools.files.GZIP['scan']", "servergate.tools.logs.LOG_FILES"):
        assert expected in names, expected


@pytest.mark.parametrize("name, script", sorted(all_scripts().items()))
def test_no_script_writes_or_calls_an_impure_command(name, script):
    """A tripwire, not a proof: no file redirection, no command known to write or to run other programs."""
    without_safe_redirections = re.sub(r"2>&1|2>/dev/null|>/dev/null", "", script)
    assert ">" not in without_safe_redirections, name
    commands = set(re.findall(r"(?:^|[;&|(\n]|\bdo\b|\bthen\b|\belse\b)\s*([A-Za-z_][\w.-]*)", script))
    forbidden = {"rm", "mv", "cp", "tee", "touch", "mkdir", "chmod", "chown", "truncate", "dd", "kill", "apachectl",
                 "apache2ctl", "nginx", "httpd", "systemctl", "service", "sudo", "curl", "wget", "eval", "exec",
                 "xargs", "awk", "perl", "python", "python3", "sh", "bash", "find"}
    assert not commands & forbidden, f"{name}: {sorted(commands & forbidden)}"
    assert commands, name


def test_the_tripwire_sees_commands_not_paths():
    pattern = r"(?:^|[;&|(\n]|\bdo\b|\bthen\b|\belse\b)\s*([A-Za-z_][\w.-]*)"
    assert set(re.findall(pattern, "nginx -T; cat /etc/nginx/nginx.conf | grep x && rm -f /tmp/y")) == {
        "nginx", "cat", "grep", "rm"}


def test_php_cli_filters_locally(tools, host):
    host.scripts["php -i"] = (0, "memory_limit => -1 => -1\nupload_max_filesize => 2M => 2M\n")
    assert tools.php_cli("acme-prod", "info", grep="MEMORY") == "memory_limit => -1 => -1"
    assert host.calls == ["php -i"]


def test_php_ini_reads_the_files_of_the_requested_sapi(tools, host):
    tools.php_ini("acme-prod", "fpm")
    assert "/etc/php/*/fpm/php.ini" in host.calls[-1] and "/etc/php/*/fpm/pool.d/*.conf" in host.calls[-1]
    assert "/cli/" not in host.calls[-1]
    tools.php_ini("acme-prod", "apache")
    assert "/etc/php/*/apache2/php.ini" in host.calls[-1] and "/fpm/" not in host.calls[-1]


def test_php_ini_grep_keeps_file_and_line(tools, host):
    host.scripts[PHP_INI["fpm"].template] =(0, "/etc/php/8.3/fpm/php.ini:445:memory_limit = 128M\n"
                               "/etc/php/8.3/fpm/pool.d/www.conf:28:user = www-data\n"
                               "/etc/php/8.3/fpm/pool.d/www.conf:400:php_admin_value[memory_limit] = 512M\n")
    assert tools.php_ini("acme-prod", "fpm", grep="memory_limit").splitlines() == [
        "/etc/php/8.3/fpm/php.ini:445:memory_limit = 128M",
        "/etc/php/8.3/fpm/pool.d/www.conf:400:php_admin_value[memory_limit] = 512M"]


def test_missing_web_server_is_said_not_shown_as_empty(tools, host):
    host.scripts[WEB_SERVER["nginx"].template] =(0, "NOT FOUND: no readable nginx configuration under /etc/nginx on this host\n")
    assert tools.web_server_config("acme-prod", "nginx").startswith("NOT FOUND")
    assert tools.web_server_config("acme-prod", "nginx", grep="server_name").startswith("NOT FOUND")


def test_output_is_redacted_and_clipped(tools, host):
    host.scripts["crontab -l 2>&1"] = (0, "0 3 * * * backup --password=hunter2\n" + "x" * 70_000)
    out = tools.system("acme-prod", "crontab")
    assert "hunter2" not in out and "--password=[REDACTED]" in out
    assert len(out) < 61_000 and "[truncated" in out


def tool_names(config: Config) -> list[str]:
    return sorted(tool.name for tool in asyncio.run(create_server(config).list_tools()))


def test_server_exposes_the_tools_and_wordpress_only_when_configured():
    base = ["host_overview", "list_dir", "list_hosts", "log_summary", "logs", "php_cli", "php_effective", "php_ini",
            "read_config_or_log", "sites", "system", "web_server_config"]
    assert tool_names(Config()) == base
    assert tool_names(Config(wp_docroots=("/var/www/acme/",))) == sorted(base + ["wordpress"])


def test_wordpress_runs_only_on_a_configured_docroot(make_tools, host):
    tools = make_tools(wp_docroots=("/var/www/acme/",))
    host.links["/var/www/current"] = "/var/www/acme"
    host.scripts["wp core version --path=/var/www/acme --skip-plugins --skip-themes 2>&1"] = (0, "6.7.1\n")
    assert tools.wordpress("acme-prod", "/var/www/current", "core version") == "6.7.1\n"
    for docroot in ("/tmp", "/var/www/acme/../evil", "/var/www/acme; touch /tmp/pwn", "/var/www"):
        assert tools.wordpress("acme-prod", docroot, "plugin list").startswith("REFUSED"), docroot
    assert [c for c in host.commands() if c == "wp"] == ["wp"]


def run_sh(script: str) -> str:
    return subprocess.run(["sh", "-c", script], capture_output=True, text=True, timeout=20).stdout


@posix_sh
def test_active_lines_script_strips_comments_and_names_files(tmp_path):
    (tmp_path / "php.ini").write_text("; comment\n\nmemory_limit = 128M\n  # other comment\n[PHP]\n")
    (tmp_path / "pool.conf").write_text("php_admin_value[memory_limit] = 512M\n;pm = static\n")
    out = run_sh(active_lines(f"{tmp_path}/php.ini {tmp_path}/*.conf {tmp_path}/absent/*.ini", "x"))
    assert out.splitlines() == [f"{tmp_path}/php.ini:3:memory_limit = 128M", f"{tmp_path}/php.ini:5:[PHP]",
                                f"{tmp_path}/pool.conf:1:php_admin_value[memory_limit] = 512M"]


@posix_sh
def test_active_lines_script_says_when_nothing_is_there(tmp_path):
    out = run_sh(active_lines(f"{tmp_path}/nginx.conf {tmp_path}/conf.d/*.conf", "no nginx here"))
    assert out == "NOT FOUND: no nginx here\n"


@posix_sh
def test_overview_script_runs_under_posix_sh():
    out = run_sh(OVERVIEW.render().text)
    for field in ("hostname", "kernel", "uptime", "cpus", "memory", "time", "timezone", "login user"):
        assert f"\n{field}: " in out, field
    assert out.startswith("os: ")


def test_overview_keeps_the_shell_parameter_expansions():
    """Its braces are doubled for str.format: rendered, the script has the shell's own syntax."""
    text = OVERVIEW.render().text
    assert "${tz:-unknown}" in text and "${p#*:}" in text and "${p%%:*}" in text and "{{" not in text
    assert "plesk:/usr/local/psa" in text and text.splitlines()[0].startswith('echo "os: ')


def test_tool_module_has_no_free_command_parameter():
    """No tool takes a parameter that could carry a command."""
    for spec in registered():
        parameters = list(inspect.signature(spec.function).parameters)
        assert parameters[0] == "ctx", spec.name
        assert set(parameters[1:]) <= {"host", "what", "grep", "sapi", "server", "path", "tail_lines", "docroot",
                                       "site", "directive", "context", "from_line", "since_minutes", "kind",
                                       "lines"}, spec.name


def test_the_schema_hides_the_context_and_keeps_the_choices():
    listed = asyncio.run(create_server(Config(wp_docroots=("/x/",))).list_tools())
    schemas = {tool.name: getattr(tool, "input_schema", None) or tool.inputSchema for tool in listed}  # SDK 2.x, 1.x
    assert schemas.keys() == {spec.name for spec in registered()}
    for name, schema in schemas.items():
        assert "ctx" not in schema.get("properties", {}), name
    assert schemas["system"]["properties"]["what"]["enum"] == [
        "os", "disk", "memory", "crontab", "listening_ports", "processes"]
    assert schemas["system"]["required"] == ["host", "what"]
    assert schemas["read_config_or_log"]["properties"]["tail_lines"]["type"] == "integer"
    assert next(tool for tool in listed if tool.name == "host_overview").description.startswith("Start here.")


@pytest.mark.parametrize("spec", registered(), ids=lambda spec: spec.name)
def test_every_choice_of_every_tool_has_a_script(make_tools, host, spec):
    """A Literal value without its entry in the tool's script table would fail at call time, not here."""
    tools = make_tools(wp_docroots=("/var/www/acme/",))
    hints = typing.get_type_hints(spec.function)
    parameters = list(inspect.signature(spec.function).parameters)[1:]
    sample = {"host": "acme-prod", "path": "/var/log/app.log", "docroot": "/var/www/acme", "site": "acme.example"}
    choices = {name: typing.get_args(hints[name]) for name in parameters
               if typing.get_origin(hints[name]) is typing.Literal}
    base = {name: sample[name] for name in parameters if name in sample}
    for name, values in choices.items() or [(None, (None,))]:
        for value in values:
            arguments = {**base, **{other: options[0] for other, options in choices.items()}}
            if name:
                arguments[name] = value
            assert isinstance(getattr(tools, spec.name)(**arguments), (str, list)), (spec.name, arguments)


def configure_acme(host, site_configuration, user_ini="1:memory_limit = 1G\n2:upload_max_filesize = 128M\n"):
    """The configuration of conftest, a docroot that is a symbolic link to a release, and its .user.ini."""
    host.scripts[CONFIGURATION.render().text] = (0, site_configuration)
    host.links["/var/www/acme/current/public"] = "/var/www/acme/releases/42/public"
    host.scripts[PER_DIRECTORY[".user.ini"].render(path="/var/www/acme/releases/42/public/.user.ini").text] = (
        0, user_ini)


def test_sites_reads_the_configuration_in_one_call(tools, host, site_configuration):
    host.scripts[CONFIGURATION.render().text] = (0, site_configuration)
    out = tools.sites("acme-prod")
    assert host.calls == [CONFIGURATION.render().text]
    assert "PHP-FPM at unix:/var/run/php/php8.3-fpm-acme.sock" in out and "pool acme, PHP 8.3" in out
    assert "privkey.pem" not in out


def test_sites_parses_a_configuration_longer_than_a_reply(tools, host, site_configuration):
    filler = "".join(f"/etc/nginx/conf.d/filler.conf:{n}:add_header X-Filler-{n} value;\n" for n in range(1, 2001))
    assert len(filler) > 60_000
    host.scripts[CONFIGURATION.render().text] = (0, site_configuration.replace("@@ nginx\n", "@@ nginx\n" + filler))
    out = tools.sites("acme-prod")
    assert "pool acme, PHP 8.3" in out and "[truncated" not in out and "incomplete" not in out


def test_sites_without_a_web_server_or_a_connection(tools, host):
    host.scripts[CONFIGURATION.render().text] = (0, "@@ nginx\nNOT FOUND: x\n@@ apache\nNOT FOUND: y\n@@ php\n")
    assert tools.sites("acme-prod") == "NOT FOUND: no readable nginx or Apache configuration on this host"
    host.scripts[CONFIGURATION.render().text] = (255, "ssh: connect to host 203.0.113.10 port 22: timed out")
    assert tools.sites("acme-prod").startswith("exit 255\n")
    assert tools.php_effective("acme-prod", "acme.example").startswith("exit 255\n")


def test_php_effective_follows_the_order_php_applies(tools, host, site_configuration):
    configure_acme(host, site_configuration)
    out = tools.php_effective("acme-prod", "www.acme.example", "memory_limit")
    assert out.splitlines()[0] == ("site acme.example www.acme.example: nginx /etc/nginx/sites-enabled/acme:1, "
                                   "docroot /var/www/acme/current/public")
    assert "\nmemory_limit = 512M   (admin value" in out
    assert "\n  /var/www/acme/releases/42/public/.user.ini:1: memory_limit = 1G   [ignored" in out
    assert host.commands() == ["echo", "readlink", "readlink", "if"]
    out = tools.php_effective("acme-prod", "acme.example", "upload_max_filesize")
    assert "\nupload_max_filesize = 128M\n" in out and out.count("\nsite ") == 0   # one block: port 80 has no PHP


def test_php_effective_says_when_the_user_ini_is_absent(tools, host, site_configuration):
    configure_acme(host, site_configuration, user_ini="@@ absent\n")
    out = tools.php_effective("acme-prod", "acme.example", "memory_limit")
    assert "\n  4. /var/www/acme/releases/42/public/.user.ini: absent (nothing)\n" in out


def test_php_effective_refuses_a_user_ini_that_leads_out_of_the_docroot(tools, host, site_configuration):
    configure_acme(host, site_configuration)
    host.links["/var/www/acme/releases/42/public/.user.ini"] = "/etc/shadow"
    out = tools.php_effective("acme-prod", "acme.example", "memory_limit")
    assert out.startswith("REFUSED") and "only .user.ini, .htaccess directly inside the docroot" in out
    assert host.commands() == ["echo", "readlink", "readlink"]


def test_php_effective_without_a_site_a_handler_or_a_local_pool(tools, host, site_configuration):
    configure_acme(host, site_configuration)
    assert tools.php_effective("acme-prod", "other.example").startswith("NOT FOUND: no site named 'other.example'")
    assert tools.php_effective("acme-prod", "shop.acme.example").startswith(
        "NOT FOUND: 'shop.acme.example' declares no PHP handler")
    remote = tools.php_effective("acme-prod", "remote.acme.example")
    assert remote.endswith("its PHP settings cannot be read from this host")
    assert "readlink" not in host.commands()


def test_php_effective_reads_only_the_php_lines_of_htaccess(tools, host, apache_configuration):
    host.scripts[CONFIGURATION.render().text] = (0, apache_configuration)
    read = PER_DIRECTORY[".htaccess"].render(path="/var/www/shop/.htaccess").text
    host.scripts[read] = (0, "3:php_value upload_max_filesize 32M\n")
    assert "\nupload_max_filesize = 32M\n" in tools.php_effective("acme-prod", "shop.acme.example", "upload_max_filesize")
    assert host.calls[-1] == read and "php_(admin_)?(value|flag)" in read


@pytest.mark.parametrize("site, directive", [
    ("acme.example; touch /tmp/pwn", ""), ("$(touch /tmp/pwn)", "memory_limit"),
    ("acme.example", "memory_limit'; touch /tmp/pwn; '"), ("-oProxyCommand=id", "-e x -f /etc/passwd"),
])
def test_php_effective_never_sends_its_arguments_to_the_host(tools, host, site_configuration, site, directive):
    """`site` selects among the parsed sites and `directive` filters locally: neither enters a script."""
    configure_acme(host, site_configuration)
    tools.php_effective("acme-prod", site, directive)
    assert not any("pwn" in call or "ProxyCommand" in call or "passwd" in call for call in host.calls)
    assert host.calls[0] == CONFIGURATION.render().text


# -- logs and log_summary ----------------------------------------------------------------------------------------

NOW = int(SERVER_CLOCK.split()[0])
DECLARED = ["/var/log/nginx/acme.access.log", "/var/log/nginx/acme.error.log", "/var/log/php/acme.error.log",
            "/var/log/php8.3-fpm.log"]


def stat(age: int, size: int, path: str, kind: str = "regular file") -> str:
    return f"{NOW - age}|{size}|{kind}|{path}\n"


def answer_listing(host, configuration, listing, roots="/var/log/", declared=DECLARED):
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
    assert host.calls == [CONFIGURATION.render().text, script]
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
        roots="/var/log/\n/srv/app/log/", declared=sorted({*DECLARED, shared} - {"/var/log/nginx/acme.error.log"}))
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
    assert shlex.quote("\n".join(sorted({*DECLARED[1:], hostile}))) in host.calls[-1]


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


@posix_sh
def test_log_files_script_runs_under_posix_sh(tmp_path):
    logs = tmp_path / "var" / "log"
    (logs / "nginx").mkdir(parents=True)
    (logs / "nginx" / "acme.access.log").write_text("x\n")
    (logs / "nginx" / "acme.access.log.1").write_text("xx\n")
    (logs / "syslog").write_text("y\n")
    shared = tmp_path / "shared"
    shared.mkdir()
    (shared / "app.log").write_text("z\n")
    (shared / "app.log.1.gz").write_text("z\n")
    (shared / "other.txt").write_text("z\n")
    script = LOG_FILES.render(roots=f"{logs}/", declared=f"{shared}/app.log\n{tmp_path}/missing/x.log").text
    out = run_sh(script).splitlines()
    assert out[0].split()[0].isdigit() and out[1] == f"@@ root {logs}/"
    files = {line.split("|", 3)[3] for line in out if line.count("|") >= 3 and "regular" in line}
    assert {f"{logs}/syslog", f"{logs}/nginx/acme.access.log", f"{shared}/app.log", f"{shared}/app.log.1.gz"} <= files
    assert f"{shared}/other.txt" not in files
    assert f"@@ declared {shared}|{shared}/app.log" in out and f"@@ absent {tmp_path}/missing/x.log" in out


@posix_sh
def test_reading_scripts_run_under_posix_sh(tmp_path):
    log = tmp_path / "app.log"
    log.write_text("".join(f"line {n}\n" for n in range(1, 11)))
    assert run_sh(READ_RANGE.render(start=4, lines=2, path=str(log)).text) == "line 4\nline 5\n"
    scanned = run_sh(SCAN_FILE.render(lines=2, path=str(log)).text).splitlines()
    assert scanned[1:] == ["line 9", "line 10"] and scanned[0].split()[0].isdigit()
    subprocess.run(["gzip", "-k", str(log)], check=True)
    assert run_sh(GZIP["range"].render(start=10, lines=5, path=f"{log}.gz").text) == "line 10\n"
    assert run_sh(GZIP["search"].render(needle="LINE 7", path=f"{log}.gz").text) == "7:line 7\n"
    failed = subprocess.run(["sh", "-c", GZIP["tail"].render(lines=1, path=str(log)).text], capture_output=True)
    assert failed.returncode == 1
