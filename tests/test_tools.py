"""The tools themselves: what they send, what they return, and what their scripts do under a real `sh`."""
import asyncio
import importlib
import inspect
import json
import os
import pkgutil
import re
import shlex
import shutil
import subprocess
import sys
import typing

import pytest
from conftest import NODE_CONFIGURATION, NODE_DISCOVERY, NODE_FILES, SERVER_CLOCK

import servergate
from servergate import nodeconfig
from servergate.config import Config
from servergate.script import Script
from servergate.server import INSTRUCTIONS, create_server
from servergate.ssh import RESOLVE_ALL
from servergate.tools import declared, node, registered
from servergate.tools.active_lines import active_lines
from servergate.tools.declared import CONFIGURATION, LOG_SOURCES, READ_FILES
from servergate.tools.files import GZIP, READ_RANGE
from servergate.tools.hosts import OVERVIEW
from servergate.tools.logs import LOG_FILES
from servergate.tools.node import DISCOVERY, JOURNAL, NODE_UNITS, PM2_STATUS, RUNTIME
from servergate.tools.php import PHP_INI
from servergate.tools.reading import SCAN_FILE
from servergate.tools.sites import PER_DIRECTORY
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
                     "servergate.tools.web_server.WEB_SERVER['apache']", "servergate.tools.declared.CONFIGURATION",
                     "servergate.tools.sites.PER_DIRECTORY['.user.ini']",
                     "servergate.tools.sites.PER_DIRECTORY['.htaccess']", "servergate.tools.files.SEARCH_CONTEXT",
                     "servergate.tools.files.READ_RANGE", "servergate.tools.reading.SCAN_FILE",
                     "servergate.tools.files.GZIP['tail']", "servergate.tools.files.GZIP['search']",
                     "servergate.tools.files.GZIP['context']", "servergate.tools.files.GZIP['range']",
                     "servergate.tools.reading.SCAN_GZIP", "servergate.tools.logs.LOG_FILES",
                     "servergate.ssh.RESOLVE_ALL", "servergate.tools.node.DISCOVERY", "servergate.tools.node.RUNTIME",
                     "servergate.tools.node.NODE_UNITS", "servergate.tools.declared.LOG_SOURCES",
                     "servergate.tools.declared.READ_FILES", "servergate.tools.node.PM2_STATUS",
                     "servergate.tools.node.JOURNAL[('system', True)]", "servergate.tools.node.JOURNAL[('user', False)]"):
        assert expected in names, expected


@pytest.mark.parametrize("name, script", sorted(all_scripts().items()))
def test_no_script_writes_or_calls_an_impure_command(name, script):
    """A tripwire, not a proof: no file redirection, no command known to write or to run other programs."""
    without_safe_redirections = re.sub(r"2>&1|2>/dev/null|>/dev/null", "", script)
    assert ">" not in without_safe_redirections, name
    commands = set(re.findall(r"(?:^|[;&|(\n]|\bdo\b|\bthen\b|\belse\b)\s*([A-Za-z_][\w.-]*)", script))
    forbidden = {"rm", "mv", "cp", "tee", "touch", "mkdir", "chmod", "chown", "truncate", "dd", "kill", "apachectl",
                 "apache2ctl", "nginx", "httpd", "systemctl", "service", "sudo", "curl", "wget", "eval", "exec",
                 "xargs", "awk", "perl", "python", "python3", "sh", "bash", "find",
                 "node", "nodejs", "npm", "npx", "yarn", "pnpm", "corepack", "pm2"}
    assert not commands & forbidden, f"{name}: {sorted(commands & forbidden)}"
    assert commands, name


def test_node_runs_only_for_its_version_and_pm2_only_for_jlist_in_pm2_status():
    """node runs as `NODE_OPTIONS= <binary> -v`, and the pm2 command line as `pm2 jlist` in PM2_STATUS only: no
    script evaluates code, loads a module or starts an application."""
    for name, script in all_scripts().items():
        for binary, argument in re.findall(r"NODE_OPTIONS=\s+(\S+)\s+(\S+)", script):
            assert (binary, argument) in {("node", "-v"), ('"$r"', "-v"), ("pm2", "jlist")}, (name, binary, argument)
        assert not re.search(r"\b(?:node|nodejs)\s+(?:-e|-p|-r|--eval|--print|--require|--import|\S+\.m?js)\b",
                             script), name
        assert ("pm2 jlist" in script) == (name == "servergate.tools.node.PM2_STATUS"), name
        assert script.count("NODE_OPTIONS=") == len(re.findall(r"NODE_OPTIONS=\s+\S+\s+\S+", script)), name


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


def test_server_exposes_the_tools_and_wordpress_and_pm2_status_only_when_configured():
    base = ["host_overview", "journal", "list_dir", "list_hosts", "log_summary", "logs", "node_apps", "node_runtime",
            "php_cli", "php_effective", "php_ini", "read_config_or_log", "sites", "system", "web_server_config"]
    assert tool_names(Config()) == base
    assert tool_names(Config(wp_docroots=("/var/www/acme/",))) == sorted(base + ["wordpress"])
    assert tool_names(Config(pm2_status=True)) == sorted(base + ["pm2_status"])


def test_server_instructions_name_registered_tools_only():
    words = set(re.findall(r"\b[a-z0-9]+(?:_[a-z0-9]+)+\b", INSTRUCTIONS)) - {"since_minutes", "from_line"}
    assert words <= {spec.name for spec in registered()}, words
    named = set(re.findall(r"\b[a-z_]+\b", INSTRUCTIONS))
    assert {"list_hosts", "host_overview", "sites", "node_apps", "node_runtime", "php_effective", "logs",
            "log_summary", "read_config_or_log", "journal"} <= named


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
                                       "lines", "unit"}, spec.name


def test_the_schema_hides_the_context_and_keeps_the_choices():
    listed = asyncio.run(create_server(Config(wp_docroots=("/x/",), pm2_status=True)).list_tools())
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
    sample = {"host": "acme-prod", "path": "/var/log/app.log", "docroot": "/var/www/acme", "site": "acme.example",
              "unit": "acme-api.service"}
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
    assert host.calls == [CONFIGURATION.render().text, LOG_SOURCES.render().text, script]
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


# -- Node.js --------------------------------------------------------------------------------------------------------

def section(name: str) -> str:
    """A section of NODE_DISCOVERY, with its `@@` line."""
    return f"@@ {name}\n" + NODE_DISCOVERY.split(f"@@ {name}\n", 1)[1].split("\n@@ ", 1)[0] + "\n"


def test_node_apps_joins_services_pm2_passenger_and_processes_to_sites(tools, node_host):
    out = tools.node_apps("acme-prod")
    calls = node_host.calls
    assert calls[:2] == [DISCOVERY.render().text, CONFIGURATION.render().text]
    assert ["readlink -f" in call for call in calls[2:]] == [True, False, True, False]
    assert all(call.startswith("printf '%s\\n' ") for call in calls[2:])
    assert "/home/acme/nodeapp/package.json" in calls[4] and "/home/acme/nodeapp" not in calls[2]
    for secret in ("hunter2", "s3cr3t-value", "r3dis-pw"):
        assert secret not in out
    assert out.startswith("login user deploy\n\nsystemd unit acme-api.service (/etc/systemd/system/acme-api.service, "
                          "/etc/systemd/system/acme-api.service.d/override.conf)\n  runs as: deploy\n"
                          "  start: /home/deploy/.nvm/versions/node/v20.11.1/bin/node server.js\n  root: /srv/acme-api\n"
                          "  node: /home/deploy/.nvm/versions/node/v20.11.1/bin/node v20.11.1\n  restart: always\n"
                          "  environment: DB_PASSWORD, LOG_LEVEL=info, NODE_ENV=production, PORT=3000, from file "
                          "/srv/acme-api/.env (never read)\n")
    assert ("  listens: /run/acme/ws.sock, 127.0.0.1:3000\n"
            "  site: nginx site api.acme.example (/etc/nginx/sites-enabled/api:3) -> http://127.0.0.1:3000\n"
            "  site: nginx site api.acme.example (/etc/nginx/sites-enabled/api:4) -> http://unix:/run/acme/ws.sock:/\n"
            "  log: /var/log/acme/api.err.log (standard error of systemd unit acme-api.service, "
            "/etc/systemd/system/acme-api.service:13): read_config_or_log, log_summary\n"
            "  log: journal: call journal unit=\"acme-api.service\"\n"
            "  file: /srv/acme-api/package.json: acme-api 1.4.0; engines node >=20; start: node server.js; main "
            "server.js; 2 dependencies: express ^4.19.2, pg ^8.11.0\n  file: /srv/acme-api/.nvmrc: 20\n") in out
    assert "  log: journal: call journal unit=\"acme-jobs@<instance>.service\"\n" in out
    assert ("PM2 app acme-web (id 0), PM2 home /home/deploy/.pm2, daemon pid 900 of deploy, up 2 d 0 h, started at "
            "boot by systemd unit pm2-deploy.service\n") in out
    assert ("  state at the last `pm2 save` (/home/deploy/.pm2/dump.pm2, written 2026-12-04 18:00 UTC): online, "
            "3 restarts; pm2_status gives the live state\n  environment: API_TOKEN, NODE_ENV=production, PORT=3001, "
            "REDIS_URL\n") in out
    assert "  site: nginx site www.acme.example (/etc/nginx/sites-enabled/web:3) -> http://acme_web\n" in out
    assert ("Passenger app of apache site shop.acme.example (/home/acme/app/public/.htaccess)\n  start: app.js\n"
            "  root: /home/acme/nodeapp\n  node: /opt/alt/alt-nodejs20/root/usr/bin/node v20.x\n") in out
    assert "  file: /home/acme/nodeapp/package.json: shop; start: node app.js\n" in out
    assert ("Node.js process 1200 of deploy\n  runs as: deploy\n  start: npm start\n  root: /home/deploy/scratch\n"
            "  started from a login session (session-3.scope): it does not restart after a crash or at boot\n") in out
    assert out.endswith("proxy backends on this host that no Node.js application above answers (another server may):\n"
                        "  nginx site www.acme.example (/etc/nginx/sites-enabled/web:4) -> http://127.0.0.1:5000: "
                        "something listens there that is not a Node.js process of the login user\n"
                        "  nginx site www.acme.example (/etc/nginx/sites-enabled/web:5) -> http://127.0.0.1:6000: "
                        "nothing listens there\n")


def test_node_apps_reads_no_file_that_leads_out_of_its_directory(tools, node_host):
    node_host.links["/srv/acme-api/package.json"] = "/etc/acme/package.json"
    node_host.links["/home/deploy/.pm2/dump.pm2"] = "/root/.pm2/dump.pm2"
    node_host.files["/home/acme/nodeapp/package.json"] = '{"name": "shop", "x": "' + "y" * 300_000 + '"}'
    out = tools.node_apps("acme-prod")
    reads = [call for call in node_host.calls if "head -c" in call]
    assert reads and not any("/etc/acme" in call or "/root/.pm2" in call for call in reads)
    assert ("  file: package.json: not read: REFUSED: 'package.json' of '/srv/acme-api' resolves to "
            "'/etc/acme/package.json': only package.json, .nvmrc, .node-version directly inside the application "
            "root are read\n") in out
    assert "  note: REFUSED: 'dump.pm2' of '/home/deploy/.pm2' resolves to '/root/.pm2/dump.pm2'" in out
    assert "/home/acme/nodeapp/package.json: not valid JSON (or longer than the read limit)" in out


def test_node_apps_never_sends_a_path_holding_a_line_break(tools, node_host):
    node_host.files["/home/deploy/.pm2/dump.pm2"] = node_host.files["/home/deploy/.pm2/dump.pm2"].replace(
        '"pm_cwd": "/srv/acme-web"', '"pm_cwd": "/srv/new\\n/etc"')
    tools.node_apps("acme-prod")
    assert not any("/etc\n" in call or "\n/etc" in call or "/srv/new" in call for call in node_host.calls)


def test_node_apps_without_a_connection_or_a_web_configuration(tools, node_host):
    node_host.scripts[CONFIGURATION.render().text] = (2, "grep: /etc/nginx: Permission denied")
    out = tools.node_apps("acme-prod")
    assert "Passenger app of" not in out and "site:" not in out
    assert out.endswith("the nginx and Apache configuration could not be read: no site is joined to these "
                        "applications\n")
    node_host.scripts[DISCOVERY.render().text] = (255, "ssh: connect to host 203.0.113.10 port 22: timed out")
    assert tools.node_apps("acme-prod").startswith("exit 255\n")


def test_node_runtime(tools, host):
    host.scripts[RUNTIME.render().text] = (0, section("runtimes"))
    out = tools.node_runtime("acme-prod")
    assert host.calls == [RUNTIME.render().text]
    assert "  /usr/bin/node  v18.19.0  (system, owner root)\n    global packages: npm 9.2.0, pm2 5.3.1\n" in out


def journal_host(host, unit, scope="system", minutes=0, lines=200, output=""):
    host.scripts[NODE_UNITS.render().text] = (0, section("units"))
    values = {"unit": unit, "lines": lines, **({"minutes": minutes} if minutes else {})}
    script = JOURNAL[(scope, bool(minutes))].render(**values).text
    host.scripts[script] = (0, f"{SERVER_CLOCK}\n{output}")
    return script


JOURNAL_LINES = ("2026-12-05T09:58:00+0100 web1 node[812]: Error: connect ECONNREFUSED 127.0.0.1:5432\n"
                 "2026-12-05T09:59:00+0100 web1 node[812]: listening on 3000, DB_PASSWORD=hunter2\n"
                 "2026-12-05T09:59:30+0100 web1 node[812]: Error: connect ECONNREFUSED 127.0.0.1:5432\n")


def test_journal_of_a_node_service(tools, host):
    script = journal_host(host, "acme-api.service", output=JOURNAL_LINES)
    out = tools.journal("acme-prod", "acme-api.service")
    assert host.calls == [NODE_UNITS.render().text, script]
    assert "--unit=acme-api.service --lines=200 " in script
    assert out == ("journal of acme-api.service (system unit), server time 2026-12-05 10:00:00 (UTC+0100)\n\n"
                   + JOURNAL_LINES.replace("hunter2", "[REDACTED]"))


def test_journal_of_an_instance_of_a_user_template_since_minutes_and_grep(tools, host):
    script = journal_host(host, "acme-jobs@nightly.service", "user", minutes=30, lines=20_000, output=JOURNAL_LINES)
    out = tools.journal("acme-prod", "acme-jobs@nightly.service", lines=1, since_minutes=30, grep="econnrefused")
    assert "--user-unit=acme-jobs@nightly.service --since='30 min ago' --lines=20000 " in script
    assert out == ("journal of acme-jobs@nightly.service (user unit), server time 2026-12-05 10:00:00 (UTC+0100), "
                   "the last 30 minutes\nthe newest 1 of 2 lines that contain 'econnrefused'\n\n"
                   "2026-12-05T09:59:30+0100 web1 node[812]: Error: connect ECONNREFUSED 127.0.0.1:5432\n")
    journal_host(host, "acme-api.service", minutes=10080, lines=2000)
    assert tools.journal("acme-prod", "acme-api.service", lines=99_999, since_minutes=99_999).endswith(
        "the last 10080 minutes\n\n")
    assert "no line of the last 3 lines contains 'timeout'" in tools.journal(
        "acme-prod", "acme-jobs@nightly.service", lines=1, since_minutes=30, grep="timeout")


@pytest.mark.parametrize("unit", ["sshd.service", "--vacuum-size=1", "acme-api.service; reboot", "acme-api.service\n",
                                  "acme-jobs@.service", "*.service", "../acme-api.service"])
def test_journal_refuses_what_is_not_a_node_service(tools, host, unit):
    host.scripts[NODE_UNITS.render().text] = (0, section("units"))
    assert tools.journal("acme-prod", unit).startswith("REFUSED")
    assert host.calls == [NODE_UNITS.render().text]


def test_journal_failures_are_returned(tools, host):
    host.scripts[NODE_UNITS.render().text] = (255, "ssh: connect to host 203.0.113.10 port 22: timed out")
    assert tools.journal("acme-prod", "acme-api.service").startswith("exit 255\n")
    host.scripts[NODE_UNITS.render().text] = (0, section("units"))
    script = JOURNAL[("system", False)].render(unit="acme-api.service", lines=200).text
    host.scripts[script] = (1, "date: not found")
    assert tools.journal("acme-prod", "acme-api.service") == "exit 1\ndate: not found"


# A system service and a user service of the login user with the same name.
TWIN_UNITS = ("@@ units\n"
              "/etc/systemd/system/acme-api.service:1:[Service]\n"
              "/etc/systemd/system/acme-api.service:2:ExecStart=/usr/bin/node server.js\n"
              "/home/deploy/.config/systemd/user/acme-api.service:1:[Service]\n"
              "/home/deploy/.config/systemd/user/acme-api.service:2:ExecStart=/usr/bin/node server.js --dev\n")


def test_journal_of_a_name_that_is_both_a_system_and_a_user_service(tools, host):
    host.scripts[NODE_UNITS.render().text] = (0, TWIN_UNITS)
    system = JOURNAL[("system", False)].render(unit="acme-api.service", lines=20_000).text
    user = JOURNAL[("user", False)].render(unit="acme-api.service", lines=20_000).text
    host.scripts[system] = (0, f"{SERVER_CLOCK}\n{JOURNAL_LINES}")
    host.scripts[user] = (0, f"{SERVER_CLOCK}\n2026-12-05T09:59:50+0100 web1 node[1300]: Error: dev server crashed\n")
    out = tools.journal("acme-prod", "acme-api.service", lines=1, grep="error")
    assert host.calls == [NODE_UNITS.render().text, system, user]
    assert out == ("acme-api.service is both a system and a user service: the journal of each follows\n\n"
                   "journal of acme-api.service (system unit), server time 2026-12-05 10:00:00 (UTC+0100)\n"
                   "the newest 1 of 2 lines that contain 'error'\n\n"
                   "2026-12-05T09:59:30+0100 web1 node[812]: Error: connect ECONNREFUSED 127.0.0.1:5432\n\n"
                   "journal of acme-api.service (user unit), server time 2026-12-05 10:00:00 (UTC+0100)\n\n"
                   "2026-12-05T09:59:50+0100 web1 node[1300]: Error: dev server crashed\n")
    host.scripts[user] = (1, "Failed to connect to the user bus")
    assert tools.journal("acme-prod", "acme-api.service", lines=1, grep="error").endswith(
        "journal of acme-api.service (user unit) not read:\nexit 1\nFailed to connect to the user bus\n")
    host.scripts[system] = (255, "ssh: connect to host 203.0.113.10 port 22: timed out")
    assert tools.journal("acme-prod", "acme-api.service", lines=1, grep="error") == (
        "exit 255\nssh: connect to host 203.0.113.10 port 22: timed out")


PM2_MARKER = "@@0123456789abcdef"


def test_pm2_status_lists_the_live_apps_of_the_homes_that_answer(make_tools, host, monkeypatch):
    monkeypatch.setattr(node, "new_marker", lambda: PM2_MARKER)
    tools = make_tools(pm2_status=True)
    live = [{"pid": 901, "name": "acme-web", "pm_id": 0, "monit": {"memory": 125829120, "cpu": 0},
             "pm2_env": {"status": "online", "pm_uptime": 1764900000000, "restart_time": 3, "unstable_restarts": 0,
                         "exec_mode": "fork_mode", "pm_exec_path": "/srv/acme-web/server.js", "pm_cwd": "/srv/acme-web",
                         "args": ["--password=hunter2"], "env": {"PORT": "3001", "API_TOKEN": "s3cr3t-value"},
                         "API_TOKEN": "s3cr3t-value"}}]
    script = PM2_STATUS.render(marker=PM2_MARKER).text
    host.scripts[script] = (0, f"{PM2_MARKER} /home/deploy/.pm2\n>>>> In-memory PM2 is out-of-date, do:\n"
                               f"{json.dumps(live)}\n{PM2_MARKER} /home/acme/.pm2\n"
                               "not asked: this PM2 home belongs to another user than the login user\n"
                               f"{PM2_MARKER} /home/deploy/other/.pm2\n[PM2] Spawning PM2 daemon\n")
    out = tools.pm2_status("acme-prod")
    assert host.calls == [script]
    assert "hunter2" not in out and "s3cr3t-value" not in out
    assert ("PM2 home /home/deploy/.pm2\n  acme-web (id 0): online, pid 901, since 2025-12-05 02:00 UTC, 3 restarts "
            "(0 unstable), 120 MB, cpu 0%, fork mode\n    script /srv/acme-web/server.js --password=[REDACTED], cwd "
            "/srv/acme-web\n    environment: API_TOKEN, PORT=3001\n") in out
    assert ("PM2 home /home/acme/.pm2\n  not asked: this PM2 home belongs to another user than the login user\n"
            ) in out
    assert out.endswith("PM2 home /home/deploy/other/.pm2\n  pm2 jlist printed no list: [PM2] Spawning PM2 daemon\n")
    host.scripts[script] = (0, "")
    assert tools.pm2_status("acme-prod").startswith("NOT FOUND: no PM2 home")


def test_pm2_status_runs_jlist_only_after_checking_the_home_and_its_daemon():
    text = PM2_STATUS.render(marker=PM2_MARKER).text
    guards = text.index("[ ! -O \"$h\" ]"), text.index("*[!0-9]*"), text.index("[ ! -O \"/proc/$p\" ]"), \
        text.index("[ ! -S \"$h/rpc.sock\" ]")
    assert list(guards) == sorted(guards) and guards[-1] < text.index("pm2 jlist")
    assert "PM2_HOME=\"$h\" NODE_OPTIONS= pm2 jlist 2>&1" in text


def test_logs_lists_the_logs_the_node_applications_declare(tools, host):
    host.scripts[CONFIGURATION.render().text] = (0, NODE_CONFIGURATION)
    host.scripts[LOG_SOURCES.render().text] = (0, section("units") + section("pm2"))
    host.files.update(NODE_FILES)
    out_log = "/home/deploy/.pm2/logs/acme-web-out.log"
    declared = sorted([out_log, "/home/deploy/.pm2/logs/acme-web-error.log", "/home/deploy/.pm2/pm2.log",
                       "/var/log/acme/api.err.log"])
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


# -- failed reads ----------------------------------------------------------------------------------------------------

FAILURE = (255, "ssh: connect to host 203.0.113.10 port 22: timed out, token=abc123")
FAILED_REPLY = "exit 255\nssh: connect to host 203.0.113.10 port 22: timed out, token=[REDACTED]"


@pytest.mark.parametrize("tool, arguments, failing", [
    ("sites", {}, CONFIGURATION.render().text),
    ("php_effective", {"site": "acme.example"}, CONFIGURATION.render().text),
    ("logs", {}, CONFIGURATION.render().text),
    ("node_apps", {}, DISCOVERY.render().text),
    ("node_runtime", {}, RUNTIME.render().text),
    ("journal", {"unit": "acme-api.service"}, NODE_UNITS.render().text),
    ("pm2_status", {}, "pm2 jlist"),
    ("log_summary", {"path": "/var/log/app.log", "kind": "errors"}, "tail -n 5000 -- /var/log/app.log"),
    ("read_config_or_log", {"path": "/var/log/app.log", "since_minutes": 5}, "tail -n 20000 -- /var/log/app.log"),
    ("read_config_or_log", {"path": "/var/log/app.log", "from_line": 3}, "tail -n +3 -- /var/log/app.log"),
])
def test_a_tool_returns_the_failed_read_of_what_it_parses(tools, host, tool, arguments, failing):
    host.failing[failing] = FAILURE
    assert getattr(tools, tool)("acme-prod", **arguments) == FAILED_REPLY


def test_logs_returns_a_failed_listing(tools, host, site_configuration):
    host.scripts[CONFIGURATION.render().text] = (0, site_configuration)
    host.failing["stat -c '%Y|%s|%F|%n'"] = FAILURE
    assert tools.logs("acme-prod") == FAILED_REPLY


def test_php_effective_says_when_the_user_ini_cannot_be_read(tools, host, site_configuration):
    configure_acme(host, site_configuration)
    host.scripts[PER_DIRECTORY[".user.ini"].render(path="/var/www/acme/releases/42/public/.user.ini").text] = (
        2, "grep: /var/www/acme/releases/42/public/.user.ini: Permission denied")
    out = tools.php_effective("acme-prod", "acme.example", "memory_limit")
    assert ("\nnote: /var/www/acme/releases/42/public/.user.ini could not be read: grep: "
            "/var/www/acme/releases/42/public/.user.ini: Permission denied\n") in out


def test_node_apps_says_which_files_a_failed_read_left_out(tools, node_host):
    node_host.failing["head -c 262144"] = (2, "head: cannot open: Permission denied")
    out = tools.node_apps("acme-prod")
    assert "  file: package.json: not read: exit 2 head: cannot open: Permission denied\n" in out
    assert "  note: exit 2 head: cannot open: Permission denied\n" in out


@pytest.mark.skipif(shutil.which("sh") is None, reason="needs a local sh to parse the scripts")
@pytest.mark.parametrize("name, template", sorted(all_scripts().items()))
def test_every_script_parses_under_sh(name, template):
    """`sh -n` reads a script without running it: no command of the script starts, on any platform."""
    script = Script(template)
    text = script.render(**{placeholder: "/x" for placeholder in script.placeholders}).text
    parsed = subprocess.run(["sh", "-n", "-c", text], capture_output=True, text=True, timeout=20)
    assert parsed.returncode == 0, (name, parsed.stderr)


def run_sh_in(script: str, home) -> str:
    return subprocess.run(["sh", "-c", script], capture_output=True, text=True, timeout=60,
                          env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(home)}).stdout


@posix_sh
def test_discovery_script_runs_under_posix_sh(tmp_path):
    out = run_sh_in(DISCOVERY.render().text, tmp_path)
    assert [line for line in out.splitlines() if line in (
        "@@ processes", "@@ cgroups", "@@ links", "@@ listening", "@@ units", "@@ runtimes", "@@ pm2")] == [
        "@@ processes", "@@ cgroups", "@@ links", "@@ listening", "@@ units", "@@ runtimes", "@@ pm2"]
    found = nodeconfig.parse_discovery(out)
    assert found.login and found.login_home == str(tmp_path) and found.processes
    assert nodeconfig.parse_discovery(run_sh_in(LOG_SOURCES.render().text, tmp_path)).login == ""


@posix_sh
def test_batch_scripts_run_under_posix_sh(tmp_path):
    real = tmp_path / "real"
    (real / "public").mkdir(parents=True)
    (tmp_path / "link").symlink_to(real)
    (real / "package.json").write_text('{"name": "a"}')
    (real / "public" / ".htaccess").write_text("RewriteEngine On\nPassengerAppRoot /srv/a\nSetEnv DB_PASSWORD x\n")
    resolved = run_sh(RESOLVE_ALL.render(paths=f"{tmp_path}/link\n{tmp_path}/missing/x", marker="@@m").text)
    assert resolved.splitlines() == [f"@@m {tmp_path}/link", os.path.realpath(real), f"@@m {tmp_path}/missing/x"]
    paths = "\n".join([f"{real}/package.json", f"{real}/public/.htaccess", f"{real}/public", f"{real}/absent"])
    read = declared.documents(run_sh(READ_FILES.render(paths=paths, marker="@@m").text), "@@m")
    assert [(header.split(" ", 1)[1], body) for header, body in read] == [
        (f"{real}/package.json", '{"name": "a"}\n'), (f"{real}/public/.htaccess", "2:PassengerAppRoot /srv/a\n"),
        (f"{real}/public", ""), (f"{real}/absent", "")]
    assert read[0][0].split(" ")[0].isdigit() and read[3][0].startswith(" ")


@posix_sh
def test_pm2_status_script_asks_no_pm2_without_a_daemon_of_the_login_user(tmp_path):
    script = PM2_STATUS.render(marker="@@m").text
    assert run_sh_in(script, tmp_path) == ""
    (tmp_path / ".pm2").mkdir()
    assert run_sh_in(script, tmp_path) == (f"@@m {tmp_path}/.pm2\n"
                                           "not asked: no PM2 daemon runs from this home (no pid file)\n")
    (tmp_path / ".pm2" / "pm2.pid").write_text("999999999")
    assert run_sh_in(script, tmp_path).endswith("not asked: no PM2 daemon of the login user answers there\n")
