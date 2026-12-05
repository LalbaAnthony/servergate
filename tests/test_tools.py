"""The tools themselves: what they send, what they return, and what their scripts do under a real `sh`."""
import asyncio
import importlib
import inspect
import pkgutil
import re
import subprocess
import sys
import typing

import pytest

import servergate
from servergate.config import Config
from servergate.script import Script
from servergate.server import create_server
from servergate.tools import registered
from servergate.tools.active_lines import active_lines
from servergate.tools.hosts import OVERVIEW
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
                     "servergate.tools.sites.PER_DIRECTORY['.htaccess']"):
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
    base = ["host_overview", "list_dir", "list_hosts", "php_cli", "php_effective", "php_ini", "read_config_or_log",
            "sites", "system", "web_server_config"]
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
                                       "site", "directive"}, spec.name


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
