"""The tools themselves: what they send, what they return, and what their scripts do under a real `sh`."""
import asyncio
import re
import subprocess
import sys

import pytest

from servergate import tools as tools_module
from servergate.config import Config
from servergate.tools import ACTIVE_LINES, OVERVIEW, PHP_CLI, PHP_INI_FILES, SYSTEM, WEB_SERVER, create_server, keep

posix_sh = pytest.mark.skipif(sys.platform == "win32", reason="runs the remote scripts under a local POSIX sh")


def all_scripts() -> dict[str, str]:
    scripts = {"overview": OVERVIEW, **{f"system.{k}": v for k, v in SYSTEM.items()},
               **{f"php_cli.{k}": v for k, v in PHP_CLI.items()}, **{f"web.{k}": v for k, v in WEB_SERVER.items()}}
    scripts.update({f"php_ini.{k}": ACTIVE_LINES.format(files=v, what="x") for k, v in PHP_INI_FILES.items()})
    return scripts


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
    script = ACTIVE_LINES.format(files=PHP_INI_FILES["fpm"], what="no readable PHP fpm ini file on this host")
    host.scripts[script] = (0, "/etc/php/8.3/fpm/php.ini:445:memory_limit = 128M\n"
                               "/etc/php/8.3/fpm/pool.d/www.conf:28:user = www-data\n"
                               "/etc/php/8.3/fpm/pool.d/www.conf:400:php_admin_value[memory_limit] = 512M\n")
    assert tools.php_ini("acme-prod", "fpm", grep="memory_limit").splitlines() == [
        "/etc/php/8.3/fpm/php.ini:445:memory_limit = 128M",
        "/etc/php/8.3/fpm/pool.d/www.conf:400:php_admin_value[memory_limit] = 512M"]


def test_missing_web_server_is_said_not_shown_as_empty(tools, host):
    host.scripts[WEB_SERVER["nginx"]] = (0, "NOT FOUND: no readable nginx configuration under /etc/nginx on this host\n")
    assert tools.web_server_config("acme-prod", "nginx").startswith("NOT FOUND")
    assert tools.web_server_config("acme-prod", "nginx", grep="server_name").startswith("NOT FOUND")


def test_keep_reports_an_empty_filter_and_passes_status_lines():
    assert keep("a\nb\n", "") == "a\nb\n"
    assert keep("alpha\nbeta", "zzz") == "no line contains 'zzz'"
    assert keep("exit 127\nsh: php: not found", "memory") == "exit 127"
    assert keep("REFUSED: nope", "memory") == "REFUSED: nope"


def test_output_is_redacted_and_clipped(tools, host):
    host.scripts["crontab -l 2>&1"] = (0, "0 3 * * * backup --password=hunter2\n" + "x" * 70_000)
    out = tools.system("acme-prod", "crontab")
    assert "hunter2" not in out and "--password=[REDACTED]" in out
    assert len(out) < 61_000 and "[truncated" in out


def tool_names(config: Config) -> list[str]:
    return sorted(tool.name for tool in asyncio.run(create_server(config).list_tools()))


def test_server_exposes_the_tools_and_wordpress_only_when_configured():
    base = ["host_overview", "list_dir", "list_hosts", "php_cli", "php_ini", "read_config_or_log", "system",
            "web_server_config"]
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
    out = run_sh(ACTIVE_LINES.format(files=f"{tmp_path}/php.ini {tmp_path}/*.conf {tmp_path}/absent/*.ini", what="x"))
    assert out.splitlines() == [f"{tmp_path}/php.ini:3:memory_limit = 128M", f"{tmp_path}/php.ini:5:[PHP]",
                                f"{tmp_path}/pool.conf:1:php_admin_value[memory_limit] = 512M"]


@posix_sh
def test_active_lines_script_says_when_nothing_is_there(tmp_path):
    out = run_sh(ACTIVE_LINES.format(files=f"{tmp_path}/nginx.conf {tmp_path}/conf.d/*.conf", what="no nginx here"))
    assert out == "NOT FOUND: no nginx here\n"


@posix_sh
def test_overview_script_runs_under_posix_sh():
    out = run_sh(OVERVIEW)
    assert out.startswith("os: ") and "\nkernel: " in out and "\nlogin user: " in out


def test_tool_module_has_no_free_command_parameter():
    """No tool takes a parameter that could carry a command."""
    import inspect
    for name in tools_module.TOOL_NAMES + ("wordpress",):
        parameters = set(inspect.signature(getattr(tools_module.Tools, name)).parameters) - {"self"}
        assert parameters <= {"host", "what", "grep", "sapi", "server", "path", "tail_lines", "docroot"}, name
