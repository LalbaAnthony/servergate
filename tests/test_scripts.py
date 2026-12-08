"""Every remote script of the package: the write tripwire, `node` and `pm2` confined to `-v` and `jlist`, every
script parsed by `sh -n`, and the scripts run under a real local `sh`."""
import importlib
import os
import pkgutil
import re
import shutil
import subprocess
import sys

import pytest

import servergate
from servergate import nodeconfig
from servergate.script import Script
from servergate.ssh import RESOLVE_ALL
from servergate.tools import declared
from servergate.tools.active_lines import active_lines
from servergate.tools.declared import LOG_SOURCES, READ_FILES
from servergate.tools.files import GZIP, READ_RANGE
from servergate.tools.hosts import OVERVIEW
from servergate.tools.logs import LOG_FILES
from servergate.tools.node import DISCOVERY, PM2_STATUS
from servergate.tools.reading import SCAN_FILE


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


def test_pm2_status_runs_jlist_only_after_checking_the_home_and_its_daemon():
    text = PM2_STATUS.render(marker="@@m").text
    guards = text.index("[ ! -O \"$h\" ]"), text.index("*[!0-9]*"), text.index("[ ! -O \"/proc/$p\" ]"), \
        text.index("[ ! -S \"$h/rpc.sock\" ]")
    assert list(guards) == sorted(guards) and guards[-1] < text.index("pm2 jlist")
    assert "PM2_HOME=\"$h\" NODE_OPTIONS= pm2 jlist 2>&1" in text


def test_overview_keeps_the_shell_parameter_expansions():
    """Its braces are doubled for str.format: rendered, the script has the shell's own syntax."""
    text = OVERVIEW.render().text
    assert "${tz:-unknown}" in text and "${p#*:}" in text and "${p%%:*}" in text and "{{" not in text
    assert "plesk:/usr/local/psa" in text and text.splitlines()[0].startswith('echo "os: ')


@pytest.mark.skipif(shutil.which("sh") is None, reason="needs a local sh to parse the scripts")
@pytest.mark.parametrize("name, template", sorted(all_scripts().items()))
def test_every_script_parses_under_sh(name, template):
    """`sh -n` reads a script without running it: no command of the script starts, on any platform."""
    script = Script(template)
    text = script.render(**{placeholder: "/x" for placeholder in script.placeholders}).text
    parsed = subprocess.run(["sh", "-n", "-c", text], capture_output=True, text=True, timeout=20)
    assert parsed.returncode == 0, (name, parsed.stderr)


def run_sh(script: str) -> str:
    return subprocess.run(["sh", "-c", script], capture_output=True, text=True, timeout=20).stdout


def run_sh_in(script: str, home) -> str:
    return subprocess.run(["sh", "-c", script], capture_output=True, text=True, timeout=60,
                          env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(home)}).stdout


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
