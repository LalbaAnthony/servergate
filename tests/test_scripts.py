"""Every remote script of the package: the write tripwire, `node` and `pm2` confined to `-v` and `jlist`, every
script parsed by `sh -n`, and the scripts run under a real local `sh`."""
import hashlib
import importlib
import json
import os
import pkgutil
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import servergate
from servergate import certificates, manifest, nodeconfig, packages, permissions, wpfiles
from servergate.output import redact, redact_documents
from servergate.script import Script
from servergate.ssh import RESOLVE_ALL
from servergate.tools import declared
from servergate.tools.active_lines import active_lines
from servergate.tools.declared import INCLUDE_MATCHES, INCLUDED_LINES, LOG_SOURCES, READ_FILES
from servergate.tools.deployed import (DEPENDENCY_LINES, MANIFEST, STAT_PATHS, UPLOADS_MATCHES, UPLOADS_WALK,
                                       WP_HEADERS, WP_MATCHES)
from servergate.tools.files import GZIP, READ_RANGE
from servergate.tools.hosts import OVERVIEW
from servergate.tools.logs import LOG_FILES
from servergate.tools.node import DISCOVERY, PM2_STATUS
from servergate.tools.reading import SCAN_FILE
from servergate.tools.sites import TLS_HANDSHAKES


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
                     "servergate.ssh.RESOLVE_ALL", "servergate.tools.declared.DISCOVERY", "servergate.tools.node.RUNTIME",
                     "servergate.tools.node.NODE_UNITS", "servergate.tools.declared.LOG_SOURCES",
                     "servergate.tools.declared.READ_FILES", "servergate.tools.node.PM2_STATUS",
                     "servergate.tools.node.JOURNAL[('system', True)]", "servergate.tools.node.JOURNAL[('user', False)]",
                     "servergate.tools.deployed.WP_MATCHES", "servergate.tools.deployed.WP_HEADERS",
                     "servergate.tools.deployed.UPLOADS_MATCHES", "servergate.tools.deployed.UPLOADS_WALK",
                     "servergate.tools.deployed.DEPENDENCY_LINES", "servergate.tools.deployed.STAT_PATHS",
                     "servergate.tools.deployed.MANIFEST", "servergate.tools.declared.INCLUDE_MATCHES",
                     "servergate.tools.declared.INCLUDED_LINES", "servergate.tools.sites.TLS_HANDSHAKES"):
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


# -- the deployed code (tools/deployed.py) ---------------------------------------------------------------------------

@posix_sh
def test_wordpress_scripts_find_and_read_only_the_header_lines(tmp_path):
    real = tmp_path / "releases" / "42"
    (real / "wp-includes").mkdir(parents=True)
    (real / "wp-includes" / "version.php").write_text("<?php\n$wp_db_version = 1;\n$wp_version = '6.7.1';\n")
    plugins = real / "wp-content" / "plugins"
    (plugins / "akismet").mkdir(parents=True)
    (plugins / "akismet" / "akismet.php").write_text("<?php\n/**\n * Plugin Name: Akismet\n * Version: 5.3\n"
                                                     " * Description: DB_PASSWORD=x\n */\n$secret = 1;\n")
    (plugins / "hello.php").write_text("<?php\n/* Plugin Name: Hello Dolly */\n")
    (real / "wp-content" / "themes" / "acme").mkdir(parents=True)
    (real / "wp-content" / "themes" / "acme" / "style.css").write_text("/*\nTheme Name: Acme\nVersion: 3.1\n*/\n")
    current = tmp_path / "current"
    current.symlink_to(real)
    out = run_sh(WP_MATCHES.render(directories=f"{current}\n{tmp_path}/absent", marker="@@m").text)
    found = declared.parse_expansions(out, "@@m", [str(current), f"{tmp_path}/absent"])
    resolved = os.path.realpath(real)
    assert list(found) == [str(current)] and found[str(current)].real == resolved
    assert found[str(current)].found == {
        "wp-includes/version.php": f"{resolved}/wp-includes/version.php",
        "wp-content/plugins/hello.php": f"{resolved}/wp-content/plugins/hello.php",
        "wp-content/plugins/akismet/akismet.php": f"{resolved}/wp-content/plugins/akismet/akismet.php",
        "wp-content/themes/acme/style.css": f"{resolved}/wp-content/themes/acme/style.css"}
    paths = list(found[str(current)].found.values())
    read = run_sh(WP_HEADERS.render(paths="\n".join(paths), marker="@@m").text)
    bodies = {header.split(" ", 1)[1]: body for header, body in declared.documents(read, "@@m")}
    assert wpfiles.wp_version(bodies[paths[0]]) == "6.7.1" and "wp_db_version" not in read
    assert wpfiles.header(bodies[paths[1]]) == {"plugin name": "Hello Dolly"}
    assert wpfiles.header(bodies[paths[2]]) == {"plugin name": "Akismet", "version": "5.3"}
    assert wpfiles.header(bodies[paths[3]]) == {"theme name": "Acme", "version": "3.1"}
    assert "DB_PASSWORD" not in read and "$secret" not in read


@posix_sh
def test_the_uploads_walk_lists_php_files_without_following_links(tmp_path):
    uploads = tmp_path / "uploads"
    (uploads / "2026" / "12").mkdir(parents=True)
    (uploads / "2026" / "12" / "photo.jpg").write_bytes(b"x")
    (uploads / "2026" / "12" / "x.PHP").write_text("<?php")
    (uploads / ".hidden").mkdir()
    (uploads / ".hidden" / "shell.phtml").write_text("<?php")
    (uploads / "link.php").symlink_to("/etc/passwd")
    (uploads / "elsewhere").symlink_to(tmp_path)
    deep = uploads.joinpath(*["d"] * 13)
    deep.mkdir(parents=True)
    (deep / "deep.php").write_text("x")
    docroot = tmp_path / "docroot"
    (docroot / "app").mkdir(parents=True)
    (docroot / "app" / "uploads").symlink_to(uploads)
    found = run_sh(UPLOADS_MATCHES.render(directories=str(docroot), marker="@@m").text)
    assert declared.parse_expansions(found, "@@m", [str(docroot)])[str(docroot)].found == {
        "app/uploads": os.path.realpath(uploads)}
    out = run_sh(UPLOADS_WALK.render(directories=f"{uploads}\n{tmp_path}/absent", marker="@@m").text)
    walks = wpfiles.parse_walks(out, "@@m")
    assert walks.clock is not None and not walks.stopped
    walk = walks.walks[str(uploads)]
    assert sorted((Path(path).name, link) for path, _, _, _, link in walk.php) == [
        ("link.php", True), ("shell.phtml", False), ("x.PHP", False)]
    assert walk.deep == [str(uploads.joinpath(*["d"] * 12))] and walk.entries and walk.entries > 15
    assert walks.walks[f"{tmp_path}/absent"].closed and "photo" not in out


@posix_sh
def test_the_dependency_lines_are_enough_to_read_each_lockfile(tmp_path):
    app = tmp_path / "app"
    (app / "vendor" / "composer").mkdir(parents=True)
    lock = {"_readme": ["This file locks the dependencies"], "content-hash": "x",
            "packages": [{"name": "laravel/framework", "version": "v11.9.2", "authors": [{"name": "Taylor"}],
                          "require": {"php": "^8.2"}},
                         {"name": "laravel/passport", "version": "v12.2.0"}],
            "packages-dev": [{"name": "fakerphp/faker", "version": "v1.23.1"}], "platform": {"php": "^8.2"}}
    (app / "composer.lock").write_text(json.dumps(lock, indent=4))
    installed = {"packages": lock["packages"] + lock["packages-dev"], "dev": True,
                 "dev-package-names": ["fakerphp/faker"]}
    (app / "vendor" / "composer" / "installed.json").write_text(json.dumps(installed, indent=4))
    npm = {"name": "acme", "lockfileVersion": 3, "packages": {
        "": {"name": "acme", "version": "1.0.0", "dependencies": {"express": "^4.18.2"}},
        "node_modules/express": {"version": "4.18.2", "resolved": "https://registry.npmjs.org/e.tgz"},
        "node_modules/jsonwebtoken": {"version": "9.0.2"}, "node_modules/@babel/core": {"version": "7.24.0"},
        "node_modules/express/node_modules/debug": {"version": "2.6.9"}}}
    (app / "package-lock.json").write_text(json.dumps(npm, indent=2))
    (app / "yarn.lock").write_text('# yarn lockfile v1\n\n\nexpress@^4.17.1, express@^4.18.0:\n  version "4.18.2"\n'
                                   '  resolved "https://registry.yarnpkg.com/e.tgz"\n  dependencies:\n'
                                   '    debug "2.6.9"\n\njsonwebtoken@^9.0.0:\n  version "9.0.2"\n')
    (app / "pnpm-lock.yaml").write_text("lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n"
                                        "      jsonwebtoken:\n        specifier: ^9.0.0\n        version: 9.0.2\n\n"
                                        "packages:\n\n  jsonwebtoken@9.0.2:\n    resolution: {integrity: sha512-x}\n")
    names = ["composer.lock", "vendor/composer/installed.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml"]
    out = run_sh(DEPENDENCY_LINES.render(paths="\n".join(f"{app}/{name}" for name in names), marker="@@m").text)
    bodies = {header.split(" ", 1)[1]: body for header, body in declared.documents(redact_documents(out, "@@m"), "@@m")}
    assert packages.parse_composer(bodies[f"{app}/composer.lock"]).sections == {
        "packages": {"laravel/framework": "v11.9.2", "laravel/passport": "v12.2.0"},
        "packages-dev": {"fakerphp/faker": "v1.23.1"}}
    composer = packages.parse_composer(bodies[f"{app}/vendor/composer/installed.json"])
    assert composer.dev is True and composer.dev_names == ["fakerphp/faker"] and len(composer.all()) == 3
    assert packages.parse_npm(bodies[f"{app}/package-lock.json"]).versions == {
        "express": "4.18.2", "jsonwebtoken": "9.0.2", "@babel/core": "7.24.0"}
    yarn = packages.parse_yarn(bodies[f"{app}/yarn.lock"])
    assert yarn.find("express", "^4.18.0") == "4.18.2" and yarn.find("jsonwebtoken", "^9.0.0") == "9.0.2"
    assert packages.parse_pnpm(bodies[f"{app}/pnpm-lock.yaml"]).versions == {"jsonwebtoken": "9.0.2"}
    assert "Taylor" not in out and "integrity" not in out and "This file locks" not in out


@posix_sh
def test_the_stat_of_each_component_and_the_groups_of_each_user(tmp_path):
    import pwd   # POSIX only, like this test
    user = pwd.getpwuid(os.getuid()).pw_name
    site = tmp_path / "site"
    (site / "public").mkdir(parents=True)
    (tmp_path / "current").symlink_to(site)
    closed = tmp_path / "closed"
    closed.mkdir()
    asked = [f"{tmp_path}/current/public", f"{tmp_path}/current/public/missing/x.log", f"{closed}/inside"]
    closed.chmod(0o000)
    try:
        out = run_sh(STAT_PATHS.render(paths="\n".join(asked), users=f"{user}\nno-such-user-x", marker="@@m").text)
    finally:
        closed.chmod(0o700)
    chains, groups = permissions.parse_stat(out, "@@m")
    public = chains[asked[0]]
    assert public.present and public.real == os.path.realpath(site / "public")
    assert [entry.path for entry in public.entries["existing"][:2]] == [asked[0], f"{tmp_path}/current"]
    assert public.entries["existing"][1].kind == "symbolic link" and public.entries["real"][-1].path == "/"
    assert all(entry.mode is not None for entry in public.entries["real"])
    missing = chains[asked[1]]
    assert missing.existing == asked[0] and not missing.present
    assert groups[user] and groups["no-such-user-x"] is None
    assert chains[asked[2]].hidden is (os.geteuid() != 0)


@posix_sh
def test_the_manifest_digests_what_drift_compares_and_skips_the_rest(tmp_path):
    app = tmp_path / "app"
    for path, data in {"index.php": b"<?php\n", "src/App.php": b"class App {}\n", "a b.txt": b"x\n",
                       ".htaccess": b"Options -Indexes\n", "storage/app/x.txt": b"y\n", ".env": b"SECRET=1\n",
                       "WP-CONFIG.php": b"<?php\n", "config/site.KEY": b"k\n", "vendor/autoload.php": b"v\n",
                       "storage/logs/laravel.log": b"l\n", "node_modules/a/index.js": b"n\n",
                       "web/app/uploads/a.jpg": b"u\n"}.items():
        (app / path).parent.mkdir(parents=True, exist_ok=True)
        (app / path).write_bytes(data)
    (app / "lib").symlink_to("/etc")
    out = run_sh(MANIFEST.render(directory=str(app), marker="@@m").text)
    host = manifest.parse_host(redact(out), "@@m", str(app))
    assert sorted(host.files) == [".htaccess", "a b.txt", "index.php", "src/App.php", "storage/app/x.txt"]
    assert host.files["index.php"] == (6, hashlib.sha256(b"<?php\n").hexdigest())
    assert host.links == ["lib"] and not host.unreadable and not host.masked and not host.stopped
    assert "SECRET" not in out and "WP-CONFIG" not in out and "site.KEY" not in out
    assert manifest.local_side(app).files == host.files


@posix_sh
def test_the_include_scripts_expand_resolve_and_read_under_posix_sh(tmp_path):
    snippets = tmp_path / "nginx dir" / "snippets"
    snippets.mkdir(parents=True)
    (snippets / "a.conf").write_text("# comment\ngzip on;\n\n  ; other\nclient_max_body_size 8m;\n")
    (tmp_path / "real.conf").write_text("x;\n")
    (snippets / "b.conf").symlink_to(tmp_path / "real.conf")
    (snippets / "dir.conf").mkdir()
    patterns = f"{snippets}/*.conf\n{tmp_path}/none/*.conf\n{snippets}/$(touch pwn).conf"
    out = run_sh(INCLUDE_MATCHES.render(patterns=patterns, marker="@@m").text)
    found = declared.parse_include_matches(redact(out), "@@m", patterns.split("\n"))
    assert found[f"{snippets}/*.conf"].found == [(f"{snippets}/a.conf", f"{snippets}/a.conf"),
                                                (f"{snippets}/b.conf", os.path.realpath(tmp_path / "real.conf")),
                                                (f"{snippets}/dir.conf", f"{snippets}/dir.conf")]
    assert found[f"{tmp_path}/none/*.conf"].found == [] and found[f"{snippets}/$(touch pwn).conf"].found == []
    assert not (Path.cwd() / "pwn").exists() and not (snippets / "pwn").exists()
    read = run_sh(INCLUDED_LINES.render(paths=f"{snippets}/a.conf\n{snippets}/dir.conf", marker="@@m").text)
    assert read.splitlines() == [f"{snippets}/a.conf:2:gzip on;", f"{snippets}/a.conf:5:client_max_body_size 8m;",
                                 f"@@m other {snippets}/dir.conf"]


FAKE_OPENSSL = """#!/bin/sh
case "$1" in
version) echo "$OPENSSL_VERSION";;
s_client) printf 'CONNECTED(00000003)\\n---\\nCertificate chain\\n 0 s:CN = %s\\n   i:CN = R3\\n   v:NotBefore: x\\n' "$5"
          printf -- '-----BEGIN CERTIFICATE-----\\nMIIB\\n-----END CERTIFICATE-----\\nVerify return code: 21 (x)\\n'
          echo "args: $*" ;;
x509) cat >/dev/null; printf 'subject=CN = acme.example\\nissuer=CN = R3\\nnotBefore=Dec  1 12:00:00 2026 GMT\\n'
      printf 'notAfter=Mar  1 12:00:00 2027 GMT\\nX509v3 Subject Alternative Name: \\n    DNS:acme.example\\n';;
esac
"""


@posix_sh
@pytest.mark.parametrize("version, handshakes", [("OpenSSL 3.0.13 30 Jan 2024", 1), ("OpenSSL 1.0.2k-fips", 0)])
def test_the_handshake_script_runs_only_with_openssl_1_1_1_or_later(tmp_path, version, handshakes):
    binaries = tmp_path / "bin"
    binaries.mkdir()
    (binaries / "openssl").write_text(FAKE_OPENSSL)
    (binaries / "openssl").chmod(0o755)
    script = TLS_HANDSHAKES.render(targets="acme.example|127.0.0.1|443", marker="@@m").text
    out = subprocess.run(["sh", "-c", script], capture_output=True, text=True, timeout=30, env={
        "PATH": f"{binaries}:{os.environ.get('PATH', '/usr/bin:/bin')}", "HOME": str(tmp_path),
        "OPENSSL_VERSION": version}).stdout
    report = certificates.parse(out, "@@m")
    assert report.openssl == version and report.clock is not None
    assert len(report.handshakes) == handshakes and "args:" not in out and "BEGIN CERTIFICATE" not in out
    if handshakes:
        shake = report.handshakes["acme.example|127.0.0.1|443"]
        assert shake.rc == 0 and shake.chain == [["CN = acme.example", "CN = R3"]] and shake.verify == "21 (x)"
        assert shake.names == ["acme.example"] and shake.not_after == "Mar  1 12:00:00 2027 GMT"
    assert list(tmp_path.iterdir()) == [binaries]   # nothing written in HOME: no ~/.rnd
