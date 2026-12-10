"""tools/node.py: node_apps, node_runtime, journal and pm2_status."""
import json

import pytest
from conftest import SERVER_CLOCK, section

from servergate.tools import node
from servergate.tools.declared import CONFIGURATION
from servergate.tools.node import DISCOVERY, JOURNAL, JOURNAL_UNITS, PM2_STATUS, RUNTIME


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
            "'/etc/acme/package.json': only package.json, .nvmrc, .node-version and the lockfiles of npm, yarn and "
            "pnpm at their place under the application root are read\n") in out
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
    host.scripts[JOURNAL_UNITS.render().text] = (0, section("units"))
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
    assert host.calls == [JOURNAL_UNITS.render().text, script]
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
    host.scripts[JOURNAL_UNITS.render().text] = (0, section("units"))
    assert tools.journal("acme-prod", unit).startswith("REFUSED")
    assert host.calls == [JOURNAL_UNITS.render().text]


SERVICE_FILES = ("@@ services\n"
                 "php8.3-fpm.service|/lib/systemd/system/php8.3-fpm.service\n"
                 "mysql.service|/lib/systemd/system/mariadb.service\n"
                 "mariadb.service|/lib/systemd/system/mariadb.service\n"
                 "memcached.service|/dev/null\n")


def test_journal_of_a_service_behind_the_websites_and_of_the_unit_an_alias_names(tools, host):
    host.scripts[JOURNAL_UNITS.render().text] = (0, section("units") + SERVICE_FILES)
    fpm = JOURNAL[("system", False)].render(unit="php8.3-fpm.service", lines=200).text
    host.scripts[fpm] = (0, f"{SERVER_CLOCK}\n2026-12-05T09:59:00+0100 web1 php-fpm8.3[901]: WARNING: [pool acme] "
                            "server reached pm.max_children setting (10)\n")
    assert "server reached pm.max_children" in tools.journal("acme-prod", "php8.3-fpm.service")
    mariadb = JOURNAL[("system", False)].render(unit="mariadb.service", lines=200).text
    host.scripts[mariadb] = (0, f"{SERVER_CLOCK}\n")
    out = tools.journal("acme-prod", "mysql.service")
    assert host.calls[-2:] == [JOURNAL_UNITS.render().text, mariadb]
    assert out.startswith("mysql.service is an alias of mariadb.service: the journal of mariadb.service follows\n\n"
                          "journal of mariadb.service (system unit)")


def test_journal_of_a_masked_or_absent_service(tools, host):
    host.scripts[JOURNAL_UNITS.render().text] = (0, section("units") + SERVICE_FILES)
    assert tools.journal("acme-prod", "memcached.service").startswith("NOT FOUND: 'memcached.service' is masked")
    refused = tools.journal("acme-prod", "redis-server.service")
    assert refused.startswith("REFUSED: 'redis-server.service' is neither") and "mariadb.service" in refused
    assert tools.journal("acme-prod", "sshd.service").startswith("REFUSED")
    assert host.calls == [JOURNAL_UNITS.render().text] * 3


def test_journal_failures_are_returned(tools, host):
    host.scripts[JOURNAL_UNITS.render().text] = (255, "ssh: connect to host 203.0.113.10 port 22: timed out")
    assert tools.journal("acme-prod", "acme-api.service").startswith("exit 255\n")
    host.scripts[JOURNAL_UNITS.render().text] = (0, section("units"))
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
    host.scripts[JOURNAL_UNITS.render().text] = (0, TWIN_UNITS)
    system = JOURNAL[("system", False)].render(unit="acme-api.service", lines=20_000).text
    user = JOURNAL[("user", False)].render(unit="acme-api.service", lines=20_000).text
    host.scripts[system] = (0, f"{SERVER_CLOCK}\n{JOURNAL_LINES}")
    host.scripts[user] = (0, f"{SERVER_CLOCK}\n2026-12-05T09:59:50+0100 web1 node[1300]: Error: dev server crashed\n")
    out = tools.journal("acme-prod", "acme-api.service", lines=1, grep="error")
    assert host.calls == [JOURNAL_UNITS.render().text, system, user]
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


def test_node_apps_says_which_files_a_failed_read_left_out(tools, node_host):
    node_host.failing["head -c 262144"] = (2, "head: cannot open: Permission denied")
    out = tools.node_apps("acme-prod")
    assert "  file: package.json: not read: exit 2 head: cannot open: Permission denied\n" in out
    assert "  note: exit 2 head: cannot open: Permission denied\n" in out
