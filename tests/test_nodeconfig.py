"""nodeconfig.py without a host: processes, sockets, units, installations, PM2 dumps and lists, application files,
and the joins of node_apps."""
import json

import pytest
from conftest import NODE_CONFIGURATION, NODE_DISCOVERY, NODE_FILES

from servergate import nodeconfig, webconfig
from servergate.nodeconfig import File, Wanted


def discovery():
    return nodeconfig.parse_discovery(NODE_DISCOVERY)


def files(read=NODE_FILES):
    """What fetch gives node_apps when every file of `read` is accepted: of a .htaccess, its Passenger lines as
    `grep -n` prints them."""
    found = {}
    for path, body in read.items():
        directory, name = path.rsplit("/", 1)
        kind = "pm2" if name == "dump.pm2" else "docroot" if name == ".htaccess" else "app"
        if kind == "docroot":
            body = "".join(f"{number}:{line}\n" for number, line in enumerate(body.splitlines(), 1)
                           if line.lower().startswith("passenger"))
        found[Wanted(kind, directory, name)] = File(path, body, 1764871200)
    return found


def joined():
    found = discovery()
    configuration = webconfig.parse(NODE_CONFIGURATION)
    read = files()
    nodeconfig.read_dumps(found, read)
    return found, configuration, nodeconfig.applications(found, configuration, read)


def test_processes_get_their_unit_directory_binary_and_sockets():
    found = discovery()
    api = found.processes[812]
    assert (api.user, api.unit, api.cwd, api.exe) == ("deploy", "acme-api.service", "/srv/acme-api",
                                                      "/home/deploy/.nvm/versions/node/v20.11.1/bin/node")
    assert api.listens == ["127.0.0.1:3000", "/run/acme/ws.sock"] and api.is_node()
    other = found.processes[2000]
    assert (other.cwd, other.exe, other.listens, other.unit) == (None, None, [], "other.service")
    assert found.processes[1500].is_node() and found.processes[900].is_node()
    assert not found.processes[3000].is_node() and not found.processes[1201].is_node()
    assert not found.hidepid()
    assert nodeconfig.Socket("127.0.0.1:5000", ()) in found.sockets


def test_only_the_login_users_processes_is_hidepid():
    found = nodeconfig.parse_discovery("@@ processes\n  812 1 60 1024 deploy node server.js\n")
    assert found.hidepid()
    assert not nodeconfig.parse_discovery("@@ processes\n").hidepid()


def test_netstat_is_read_when_ss_is_missing():
    sockets = nodeconfig.parse_sockets(["Proto Recv-Q Send-Q Local Address Foreign Address State PID/Program name",
                                        "tcp 0 0 127.0.0.1:3000 0.0.0.0:* LISTEN 812/node",
                                        "tcp6 0 0 :::4000 :::* LISTEN -"])
    assert sockets == [nodeconfig.Socket("127.0.0.1:3000", (812,)), nodeconfig.Socket(":::4000", ())]


@pytest.mark.parametrize("path, unit", [
    ("/system.slice/acme-api.service", "acme-api.service"),
    ("/user.slice/user-1000.slice/user@1000.service/app.slice/acme-jobs@nightly.service", "acme-jobs@nightly.service"),
    ("/user.slice/user-1000.slice/session-3.scope", "session-3.scope"),
    ("/system.slice/docker-0123abcd.scope", "docker-0123abcd.scope"), ("/", None), ("/init.scope", "init.scope"),
])
def test_cgroup_unit(path, unit):
    assert nodeconfig.cgroup_unit(path) == unit


def test_units_take_their_drop_ins_and_continuations():
    units = {unit.name: unit for unit in discovery().units}
    api = units["acme-api.service"]
    assert api.files == ["/etc/systemd/system/acme-api.service", "/etc/systemd/system/acme-api.service.d/override.conf"]
    assert api.command == "/home/deploy/.nvm/versions/node/v20.11.1/bin/node server.js"
    assert api.environment() == {"NODE_ENV": "production", "PORT": "3000", "DB_PASSWORD": "hunter2",
                                 "LOG_LEVEL": "info"}
    assert api.sources["Environment"] == "/etc/systemd/system/acme-api.service.d/override.conf:2"
    assert api.scope == "system" and not api.is_pm2_daemon()
    assert units["pm2-deploy.service"].is_pm2_daemon()
    jobs = units["acme-jobs@.service"]
    assert jobs.scope == "user" and jobs.instance_of("acme-jobs@nightly.service") and not jobs.instance_of(None)


def test_an_empty_value_resets_a_list_as_systemd_does():
    lines = ["/etc/systemd/system/a.service:1:[Service]", "/etc/systemd/system/a.service:2:ExecStart=/usr/bin/true",
             "/etc/systemd/system/a.service.d/x.conf:1:[Service]", "/etc/systemd/system/a.service.d/x.conf:2:ExecStart=",
             "/etc/systemd/system/a.service.d/x.conf:3:ExecStart=/usr/bin/node /srv/a/main.js"]
    unit, = nodeconfig.parse_units(lines)
    assert unit.values("ExecStart") == ["/usr/bin/node /srv/a/main.js"]


@pytest.mark.parametrize("command, node", [
    ("/usr/bin/node /srv/app/server.js", True), ("-/usr/bin/env NODE_ENV=production node server.js", True),
    ("/usr/bin/npm run start", True), ("/home/deploy/.nvm/versions/node/v20.11.1/bin/pm2-runtime app.json", True),
    ("/srv/app/node_modules/.bin/next start -p 3000", True), ("/bin/sh -c 'cd /srv/app && exec npm start'", True),
    ("/usr/bin/python3 -m http.server", False), ("/bin/sh -c '/usr/local/bin/myapp --port 3000'", False),
    ("", False),
])
def test_runs_node(command, node):
    assert nodeconfig.runs_node(command) is node


def test_installations_their_versions_and_global_packages():
    found = discovery()
    assert (found.login, found.login_uid, found.login_home) == ("deploy", "1000", "/home/deploy")
    nvm, system, other = found.runtimes
    assert (nvm.version, nvm.source, nvm.on_path, nvm.owner) == ("v20.11.1", "nvm", True, "deploy")
    assert nvm.globals == {"npm": "10.2.4", "@acme/cli": "1.0.0"}
    assert (system.version, system.source, system.on_path) == ("v18.19.0", "system", False)
    assert system.globals == {"npm": "9.2.0", "pm2": "5.3.1"}
    assert (other.version, other.owner) == ("v16.20.2", "olduser")


@pytest.mark.parametrize("path, version", [
    ("/opt/plesk/node/20/bin/node", "v20.x"), ("/opt/alt/alt-nodejs18/root/usr/bin/node", "v18.x"),
    ("/opt/cpanel/ea-nodejs16/bin/node", "v16.x"), ("/usr/local/n/versions/node/22.1.0/bin/node", "v22.1.0"),
    ("/usr/bin/node", ""),
])
def test_a_version_read_from_the_path(path, version):
    assert nodeconfig.version_of(path, []) == version


def test_pm2_homes_from_the_daemon_the_unit_and_the_home_directories():
    found = discovery()
    assert list(found.pm2_homes) == ["/home/deploy/.pm2", "/home/olduser/.pm2"]
    deploy = found.pm2_homes["/home/deploy/.pm2"]
    assert deploy.daemon.pid == 900 and deploy.unit == "pm2-deploy.service"
    assert found.pm2_homes["/home/olduser/.pm2"].daemon is None
    assert nodeconfig.wanted_dumps(found) == [Wanted("pm2", "/home/deploy/.pm2", "dump.pm2"),
                                              Wanted("pm2", "/home/olduser/.pm2", "dump.pm2")]


def test_a_dump_gives_its_apps_and_a_missing_or_broken_one_says_why():
    found = discovery()
    read = files()
    read[Wanted("pm2", "/home/olduser/.pm2", "dump.pm2")] = File("/home/olduser/.pm2/dump.pm2", "[{oops")
    nodeconfig.read_dumps(found, read)
    app, = found.pm2_homes["/home/deploy/.pm2"].apps
    assert (app.name, app.pm_id, app.mode, app.script, app.cwd, app.status, app.restarts, app.live) == (
        "acme-web", 0, "fork", "/srv/acme-web/server.js", "/srv/acme-web", "online", 3, False)
    assert app.environment["PORT"] == "3001" and app.out_log == "/home/deploy/.pm2/logs/acme-web-out.log"
    assert found.pm2_homes["/home/olduser/.pm2"].note == "/home/olduser/.pm2/dump.pm2 could not be read as JSON"
    found = discovery()
    nodeconfig.read_dumps(found, {})
    assert found.pm2_homes["/home/deploy/.pm2"].note == "no readable dump.pm2: its applications are not known"


def test_a_jlist_entry_is_live():
    entry = {"pid": 901, "name": "acme-web", "pm_id": 0, "monit": {"memory": 125829120, "cpu": 1.5},
             "pm2_env": {"name": "acme-web", "status": "online", "exec_mode": "cluster_mode", "instances": 2,
                         "pm_uptime": 1764900000000, "restart_time": 1, "env": {"PORT": "3001"}}}
    app = nodeconfig.pm2_app("/home/deploy/.pm2", entry)
    assert (app.live, app.pid, app.memory, app.cpu, app.mode, app.instances, app.since) == (
        True, 901, 125829120, 1.5, "cluster", 2, 1764900000000)
    assert nodeconfig.json_list("In-memory PM2 is out-of-date, do:\n>>>> $ pm2 update\n[]\n") == []
    assert nodeconfig.json_list("[PM2] Spawning PM2 daemon\n") is None
    assert nodeconfig.json_list('{"not": "a list"}') is None


def test_environment_values_only_for_the_shown_names():
    shown = nodeconfig.shown_environment({"NODE_ENV": "production", "API_TOKEN": "x", "PORT": "3000",
                                          "PATH": "/usr/bin", "pm_id": "0", "SSH_CLIENT": "203.0.113.9"},
                                         inherited=True)
    assert shown == ["API_TOKEN", "NODE_ENV=production", "PORT=3000"]
    many = nodeconfig.shown_environment({f"VAR_{index:02}": "x" for index in range(45)})
    assert len(many) == 41 and many[-1] == "5 more"


@pytest.mark.parametrize("address, key", [
    ("127.0.0.1:3000", "tcp:local:3000"), ("*:3000", "tcp:local:3000"), ("[::]:3000", "tcp:local:3000"),
    ("[::ffff:127.0.0.1]:3000", "tcp:local:3000"), ("http://localhost:3000/api", "tcp:local:3000"),
    ("3000", "tcp:local:3000"), ("http://203.0.113.20:3000", "tcp:203.0.113.20:3000"),
    ("/run/app.sock", "unix:/run/app.sock"), ("http://unix:/run/app.sock:/uri", "unix:/run/app.sock"),
    ("unix:/run/app.sock|http://localhost/", "unix:/run/app.sock"), ("http://acme_web", None),
])
def test_address_key(address, key):
    assert nodeconfig.address_key(address) == key


def test_package_json_summary():
    assert nodeconfig.package_summary(NODE_FILES["/srv/acme-api/package.json"]) == (
        "acme-api 1.4.0; engines node >=20; start: node server.js; main server.js; 2 dependencies: express ^4.19.2, "
        "pg ^8.11.0")
    many = json.dumps({"dependencies": {f"dep{index}": "1" for index in range(32)}})
    assert nodeconfig.package_summary(many).endswith("dep29 1, and 2 more")
    assert nodeconfig.package_summary("{") == "not valid JSON (or longer than the read limit)"
    assert nodeconfig.package_summary("[]") == "not a JSON object"


def test_passenger_lines_of_a_htaccess():
    assert nodeconfig.passenger_lines('2:PassengerAppRoot "/home/acme/nodeapp"\n5:PassengerAppType node\n'
                                      "7:passengernodejs /opt/alt/alt-nodejs20/root/usr/bin/node\n") == {
        "app_root": "/home/acme/nodeapp", "app_type": "node", "nodejs": "/opt/alt/alt-nodejs20/root/usr/bin/node"}


def test_the_files_wanted_first_then_those_the_first_read_declares():
    found = discovery()
    configuration = webconfig.parse(NODE_CONFIGURATION)
    roots = nodeconfig.app_roots(found, configuration)
    assert roots == ["/srv/acme-api", "/srv/acme-web", "/srv/acme-cron", "/home/deploy/scratch",
                     "/var/www/vhosts/acme.example"]
    wanted = nodeconfig.wanted_files(found, configuration, roots)
    assert Wanted("docroot", "/home/acme/app/public", ".htaccess") in wanted
    assert Wanted("pm2", "/home/deploy/.pm2", "dump.pm2") in wanted and len(wanted) == 5 * 3 + 2 + 1
    read = files()
    nodeconfig.read_dumps(found, read)
    assert nodeconfig.later_roots(found, configuration, read) == ["/srv/acme-web", "/var/www/vhosts/acme.example",
                                                                  "/home/acme/nodeapp"]


def test_logs_the_units_and_the_pm2_apps_declare():
    found = discovery()
    nodeconfig.read_dumps(found, files())
    assert [(log.path, log.owner, log.source) for log in nodeconfig.declared_logs(found)] == [
        ("/var/log/acme/api.err.log", "standard error of systemd unit acme-api.service",
         "/etc/systemd/system/acme-api.service:13"),
        ("/home/deploy/.pm2/pm2.log", "log of the PM2 daemon of /home/deploy/.pm2: crashes and restarts of its apps",
         "/home/deploy/.pm2/dump.pm2"),
        ("/home/deploy/.pm2/logs/acme-web-out.log", "output of PM2 app acme-web (/home/deploy/.pm2)",
         "/home/deploy/.pm2/dump.pm2"),
        ("/home/deploy/.pm2/logs/acme-web-error.log", "error output of PM2 app acme-web (/home/deploy/.pm2)",
         "/home/deploy/.pm2/dump.pm2")]


def worker_unit(*lines: str) -> nodeconfig.Unit:
    """The system unit acme-worker.service, which starts node, with `lines` in its [Service] section from line 3."""
    file = "/etc/systemd/system/acme-worker.service"
    raws = [f"{file}:1:[Service]", f"{file}:2:ExecStart=/usr/bin/node worker.js"]
    return nodeconfig.parse_units(raws + [f"{file}:{number}:{line}" for number, line in enumerate(lines, 3)])[0]


WORKER_LOG = "append:/var/log/acme/worker.log"
BOTH = ("/var/log/acme/worker.log", "standard output and standard error", 3)


@pytest.mark.parametrize("lines, logs, journal", [
    ([], [], True),
    ([f"StandardOutput={WORKER_LOG}"], [BOTH], False),
    ([f"StandardOutput={WORKER_LOG}", "StandardError="], [BOTH], False),
    ([f"StandardOutput={WORKER_LOG}", "StandardError=inherit"], [BOTH], False),
    ([f"StandardOutput={WORKER_LOG}", f"StandardError={WORKER_LOG}"], [BOTH], False),
    ([f"StandardOutput={WORKER_LOG}", "StandardError=journal"],
     [("/var/log/acme/worker.log", "standard output", 3)], True),
    (["StandardError=append:/var/log/acme/worker.err.log"],
     [("/var/log/acme/worker.err.log", "standard error", 3)], True),
    ([f"StandardOutput={WORKER_LOG}", "StandardError=truncate:/var/log/acme/worker.err.log"],
     [("/var/log/acme/worker.log", "standard output", 3), ("/var/log/acme/worker.err.log", "standard error", 4)],
     False),
    ([f"StandardOutput={WORKER_LOG}", "StandardOutput="], [], True),
])
def test_standard_error_goes_where_standard_output_goes_unless_the_unit_says_otherwise(lines, logs, journal):
    """systemd's defaults: StandardOutput=journal, StandardError=inherit."""
    unit = worker_unit(*lines)
    assert nodeconfig.unit_logs(unit) == [
        (path, f"{label} of systemd unit acme-worker.service", f"/etc/systemd/system/acme-worker.service:{number}")
        for path, label, number in logs]
    assert nodeconfig.logs_to_journal(unit) is journal
    app_logs = nodeconfig.systemd_app(nodeconfig.Discovery(), unit, set()).logs
    assert any(log.startswith("journal: ") for log in app_logs) is journal


def test_each_process_belongs_to_one_application():
    _, _, apps = joined()
    owners = {}
    for app in apps:
        for process in app.processes:
            assert process.pid not in owners, (process.pid, owners.get(process.pid), app.title)
            owners[process.pid] = app.title
    assert owners[812].startswith("systemd unit acme-api.service")
    assert owners[901].startswith("PM2 app acme-web (id 0)")
    assert owners[950] == "processes of the PM2 daemon of /home/deploy/.pm2 that dump.pm2 does not list"
    assert owners[1500].startswith("Passenger app of apache site shop.acme.example")
    assert owners[1200] == owners[1202] == "Node.js process 1200 of deploy"
    assert owners[2000] == "Node.js process 2000 of www-data"
    assert 900 not in owners and 1201 not in owners


def test_a_terminal_shell_starts_a_new_application_and_a_command_line_shell_does_not():
    found = nodeconfig.parse_discovery(
        "@@ processes\n"
        "  100 1 9000 102400 deploy /home/deploy/.editor/node /home/deploy/.editor/server-main.js\n"
        "  101 100 9000 51200 deploy /home/deploy/.editor/node /home/deploy/.editor/bootstrap-fork --type=ptyHost\n"
        "  102 101 600 4096 deploy /bin/bash --init-file /home/deploy/.editor/shell-integration.sh\n"
        "  103 102 600 40960 deploy npm run dev\n"
        "  104 103 600 2048 deploy sh -c nuxt dev\n"
        "  105 104 600 81920 deploy node /srv/acme-web/node_modules/.bin/nuxt dev\n"
        "  106 102 300 2048 deploy bash -lc node worker.js\n"
        "  107 106 300 40960 deploy node worker.js\n")
    groups = {app.title: [process.pid for process in app.processes] for app in nodeconfig.process_apps(found, set())}
    assert groups == {"Node.js process 100 of deploy": [100, 101], "Node.js process 103 of deploy": [103, 105],
                      "Node.js process 107 of deploy": [107]}
    assert not nodeconfig.runs_a_command_line(found.processes[102])
    assert nodeconfig.runs_a_command_line(found.processes[104]) and nodeconfig.runs_a_command_line(found.processes[106])


def test_sites_are_joined_by_what_listens_then_by_what_is_presumed():
    found, _, apps = joined()
    api = next(app for app in apps if app.title.startswith("systemd unit acme-api.service"))
    assert api.keys == [("tcp:local:3000", "listening"), ("unix:/run/acme/ws.sock", "listening"),
                        ("tcp:local:3000", "PORT=3000 in its environment")]
    assert api.sites == ["nginx site api.acme.example (/etc/nginx/sites-enabled/api:3) -> http://127.0.0.1:3000",
                         "nginx site api.acme.example (/etc/nginx/sites-enabled/api:4) -> http://unix:/run/acme/ws.sock:/"]
    assert found.unanswered == [
        "nginx site www.acme.example (/etc/nginx/sites-enabled/web:4) -> http://127.0.0.1:5000: something listens "
        "there that is not a Node.js process of the login user",
        "nginx site www.acme.example (/etc/nginx/sites-enabled/web:5) -> http://127.0.0.1:6000: nothing listens there"]


def test_a_site_is_joined_by_a_presumed_port_when_nothing_listens():
    found = nodeconfig.parse_discovery(NODE_DISCOVERY.replace("pid=812,", "pid=99,"))
    configuration = webconfig.parse(NODE_CONFIGURATION)
    apps = nodeconfig.applications(found, configuration, {})
    api = next(app for app in apps if app.title.startswith("systemd unit acme-api.service"))
    assert api.sites == ["nginx site api.acme.example (/etc/nginx/sites-enabled/api:3) -> http://127.0.0.1:3000 "
                         "(presumed: PORT=3000 in its environment)"]


@pytest.mark.parametrize("unit, note", [
    (None, "no systemd unit in its cgroup: what started it is not known"),
    ("session-3.scope", "started from a login session (session-3.scope): it does not restart after a crash or at boot"),
    ("docker-0123.scope", "inside a container (docker-0123.scope): its files are inside the container image"),
    ("acme-api.service", "in systemd unit acme-api.service"),
    ("user@1000.service", "in systemd unit user@1000.service, whose ExecStart does not name node (a wrapper script, "
                          "or a unit file outside the directories read)"),
])
def test_what_runs_a_process_that_no_service_manager_claims(unit, note):
    assert nodeconfig.manager_note(discovery(), unit) == note


def test_describe_runtimes():
    out = nodeconfig.describe_runtimes(discovery())
    assert out.startswith("node on the login PATH of deploy: /home/deploy/.nvm/versions/node/v20.11.1/bin/node\n")
    assert ("  /home/deploy/.nvm/versions/node/v20.11.1/bin/node  v20.11.1  (nvm, owner deploy, on the login PATH)\n"
            "    global packages: @acme/cli 1.0.0, npm 10.2.4\n") in out
    assert "  /home/olduser/.nvm/versions/node/v16.20.2/bin/node  v16.20.2  (nvm, owner olduser)\n" in out
    assert nodeconfig.describe_runtimes(nodeconfig.Discovery()) == (
        "node on the login PATH of the login user: none\nno Node.js installation found in the usual places\n")


def test_describe_pm2_status():
    live = [{"pid": 901, "name": "acme-web", "pm_id": 0, "monit": {"memory": 125829120, "cpu": 1.5},
             "pm2_env": {"status": "online", "pm_uptime": 1764900000000, "restart_time": 1, "unstable_restarts": 0,
                         "exec_mode": "fork_mode", "node_version": "20.11.1", "pm_exec_path": "/srv/acme-web/server.js",
                         "pm_cwd": "/srv/acme-web", "pm_out_log_path": "/dev/null",
                         "pm_err_log_path": "/home/deploy/.pm2/logs/acme-web-error.log",
                         "env": {"PORT": "3001", "API_TOKEN": "[REDACTED]", "HOME": "/home/deploy"}}}]
    out = nodeconfig.describe_pm2_status({"/home/deploy/.pm2": live, "/home/acme/.pm2": "not asked: no PM2 daemon",
                                          "/srv/empty/.pm2": []})
    assert out == ("PM2 home /home/deploy/.pm2\n"
                   "  acme-web (id 0): online, pid 901, since 2025-12-05 02:00 UTC, 1 restarts (0 unstable), 120 MB, "
                   "cpu 1.5%, fork mode, node 20.11.1\n"
                   "    script /srv/acme-web/server.js, cwd /srv/acme-web\n"
                   "    logs /home/deploy/.pm2/logs/acme-web-error.log\n"
                   "    environment: API_TOKEN, PORT=3001\n\n"
                   "PM2 home /home/acme/.pm2\n  not asked: no PM2 daemon\n\n"
                   "PM2 home /srv/empty/.pm2\n  no application\n")
