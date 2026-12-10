"""systemd.py without a host: unit files and their drop-ins, continuations, where a unit's output goes, the unit of a
cgroup."""
import pytest
from conftest import NODE_DISCOVERY, WORKER_LOG, worker_unit

from servergate import confparse, systemd


@pytest.mark.parametrize("path, unit", [
    ("/system.slice/acme-api.service", "acme-api.service"),
    ("/user.slice/user-1000.slice/user@1000.service/app.slice/acme-jobs@nightly.service", "acme-jobs@nightly.service"),
    ("/user.slice/user-1000.slice/session-3.scope", "session-3.scope"),
    ("/system.slice/docker-0123abcd.scope", "docker-0123abcd.scope"), ("/", None), ("/init.scope", "init.scope"),
])
def test_cgroup_unit(path, unit):
    assert systemd.cgroup_unit(path) == unit


def test_service_files_name_the_unit_each_one_resolves_to():
    assert systemd.service_files([
        "mysql.service|/lib/systemd/system/mariadb.service", "mariadb.service|/lib/systemd/system/mariadb.service",
        "memcached.service|/dev/null", "nginx.service|/etc/systemd/system/nginx.service",
        "nginx.service|/lib/systemd/system/nginx.service", "redis.service|", "broken", "x.socket|/lib/x.socket",
    ]) == {"mysql.service": "mariadb.service", "mariadb.service": "mariadb.service", "memcached.service": "/dev/null",
           "nginx.service": "nginx.service"}


def test_units_take_their_drop_ins_and_continuations():
    units = {unit.name: unit for unit in systemd.parse_units(confparse.sections(NODE_DISCOVERY)["units"])}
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
    unit, = systemd.parse_units(lines)
    assert unit.values("ExecStart") == ["/usr/bin/node /srv/a/main.js"]


@pytest.mark.parametrize("command, words", [
    ("-/usr/bin/env NODE_ENV=production -i node server.js", ["node", "server.js"]),
    ("@/usr/bin/node node-worker --port 3000", ["/usr/bin/node", "node-worker", "--port", "3000"]),
    ("/bin/sh -c 'cd /srv/app && npm start'", ["/bin/sh", "-c", "cd /srv/app && npm start"]),
    ("/usr/bin/node 'unbalanced", ["/usr/bin/node", "'unbalanced"]),
])
def test_command_words_drop_the_prefixes_and_env(command, words):
    assert systemd.command_words(command) == words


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
    assert systemd.unit_logs(unit) == [
        (path, f"{label} of systemd unit acme-worker.service", f"/etc/systemd/system/acme-worker.service:{number}")
        for path, label, number in logs]
    assert systemd.logs_to_journal(unit) is journal


@pytest.mark.parametrize("unit, name", [
    ("acme-api.service", "acme-api.service"), ("acme-jobs@.service", "acme-jobs@<instance>.service"),
    ("acme-jobs@nightly.service", "acme-jobs@nightly.service"),
])
def test_journal_name(unit, name):
    assert systemd.journal_name(unit) == name
