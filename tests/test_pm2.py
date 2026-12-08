"""pm2.py without a host: the entries of dump.pm2 and of `pm2 jlist`."""
from servergate import pm2


def test_a_jlist_entry_is_live():
    entry = {"pid": 901, "name": "acme-web", "pm_id": 0, "monit": {"memory": 125829120, "cpu": 1.5},
             "pm2_env": {"name": "acme-web", "status": "online", "exec_mode": "cluster_mode", "instances": 2,
                         "pm_uptime": 1764900000000, "restart_time": 1, "env": {"PORT": "3001"}}}
    app = pm2.pm2_app("/home/deploy/.pm2", entry)
    assert (app.live, app.pid, app.memory, app.cpu, app.mode, app.instances, app.since) == (
        True, 901, 125829120, 1.5, "cluster", 2, 1764900000000)
    assert pm2.json_list("In-memory PM2 is out-of-date, do:\n>>>> $ pm2 update\n[]\n") == []
    assert pm2.json_list("[PM2] Spawning PM2 daemon\n") is None
    assert pm2.json_list('{"not": "a list"}') is None


def test_a_dump_entry_is_the_state_of_the_last_save():
    entry = {"name": "acme-web", "pm_id": 0, "exec_mode": "fork_mode", "args": ["--port", 3001],
             "pm_cwd": "/srv/acme-web", "env": {"PORT": 3001, "DEBUG": None}, "pm_uptime": "not a number"}
    app = pm2.pm2_app("/home/deploy/.pm2", entry)
    assert (app.live, app.pid, app.mode, app.args, app.cwd, app.since) == (
        False, None, "fork", "--port 3001", "/srv/acme-web", None)
    assert app.environment == {"PORT": "3001", "DEBUG": ""}
    assert pm2.pm2_app("/home/deploy/.pm2", {}).name == "(no name)"
