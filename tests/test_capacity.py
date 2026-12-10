"""capacity.py without a host: the memory, PSI, the OOM kills of the kernel messages and what ran them, the PHP-FPM
pools against the memory."""
from datetime import datetime, timedelta, timezone

import pytest
from conftest import NODE_DISCOVERY, SERVER_CLOCK, SITE_CONFIGURATION

from servergate import capacity, confparse, logparse, nodeconfig, systemd, webconfig

CLOCK = logparse.read_clock(f"{SERVER_CLOCK}\n")[0]

JOURNAL = """\
2026-12-05T09:12:01+0100 acme-prod kernel: php-fpm8.3 invoked oom-killer: gfp_mask=0x140cca(GFP_HIGHUSER_MOVABLE|__GFP_COMP), order=0, oom_score_adj=0
2026-12-05T09:12:01+0100 acme-prod kernel: oom-kill:constraint=CONSTRAINT_NONE,nodemask=(null),cpuset=/,mems_allowed=0,global_oom,task_memcg=/system.slice/php8.3-fpm.service,task=php-fpm8.3,pid=4242,uid=1001
2026-12-05T09:12:01+0100 acme-prod kernel: Out of memory: Killed process 4242 (php-fpm8.3) total-vm:812345kB, anon-rss:402400kB, file-rss:0kB, shmem-rss:20480kB, UID:1001 pgtables:1200kB oom_score_adj:0
2026-12-05T09:40:00+0100 acme-prod kernel: oom-kill:constraint=CONSTRAINT_MEMCG,nodemask=(null),cpuset=/,mems_allowed=0,oom_memcg=/system.slice/acme-api.service,task_memcg=/system.slice/acme-api.service,task=node,pid=812,uid=1000
2026-12-05T09:40:00+0100 acme-prod kernel: Memory cgroup out of memory: Killed process 812 (node) total-vm:1200000kB, anon-rss:510000kB, file-rss:0kB, shmem-rss:0kB, UID:1000 pgtables:2000kB oom_score_adj:0
"""
CLOSED_JOURNAL = ("Hint: You are currently not seeing messages from other users and the system.\n"
                  "      Users in groups 'adm', 'systemd-journal' can see all messages.\n")
DMESG = ("[ 3600.500000] Out of memory: Killed process 4242 (php-fpm8.3) total-vm:812345kB, anon-rss:402400kB, "
         "file-rss:0kB, shmem-rss:0kB, UID:1001 pgtables:1200kB oom_score_adj:0\n")
PRESSURE = """\
cpu some avg10=0.50 avg60=1.20 avg300=0.80 total=123456
cpu full avg10=0.00 avg60=0.00 avg300=0.00 total=0
memory some avg10=15.00 avg60=12.50 avg300=4.00 total=999
memory full avg10=8.00 avg60=6.00 avg300=2.00 total=500
io some avg10=1.00 avg60=0.50 avg300=0.20 total=100
io full avg10=0.50 avg60=0.20 avg300=0.10 total=50
"""
MEMINFO = "MemTotal:        2048000 kB\nMemAvailable:     512000 kB\nSwapTotal:             0 kB\nSwapFree: 0 kB\n"
PROCESSES = """\
@@ processes
    PID    PPID  ELAPSED   RSS USER                             COMMAND
      1       0   86400  12288 root                             /sbin/init
    901       1   86400  30000 root                             php-fpm: master process (/etc/php/8.3/fpm/php-fpm.conf)
    911     901    3600  81920 acme                             php-fpm: pool acme
    912     901    3600 122880 acme                             php-fpm: pool acme
    913     901    3600  40960 www-data                         php-fpm: pool www
    920     901    3600  20480 root                             php-fpm: pool ghost
   1000       1   86400 1048576 mysql                           /usr/sbin/mariadbd
   1100       1   86400   4096 www-data                         nginx: worker process
   1200       1   86400 204800 deploy                           node /srv/acme-api/server.js
"""


def configuration() -> webconfig.Configuration:
    return webconfig.parse(SITE_CONFIGURATION)


def node_units() -> list[systemd.Unit]:
    units = systemd.parse_units(confparse.sections(NODE_DISCOVERY)["units"])
    return [unit for unit in units if nodeconfig.runs_node(unit.command or "")]


def owners() -> capacity.Owners:
    return capacity.Owners({1001: "acme", 1000: "deploy", 33: "www-data"}, configuration().pools, node_units(), False)


def test_memory_and_its_description():
    memory = capacity.parse_meminfo(MEMINFO.splitlines())
    assert (memory.total, memory.available, memory.swap_total) == (2048000, 512000, 0)
    assert memory.describe() == "memory: 2000 MB total, 500 MB available; no swap"
    assert capacity.parse_meminfo([]).describe() == "memory: /proc/meminfo was not read"
    assert capacity.size(20 * 1048576) == "20.0 GB"


def test_pressure_names_what_passes_its_threshold():
    described = capacity.parse_pressure(PRESSURE.splitlines()).describe()
    assert described[1] == "  memory: some 15.00% 12.50% 4.00%; full 8.00% 6.00% 2.00%"
    assert described[-1] == "  reading: under pressure: memory some 12.50% over 60 s, memory full 6.00% over 60 s"


@pytest.mark.parametrize("lines, says", [
    (["cpu absent", "memory absent", "io absent"], "/proc/pressure is missing"),
    (["cpu cat: /proc/pressure/cpu: Operation not supported", "memory cat: /proc/pressure/memory: Operation not "
      "supported", "io cat: /proc/pressure/io: Operation not supported"], "disabled in this kernel (boot it with psi=1"),
    (["cpu cat: /proc/pressure/cpu: Permission denied"], "not read: Permission denied"),
])
def test_pressure_says_why_it_is_missing(lines, says):
    assert says in capacity.parse_pressure(lines).describe()[0]


def test_the_kills_of_the_journal_with_their_cgroup_uid_memory_and_invoker():
    kills = capacity.kills_of(capacity.journal_messages(JOURNAL.splitlines(), CLOCK))
    assert [(kill.pid, kill.program, kill.uid, kill.unit, kill.limit, kill.rss, kill.invoked_by) for kill in kills] == [
        (4242, "php-fpm8.3", 1001, "php8.3-fpm.service", None, 402400, "php-fpm8.3"),
        (812, "node", 1000, "acme-api.service", "/system.slice/acme-api.service", 510000, "")]
    assert kills[0].when == datetime(2026, 12, 5, 8, 12, 1, tzinfo=timezone.utc)


def test_a_killed_line_alone_or_an_oom_kill_line_alone_is_a_kill():
    kills = capacity.kills_of([(None, "Killed process 77 (convert) total-vm:100kB, anon-rss:64kB, UID:0"),
                               (None, "oom-kill:constraint=CONSTRAINT_NONE,task=php,pid=78,uid=33")])
    assert [(kill.pid, kill.program, kill.uid, kill.rss) for kill in kills] == [(77, "convert", 0, 64),
                                                                               (78, "php", 33, None)]


@pytest.mark.parametrize("kill, owner", [
    (capacity.Kill(None, 1, "php-fpm8.3", uid=1001), "PHP-FPM pool acme (PHP 8.3), which runs as acme "
                                                     "(/etc/php/8.3/fpm/pool.d/acme.conf:1)"),
    (capacity.Kill(None, 1, "php-fpm", uid=1001, unit="php8.3-fpm.service"), "PHP-FPM pool acme (PHP 8.3)"),
    (capacity.Kill(None, 1, "php-fpm8.2", uid=1001), "PHP-FPM 8.2, user acme: no pool of the configuration read "
                                                     "runs as acme"),
    (capacity.Kill(None, 1, "node", unit="acme-api.service"), "the Node.js application of systemd unit "
                                                              "acme-api.service"),
    (capacity.Kill(None, 1, "node", unit="pm2-deploy.service"), "an application of the PM2 daemon of systemd unit "
                                                                "pm2-deploy.service"),
    (capacity.Kill(None, 1, "node", uid=1000, unit="session-3.scope"), "a Node.js process (started from a login "
                                                                       "session (session-3.scope), user deploy)"),
    (capacity.Kill(None, 1, "apache2"), "Apache"),
    (capacity.Kill(None, 1, "mariadbd", uid=999, unit="mariadb.service"), "mariadbd (systemd unit mariadb.service)"),
])
def test_what_ran_a_killed_process(kill, owner):
    assert capacity.owner(kill, owners()).startswith(owner)


def test_kernel_log_from_the_journal_keeps_the_window():
    sections = {"journal": JOURNAL.splitlines(), "dmesg": []}
    assert [kill.pid for kill in capacity.kernel_log(sections, CLOCK, 60).kills] == [4242, 812]
    assert [kill.pid for kill in capacity.kernel_log(sections, CLOCK, 30).kills] == [812]


def test_kernel_log_falls_back_to_dmesg_timed_from_the_uptime():
    sections = {"journal": CLOSED_JOURNAL.splitlines(), "dmesg": DMESG.splitlines(), "uptime": ["7200.50 14000.00"]}
    found = capacity.kernel_log(sections, CLOCK, 1440)
    assert found.source == "dmesg" and "groups adm or systemd-journal" in found.notes[0]
    assert found.kills[0].when == CLOCK.now - timedelta(seconds=3600)


def test_kernel_log_says_when_nothing_is_readable():
    sections = {"journal": CLOSED_JOURNAL.splitlines(),
                "dmesg": ["dmesg: read kernel buffer failed: Operation not permitted"]}
    found = capacity.kernel_log(sections, CLOCK, 1440)
    assert found.source == "" and not found.kills
    assert "kernel.dmesg_restrict" in found.notes[0] and "adm or systemd-journal" in found.notes[0]
    assert capacity.kernel_log({"journal": ["journalctl not found"], "dmesg": ["dmesg not found"]}, CLOCK,
                               60).notes[0].startswith("the kernel messages could not be read: journalctl is not "
                                                       "installed, and dmesg is not installed")


def test_describe_kills():
    log = capacity.kernel_log({"journal": JOURNAL.splitlines()}, CLOCK, 1440)
    out = capacity.describe_kills(CLOCK, 1440, log, owners(), capacity.parse_meminfo(MEMINFO.splitlines()),
                                  capacity.parse_pressure(PRESSURE.splitlines()), [])
    assert out.startswith("server time 2026-12-05 10:00:00 (UTC+0100); kernel messages of the last 1440 minutes, "
                          "from the journal\nmemory: 2000 MB total")
    assert ("  2026-12-05 09:12:01  php-fpm8.3 pid 4242, 393 MB resident: PHP-FPM pool acme (PHP 8.3), which runs as "
            "acme (/etc/php/8.3/fpm/pool.d/acme.conf:1); the whole host was out of memory (the allocation of "
            "php-fpm8.3 started the OOM killer)\n") in out
    assert ("node pid 812, 498 MB resident: the Node.js application of systemd unit acme-api.service; the memory "
            "limit of /system.slice/acme-api.service was reached") in out
    assert "php_fpm_capacity tells whether" in out and "pressure (PSI)" in out
    quiet = capacity.describe_kills(CLOCK, 60, capacity.KernelLog("journal"), owners(), capacity.Memory(),
                                    capacity.Pressure(missing={"cpu": "absent"}), [])
    assert "no process was killed for memory in the last 60 minutes" in quiet


@pytest.mark.parametrize("value, kib", [("512M", 524288), ("1G", 1048576), ("134217728", 131072), ("-1", None),
                                        ("lots", None), ("256k", 256)])
def test_memory_limit_kib(value, kib):
    assert capacity.memory_limit_kib(value) == kib


def test_pool_loads_join_workers_to_their_pool_by_the_conf_of_their_master():
    processes = nodeconfig.parse_discovery(PROCESSES).processes
    loads = {load.name: load for load in capacity.pool_loads(processes, configuration())}
    assert list(loads) == ["acme", "legacy", "www", "ghost"]
    acme = loads["acme"]
    assert ([worker.pid for worker in acme.workers], acme.max_children, acme.mean, acme.largest, acme.peak) == (
        [911, 912], 10, 102400, 122880, 1024000)
    assert acme.memory_limit == "512M"   # php_admin_value wins over php_value
    assert loads["www"].memory_limit == "128M" and not loads["legacy"].workers
    assert loads["ghost"].pool is None and loads["ghost"].version == "8.3"


def test_describe_capacity_against_the_memory_of_the_host():
    processes = nodeconfig.parse_discovery(PROCESSES).processes
    loads = capacity.pool_loads(processes, configuration())
    out = capacity.describe_capacity(loads, processes, capacity.parse_meminfo(MEMINFO.splitlines()), [])
    assert ("  pool acme (PHP 8.3, /etc/php/8.3/fpm/pool.d/acme.conf:1): pm dynamic, max_children 10\n"
            "    now: 2 worker(s), 100 MB each on average, 120 MB the largest\n"
            "    at max_children: 1000 MB, up to 1200 MB if each grew to the largest\n"
            "    memory_limit 512M: 5120 MB if every worker used all of it\n") in out
    assert "    now: no worker runs (pm ondemand, or the pool is down)" in out
    assert "pool ghost (PHP 8.3): runs, but the configuration read does not declare it" in out
    assert "  mariadbd: 1 process(es), 1024 MB\n  Node.js (node): 1 process(es), 200 MB\n" in out
    assert "nginx" not in out.split("the other large consumers")[1].split("total:")[0]
    assert ("total: the pools at max_children (1000 MB, up to 1200 MB with the largest workers) and every other "
            "process now (1240 MB): 2240 MB of 2000 MB: exceeds the memory of the host by 240 MB") in out
    assert "not counted, without a running worker or a max_children: legacy, www, ghost" in out


def test_a_pool_whose_workers_all_run():
    pool = webconfig.Pool("shop", "8.3", "/etc/php/8.3/fpm/pool.d/shop.conf:1",
                          {"pm": "static", "pm.max_children": "2"})
    workers = [nodeconfig.Process(pid, 1, 60, 51200, "shop", "php-fpm: pool shop") for pid in (1, 2)]
    out = "\n".join(capacity.describe_pool(capacity.PoolLoad("shop", "8.3", pool, workers, "-1")))
    assert "every one of its 2 workers runs" in out and "memory_limit -1: no limit" in out
    fits = capacity.describe_capacity([capacity.PoolLoad("shop", "8.3", pool, workers)], {},
                                      capacity.Memory(total=4096000), [])
    assert "fits, 3900 MB to spare" in fits
