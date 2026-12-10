"""tools/capacity.py: oom_kills, php_fpm_capacity and connections against the fake host."""
from conftest import SERVER_CLOCK, SITE_CONFIGURATION, section
from test_capacity import JOURNAL, MEMINFO, PRESSURE, PROCESSES
from test_network import LISTEN, LISTEN_UNIX, TCP, UNIX

from servergate.tools.capacity import CONNECTIONS, OOM_KILLS, PHP_FPM_CAPACITY
from servergate.tools.declared import CONFIGURATION, DISCOVERY

OOM_OUTPUT = (f"{SERVER_CLOCK}\n@@ users\nacme:1001\ndeploy:1000\n@@ uptime\n7200.00 14000.00\n@@ journal\n{JOURNAL}"
              f"@@ dmesg\n@@ pressure\n{PRESSURE}@@ meminfo\n{MEMINFO}" + section("units"))


def test_oom_kills_joins_each_kill_to_its_pool_or_application(tools, host):
    script = OOM_KILLS.render(minutes=1440).text
    host.scripts[script] = (0, OOM_OUTPUT)
    host.scripts[CONFIGURATION.render().text] = (0, SITE_CONFIGURATION)
    out = tools.oom_kills("acme-prod")
    assert host.calls[:2] == [script, CONFIGURATION.render().text]
    assert "--since='1440 min ago'" in script and "_TRANSPORT=kernel" in script
    assert "php-fpm8.3 pid 4242, 393 MB resident: PHP-FPM pool acme (PHP 8.3), which runs as acme" in out
    assert "node pid 812, 498 MB resident: the Node.js application of systemd unit acme-api.service" in out
    assert "reading: under pressure: memory some 12.50% over 60 s" in out


def test_oom_kills_bounds_its_window_and_says_without_the_configuration(tools, host):
    script = OOM_KILLS.render(minutes=10080).text
    host.scripts[script] = (0, OOM_OUTPUT)
    host.scripts[CONFIGURATION.render().text] = (1, "cat: permission denied")
    out = tools.oom_kills("acme-prod", since_minutes=99_999)
    assert host.calls[0] == script
    assert "note: the PHP-FPM configuration could not be read: a kill is not joined to its pool" in out
    assert "PHP-FPM 8.3, user acme" in out
    tools.oom_kills("acme-prod", since_minutes=0)
    assert OOM_KILLS.render(minutes=1).text in host.calls


def test_php_fpm_capacity(tools, host):
    host.scripts[PHP_FPM_CAPACITY.render().text] = (0, f"@@ meminfo\n{MEMINFO}{PROCESSES}")
    host.scripts[CONFIGURATION.render().text] = (0, SITE_CONFIGURATION)
    out = tools.php_fpm_capacity("acme-prod")
    assert host.calls[0] == PHP_FPM_CAPACITY.render().text
    assert out.startswith("memory: 2000 MB total, 500 MB available; no swap\n\nPHP-FPM pools, measured now")
    assert "exceeds the memory of the host by 240 MB" in out


def test_php_fpm_capacity_under_hidepid_and_without_configuration(tools, host):
    visible = "".join(line for line in PROCESSES.splitlines(keepends=True) if " root " not in line)
    host.scripts[PHP_FPM_CAPACITY.render().text] = (0, f"@@ meminfo\n{MEMINFO}{visible}")
    out = tools.php_fpm_capacity("acme-prod")
    assert "note: the PHP-FPM configuration could not be read: max_children and memory_limit are unknown" in out
    assert "note: /proc is mounted with hidepid: only the login user's processes are measured" in out
    assert "pool acme (PHP version not in the path): runs, but the configuration read does not declare it" in out


CONNECTIONS_OUTPUT = ("@@ nsswitch\nhosts:          files dns\n@@ resolv\nnameserver 203.0.113.53\n@@ resolved\n"
                      "@@ hosts\n127.0.0.1 localhost\n@@ ports\n32768\t60999\n"
                      f"@@ listen\n{LISTEN}@@ listen-unix\n{LISTEN_UNIX}@@ tcp\n{TCP}@@ unix\n{UNIX}")


def test_connections_joins_sockets_to_node_apps_and_sites(tools, node_host):
    node_host.scripts[CONNECTIONS.render().text] = (0, CONNECTIONS_OUTPUT)
    out = tools.connections("acme-prod")
    assert node_host.calls[:2] == [CONNECTIONS.render().text, DISCOVERY.render().text]
    assert out.startswith("name resolution\n  order (/etc/nsswitch.conf): hosts:          files dns\n")
    assert "  tcp 127.0.0.1:3000  queue 2/511  Node.js: systemd unit acme-api.service; CLOSE-WAIT 150\n" in out
    assert "connections this host opened, by the port they go to (the remote addresses are not read):" in out


def test_connections_says_when_ss_lists_nothing(tools, host):
    host.scripts[CONNECTIONS.render().text] = (0, "@@ listen\nsh: ss: not found\n@@ listen-unix\n@@ tcp\n@@ unix\n")
    host.scripts[DISCOVERY.render().text] = (0, "@@ processes\n")
    out = tools.connections("acme-prod")
    assert "ss printed no listening socket: sh: ss: not found" in out
    assert "sockets are not joined to sites or pools" in out


def test_the_connection_script_keeps_remote_addresses_on_the_host():
    text = CONNECTIONS.render().text
    assert 'echo "out $s ${r##*:}"' in text and 'echo "in $s ${l##*:}"' in text and "| sort | uniq -c" in text
    assert "$r" not in text.replace("${r##*:}", "")
