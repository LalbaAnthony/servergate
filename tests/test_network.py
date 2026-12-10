"""network.py without a host: name resolution, the listening sockets and their queues, the connection counts, and
what listens where."""
from conftest import SITE_CONFIGURATION

from servergate import network, nodeconfig, webconfig

LISTEN = """\
State  Recv-Q Send-Q Local Address:Port  Peer Address:PortProcess
LISTEN 0      511          0.0.0.0:80         0.0.0.0:*
LISTEN 0      511          0.0.0.0:443        0.0.0.0:*
LISTEN 0      511             [::]:443           [::]:*
LISTEN 129    128        127.0.0.1:9000       0.0.0.0:*
LISTEN 0      80         127.0.0.1:3306       0.0.0.0:*
LISTEN 2      511        127.0.0.1:3000       0.0.0.0:*
"""
LISTEN_UNIX = """\
Netid State  Recv-Q Send-Q Local Address:Port Peer Address:PortProcess
u_str LISTEN 0      4096   /run/php/php8.3-fpm-acme.sock 23456 * 0
u_str LISTEN 0      4096   /run/systemd/private 1234 * 0
u_str LISTEN 0      4096   @/tmp/.X11-unix/X0 1235 * 0
"""
TCP = """\
     40 in ESTAB 443
      3 in TIME-WAIT 443
    150 in CLOSE-WAIT 3000
     12 out ESTAB 3306
  20000 out TIME-WAIT 443
"""
UNIX = "      5 ESTAB /run/php/php8.3-fpm-acme.sock\n"
RESOLUTION = {
    "nsswitch": ["hosts:          dns files"],
    "resolv": ["nameserver 127.0.0.53", "options edns0 trust-ad", "search ."],
    "resolved": ["nameserver 203.0.113.53"],
    "hosts": ["127.0.0.1 localhost", "203.0.113.30 acme.example www.acme.example # pinned by hand",
              "::1 localhost ip6-localhost"],
}


def owners() -> network.Owners:
    return network.Owners(webconfig.parse(SITE_CONFIGURATION), [])


def test_listeners_of_ss():
    listeners = network.parse_listeners(LISTEN.splitlines(), LISTEN_UNIX.splitlines())
    assert [(listener.kind, listener.address, listener.waiting, listener.backlog, listener.port)
            for listener in listeners] == [
        ("tcp", "0.0.0.0:80", 0, 511, 80), ("tcp", "0.0.0.0:443", 0, 511, 443), ("tcp", "[::]:443", 0, 511, 443),
        ("tcp", "127.0.0.1:9000", 129, 128, 9000), ("tcp", "127.0.0.1:3306", 0, 80, 3306),
        ("tcp", "127.0.0.1:3000", 2, 511, 3000), ("unix", "/run/php/php8.3-fpm-acme.sock", 0, 4096, None),
        ("unix", "/run/systemd/private", 0, 4096, None)]


def test_counts_by_port_and_state():
    counts = network.parse_counts(TCP.splitlines(), UNIX.splitlines())
    assert counts.inbound[443] == {"ESTAB": 40, "TIME-WAIT": 3} and counts.inbound[3000] == {"CLOSE-WAIT": 150}
    assert counts.outbound == {3306: {"ESTAB": 12}, 443: {"TIME-WAIT": 20000}}
    assert counts.unix == {"/run/php/php8.3-fpm-acme.sock": {"ESTAB": 5}}
    assert network.states(counts.inbound[443]) == "ESTAB 40, TIME-WAIT 3"


def test_what_listens_where():
    listeners = {listener.address: listener
                 for listener in network.parse_listeners(LISTEN.splitlines(), LISTEN_UNIX.splitlines())}
    assert network.owners_of(listeners["/run/php/php8.3-fpm-acme.sock"], owners()) == ["PHP-FPM pool acme (PHP 8.3)"]
    assert network.owners_of(listeners["127.0.0.1:9000"], owners()) == ["PHP-FPM pool legacy (PHP 8.3)"]
    assert network.owners_of(listeners["0.0.0.0:443"], owners()) == ["nginx (sites acme.example, www.acme.example)"]
    assert network.owners_of(listeners["0.0.0.0:80"], owners()) == [
        "nginx (sites acme.example, .acme.example, legacy.acme.example, remote.acme.example)"]
    assert network.owners_of(listeners["127.0.0.1:3306"], owners()) == ["MySQL or MariaDB, by its port"]
    app = nodeconfig.App("systemd", "acme-api.service (systemd unit)", keys=[("tcp:local:3000", "listening")])
    assert network.owners_of(listeners["127.0.0.1:3000"], network.Owners(None, [app])) == [
        "Node.js: acme-api.service"]


def test_describe_connections_counts_and_notes():
    listeners = network.parse_listeners(LISTEN.splitlines(), LISTEN_UNIX.splitlines())
    counts = network.parse_counts(TCP.splitlines(), UNIX.splitlines())
    out = "\n".join(network.describe_connections(listeners, counts, owners(), (32768, 60999), []))
    assert ("  tcp 0.0.0.0:443, [::]:443  queue 0/511  nginx (sites acme.example, www.acme.example); ESTAB 40, "
            "TIME-WAIT 3\n") in out
    assert ("  unix /run/php/php8.3-fpm-acme.sock  queue 0/4096  PHP-FPM pool acme (PHP 8.3); ESTAB 5\n") in out
    assert "/run/systemd/private" not in out
    assert "  3306 (MySQL or MariaDB): ESTAB 12\n" in out and "local port range for those connections: 32768-60999" in out
    assert ("127.0.0.1:9000: 129 connections wait to be accepted and its queue holds 128: new connections are "
            "dropped") in out
    assert "127.0.0.1:3000: 2 connections wait to be accepted" in out
    assert ("PHP-FPM pool www (PHP 8.3) is declared to listen on /run/php/php8.3-fpm.sock "
            "(/etc/php/8.3/fpm/pool.d/www.conf:3) and nothing listens there") in out
    assert "port 3000: 150 connections in CLOSE-WAIT" in out
    assert "to port 443: 20000 connections, half the local port range or more" in out


def test_resolution_names_the_order_the_stub_and_the_pinned_site_names():
    out = "\n".join(network.describe_resolution(network.parse_resolution(RESOLUTION), owners().configuration))
    assert "    dns comes before files: /etc/hosts answers only for names DNS does not know" in out
    assert "  /etc/resolv.conf: nameserver 127.0.0.53; options edns0 trust-ad; search ." in out
    assert "the stub of systemd-resolved; its servers (/run/systemd/resolve/resolv.conf): 203.0.113.53" in out
    assert "  /etc/hosts: 3 entries\n    127.0.0.1 localhost\n    203.0.113.30 acme.example www.acme.example\n" in out
    assert "    acme.example -> 203.0.113.30: requests this host makes to acme.example" in out
    assert "www.acme.example -> 203.0.113.30" in out and "localhost ->" not in out


def test_resolution_when_files_are_missing():
    found = network.parse_resolution({"hosts": ["grep: /etc/hosts: No such file or directory"],
                                      "resolv": ["grep: /etc/resolv.conf: Permission denied"]})
    out = "\n".join(network.describe_resolution(found, None))
    assert "no hosts: line, so files then dns" in out and "no nameserver line" in out
    assert "note: /etc/hosts could not be read" in out and "/etc/hosts: 0 entries" in out
    assert "files is not listed" in "\n".join(network.describe_resolution(
        network.parse_resolution({"nsswitch": ["hosts: dns"]}), None))


def test_port_range():
    assert network.parse_port_range(["32768\t60999"]) == (32768, 60999)
    assert network.parse_port_range([]) is None
