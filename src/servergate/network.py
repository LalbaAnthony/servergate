"""Name resolution and connections, read on this machine: how the host resolves a name (/etc/nsswitch.conf, /etc/hosts,
/etc/resolv.conf), its listening sockets with their accept queues, and its TCP and Unix connections counted by state
and port, joined to the PHP-FPM pools, the Node.js applications and the websites that listen there.

Pure functions over text that already went through `SSH.read()`, redaction included: nothing here reaches a host or
decides a refusal. The text is the output of tools/capacity.CONNECTIONS, in sections that a line `@@ <name>` opens.
The connections are counted on the host, by state and local or remote port: no remote address leaves it.
"""
from __future__ import annotations

import ipaddress
import re
from collections import Counter
from dataclasses import dataclass, field

from servergate import nodeconfig, webconfig
from servergate.nodeconfig import App
from servergate.webconfig import Configuration

MAX_HOSTS_SHOWN = 60
CLOSE_WAIT_NOTE = 100            # connections in CLOSE-WAIT on one port from which the reply names a leak
SYN_RECV_NOTE = 100
# Services found by their port when nothing of the configuration listens there.
KNOWN_PORTS = {21: "FTP", 22: "SSH", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
               465: "SMTP over TLS", 587: "mail submission", 993: "IMAP over TLS", 995: "POP3 over TLS",
               3306: "MySQL or MariaDB", 5432: "PostgreSQL", 6379: "Redis", 6081: "Varnish", 6082: "Varnish admin",
               8443: "Plesk or an HTTPS alternate", 9000: "PHP-FPM's default port", 11211: "Memcached",
               27017: "MongoDB"}
COUNT_LINE = re.compile(r"^\s*(\d+) (in|out) (\S+) (\S+)$")
UNIX_COUNT_LINE = re.compile(r"^\s*(\d+) (\S+) (/\S+)$")
STATE_ORDER = ("ESTAB", "SYN-SENT", "SYN-RECV", "FIN-WAIT-1", "FIN-WAIT-2", "TIME-WAIT", "CLOSE-WAIT", "LAST-ACK",
               "CLOSING", "CLOSE", "UNCONN", "CONNECTED")


# -- name resolution ------------------------------------------------------------------------------------------------

@dataclass
class Resolution:
    order: str = ""                                              # the hosts: line of /etc/nsswitch.conf
    resolv: list[str] = field(default_factory=list)              # active lines of /etc/resolv.conf
    resolved: list[str] = field(default_factory=list)            # nameservers of systemd-resolved, behind its stub
    hosts: list[tuple[str, list[str]]] = field(default_factory=list)   # (address, names) of /etc/hosts
    notes: list[str] = field(default_factory=list)


def parse_resolution(sections: dict[str, list[str]]) -> Resolution:
    found = Resolution()
    for raw in sections.get("nsswitch", []):
        if raw.strip().startswith("hosts:"):
            found.order = raw.strip()
    found.resolv = [raw.strip() for raw in sections.get("resolv", [])
                    if raw.strip() and not raw.startswith(("grep:", "cat:"))]
    found.resolved = [raw.split()[1] for raw in sections.get("resolved", []) if raw.split()[:1] == ["nameserver"]
                      and len(raw.split()) > 1]
    for raw in sections.get("hosts", []):
        words = raw.split("#", 1)[0].split()
        if len(words) >= 2 and not raw.startswith(("grep:", "cat:")):
            found.hosts.append((words[0], words[1:]))
    for section, path in (("hosts", "/etc/hosts"), ("resolv", "/etc/resolv.conf"), ("nsswitch", "/etc/nsswitch.conf")):
        if any(raw.startswith(("grep:", "cat:")) for raw in sections.get(section, [])):
            found.notes.append(f"{path} could not be read")
    return found


def loopback(address: str) -> bool:
    try:
        return ipaddress.ip_address(address).is_loopback
    except ValueError:
        return False


def describe_resolution(found: Resolution, configuration: Configuration | None) -> list[str]:
    out = ["name resolution"]
    order = found.order.split()[1:] if found.order else []
    out.append(f"  order (/etc/nsswitch.conf): {found.order or 'no hosts: line, so files then dns (glibc default)'}")
    if order and "files" in order and "dns" in order and order.index("dns") < order.index("files"):
        out.append("    dns comes before files: /etc/hosts answers only for names DNS does not know")
    elif order and "files" not in order:
        out.append("    files is not listed: /etc/hosts is not read")
    out.append("  /etc/resolv.conf: " + ("; ".join(found.resolv) or "no nameserver line: the resolver asks 127.0.0.1"))
    if any(line.split()[1:2] == ["127.0.0.53"] for line in found.resolv if line.startswith("nameserver")):
        servers = ", ".join(found.resolved) or "not read"
        out.append(f"    127.0.0.53 is the stub of systemd-resolved; its servers (/run/systemd/resolve/resolv.conf): "
                   f"{servers}")
    out.append(f"  /etc/hosts: {len(found.hosts)} entries")
    out += [f"    {address} {' '.join(names)}" for address, names in found.hosts[:MAX_HOSTS_SHOWN]]
    if len(found.hosts) > MAX_HOSTS_SHOWN:
        out.append(f"    and {len(found.hosts) - MAX_HOSTS_SHOWN} more")
    names = {name.lower() for site in (configuration.sites if configuration else []) for name in site.names}
    pinned = [(name, address) for address, written in found.hosts for name in written if name.lower() in names]
    if pinned:
        out.append("  site names of this host that /etc/hosts maps, whatever DNS says:")
        for name, address in pinned:
            where = ("stay on this host" if loopback(address) else f"go to {address}")
            out.append(f"    {name} -> {address}: requests this host makes to {name} (a site calling itself, a "
                       f"cron line) {where}")
    out += [f"  note: {note}" for note in found.notes]
    return out


# -- listening sockets and connections -------------------------------------------------------------------------------

@dataclass(frozen=True)
class Listener:
    kind: str                    # "tcp" or "unix"
    address: str                 # as ss writes it: 0.0.0.0:443, [::]:80, /run/php/php8.3-fpm.sock
    waiting: int                 # Recv-Q: connections waiting to be accepted
    backlog: int                 # Send-Q: the size of that queue

    @property
    def port(self) -> int | None:
        written = self.address.rpartition(":")[2]
        return int(written) if self.kind == "tcp" and written.isdigit() else None


def parse_listeners(tcp: list[str], unix: list[str]) -> list[Listener]:
    """`ss -tln` and `ss -xln` lines: State (Netid first for Unix sockets) Recv-Q Send-Q Local-Address ..."""
    found: list[Listener] = []
    for kind, lines in (("tcp", tcp), ("unix", unix)):
        for raw in lines:
            words = raw.split()
            if "LISTEN" not in words:
                continue
            index = words.index("LISTEN")
            if len(words) < index + 4 or not words[index + 1].isdigit() or not words[index + 2].isdigit():
                continue
            address = words[index + 3]
            if kind == "unix" and not address.startswith("/"):
                continue
            found.append(Listener(kind, address, int(words[index + 1]), int(words[index + 2])))
    return found


@dataclass
class Counts:
    inbound: dict[int, Counter[str]] = field(default_factory=dict)    # local port -> state -> connections
    outbound: dict[int, Counter[str]] = field(default_factory=dict)   # remote port -> state -> connections
    unix: dict[str, Counter[str]] = field(default_factory=dict)       # socket path -> state -> connections


def parse_counts(tcp: list[str], unix: list[str]) -> Counts:
    """`uniq -c` lines: `<n> in <state> <local address:port>`, `<n> out <state> <remote port>`, and for Unix
    sockets `<n> <state> <path>`."""
    found = Counts()
    for raw in tcp:
        match = COUNT_LINE.match(raw)
        if not match:
            continue
        count, direction, state, target = int(match.group(1)), match.group(2), match.group(3), match.group(4)
        port = target.rpartition(":")[2] if direction == "in" else target
        if port.isdigit():
            table = found.inbound if direction == "in" else found.outbound
            table.setdefault(int(port), Counter())[state] += count
    for raw in unix:
        match = UNIX_COUNT_LINE.match(raw)
        if match:
            found.unix.setdefault(match.group(3), Counter())[match.group(2)] += int(match.group(1))
    return found


def states(counter: Counter[str]) -> str:
    ordered = sorted(counter.items(), key=lambda item: (STATE_ORDER.index(item[0]) if item[0] in STATE_ORDER
                                                        else len(STATE_ORDER), item[0]))
    return ", ".join(f"{state} {count}" for state, count in ordered)


def site_port(server: str, listen: str) -> int | None:
    """The port of an nginx `listen` or an Apache <VirtualHost> address: 443, [::]:443, 127.0.0.1:8080, *:80."""
    token = listen.split()[0] if listen.split() else ""
    if token.isdigit():
        return int(token)
    if ":" in token:
        port = token.rpartition(":")[2]
        return int(port) if port.isdigit() else None
    return 80 if server == "nginx" and token and not token.startswith("unix:") else None


@dataclass
class Owners:
    configuration: Configuration | None
    apps: list[App]


def listener_key(listener: Listener) -> str | None:
    return nodeconfig.address_key(listener.address)


def owners_of(listener: Listener, owners: Owners) -> list[str]:
    """What listens on `listener`: PHP-FPM pools, Node.js applications, the websites of nginx or Apache, else a service
    known by its port."""
    key = listener_key(listener)
    found: list[str] = []
    configuration = owners.configuration
    for pool in configuration.pools if configuration else []:
        if key and webconfig.address_key(pool.get("listen") or "") == key:
            found.append(f"PHP-FPM pool {pool.name}" + (f" (PHP {pool.version})" if pool.version else ""))
    for app in owners.apps:
        if key and any(app_key == key and how == "listening" for app_key, how in app.keys):
            found.append("Node.js: " + app.title.split(" (")[0])
    if listener.port is not None and configuration:
        by_server: dict[str, list[str]] = {}
        for site in configuration.sites:
            ports = {site_port(site.server, listen) for listen in site.listen} or (
                {80} if site.server == "nginx" else set())
            if listener.port in ports:
                by_server.setdefault(site.server, []).extend(site.names or ["(no name)"])
        for server, names in by_server.items():
            unique = list(dict.fromkeys(names))
            shown = ", ".join(unique[:6]) + (f" and {len(unique) - 6} more" if len(unique) > 6 else "")
            found.append(f"{server} (sites {shown})")
    if not found and listener.port in KNOWN_PORTS:
        found.append(f"{KNOWN_PORTS[listener.port]}, by its port")
    return found


def describe_connections(listeners: list[Listener], counts: Counts, owners: Owners, port_range: tuple[int, int] | None,
                         notes: list[str]) -> list[str]:
    out = ["listening sockets: connections waiting to be accepted / the size of that queue, what listens, then the "
           "connections to it by state"]
    tcp_ports: dict[int, list[Listener]] = {}
    for listener in listeners:
        if listener.port is not None:
            tcp_ports.setdefault(listener.port, []).append(listener)
    for port, group in sorted(tcp_ports.items()):
        queues = ", ".join(dict.fromkeys(f"{listener.waiting}/{listener.backlog}" for listener in group))
        what = "; ".join(dict.fromkeys(owner for listener in group for owner in owners_of(listener, owners)))
        line = f"  tcp {', '.join(listener.address for listener in group)}  queue {queues}"
        line += f"  {what}" if what else ""
        if port in counts.inbound:
            line += f"; {states(counts.inbound[port])}"
        out.append(line)
    for listener in sorted((item for item in listeners if item.kind == "unix"), key=lambda item: item.address):
        what = "; ".join(owners_of(listener, owners))
        if not what and listener.address not in counts.unix:
            continue   # the sockets of the system (dbus, systemd...) that nothing connects to here
        line = f"  unix {listener.address}  queue {listener.waiting}/{listener.backlog}" + (f"  {what}" if what else "")
        if listener.address in counts.unix:
            line += f"; {states(counts.unix[listener.address])}"
        out.append(line)
    if counts.outbound:
        out += ["", "connections this host opened, by the port they go to (the remote addresses are not read):"]
        for port, counter in sorted(counts.outbound.items(), key=lambda item: -sum(item[1].values()))[:40]:
            label = f" ({KNOWN_PORTS[port]})" if port in KNOWN_PORTS else ""
            out.append(f"  {port}{label}: {states(counter)}")
    if port_range:
        out.append(f"local port range for those connections: {port_range[0]}-{port_range[1]} "
                   f"({port_range[1] - port_range[0] + 1} ports)")
    found_notes = notes + connection_notes(listeners, counts, owners, port_range)
    if found_notes:
        out += ["", "notes:"] + [f"  - {note}" for note in found_notes]
    return out


def connection_notes(listeners: list[Listener], counts: Counts, owners: Owners,
                     port_range: tuple[int, int] | None) -> list[str]:
    notes: list[str] = []
    for listener in listeners:
        if listener.backlog and listener.waiting >= listener.backlog:
            notes.append(f"{listener.address}: {listener.waiting} connections wait to be accepted and its queue holds "
                         f"{listener.backlog}: new connections are dropped (502 or 504 in front of it)")
        elif listener.waiting:
            notes.append(f"{listener.address}: {listener.waiting} connections wait to be accepted: what listens there "
                         "is busy")
    keys = {key for listener in listeners for key in [listener_key(listener)] if key}
    configuration = owners.configuration
    for pool in configuration.pools if configuration else []:
        listen = pool.get("listen") or ""
        key = webconfig.address_key(listen)
        if key and key not in keys:
            notes.append(f"PHP-FPM pool {pool.name}" + (f" (PHP {pool.version})" if pool.version else "")
                         + f" is declared to listen on {listen} ({pool.sources.get('listen', pool.source)}) and "
                         "nothing listens there: PHP-FPM is down, or was not reloaded since the change (502)")
    for port, counter in sorted(counts.inbound.items()):
        if counter.get("CLOSE-WAIT", 0) >= CLOSE_WAIT_NOTE:
            notes.append(f"port {port}: {counter['CLOSE-WAIT']} connections in CLOSE-WAIT: the clients closed them "
                         "and what listens there did not, a leak of sockets")
        if counter.get("SYN-RECV", 0) >= SYN_RECV_NOTE:
            notes.append(f"port {port}: {counter['SYN-RECV']} half-open connections (SYN-RECV): a SYN flood, or an "
                         "accept queue that overflows")
    for port, counter in sorted(counts.outbound.items()):
        if counter.get("CLOSE-WAIT", 0) >= CLOSE_WAIT_NOTE:
            notes.append(f"to port {port}: {counter['CLOSE-WAIT']} connections in CLOSE-WAIT: the server closed them "
                         "and this host did not, a leak of sockets in the client")
        if port_range and sum(counter.values()) >= (port_range[1] - port_range[0] + 1) // 2:
            notes.append(f"to port {port}: {sum(counter.values())} connections, half the local port range or more: "
                         "connections to one server can run out of local ports (TIME-WAIT: no keep-alive)")
    return notes


def parse_port_range(lines: list[str]) -> tuple[int, int] | None:
    for raw in lines:
        words = raw.split()
        if len(words) == 2 and all(word.isdigit() for word in words):
            return int(words[0]), int(words[1])
    return None
