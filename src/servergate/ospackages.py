"""The packages of the web stack and whether the host runs what is installed, read on this machine: the versions of the
PHP, nginx, Apache, MariaDB or MySQL, Redis, Node.js and OpenSSL packages (dpkg or rpm), the kernel that runs against
the newest one installed, Debian's and Ubuntu's reboot-required flag, and the services started before an upgrade of
their packages, which still run the old code.

Pure functions over text that already went through `SSH.read()`, redaction included: nothing here reaches a host or
decides a refusal. The text is the output of tools/system.PACKAGES, in sections that a line `@@ <name>` opens.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

from servergate import confparse, logparse
from servergate.nodeconfig import Process, parse_discovery

MAX_NAMES = 12
# The families of packages, in the order of the reply: (label, name pattern).
FAMILIES = (
    ("PHP", re.compile(r"^(?:php|plesk-php|ea-php|libapache2-mod-php|mod_php)")),
    ("nginx", re.compile(r"^(?:nginx|libnginx)")),
    ("Apache", re.compile(r"^(?:apache2|httpd|mod_ssl|mod_http2)")),
    ("MariaDB or MySQL", re.compile(r"^(?:mariadb|mysql|percona)")),
    ("Redis", re.compile(r"^redis")),
    ("Node.js", re.compile(r"^nodejs")),
    ("OpenSSL", re.compile(r"^(?:openssl|libssl)")),
    ("kernel", re.compile(r"^(?:linux-image|kernel)")),
)
PHP_VERSION = re.compile(r"^(?:php|libapache2-mod-php)(\d+\.\d+)|^(?:plesk-php|ea-php)(\d)(\d+)")
# What runs each family: a process title or program, and the packages whose upgrade it does not see until it restarts.
PHP_FPM_MASTER = re.compile(r"^php-fpm[\w.-]*: master process \((?P<conf>[^)]+)\)")
SERVICE_PROGRAMS = (("nginx", re.compile(r"^nginx: master process")),
                    ("Apache", re.compile(r"^(?:/\S*/)?(?:apache2|httpd)\b")),
                    ("MariaDB or MySQL", re.compile(r"^(?:/\S*/)?(?:mariadbd|mysqld)\b")),
                    ("Redis", re.compile(r"^(?:/\S*/)?redis-server\b")))
LIBRARIES = re.compile(r"^(?:libssl|openssl)")
DPKG_LIST = re.compile(r"^(\d+) /var/lib/dpkg/info/(?P<name>[^/:]+)(?::[^/]+)?\.list$")


@dataclass
class Package:
    name: str
    version: str
    status: str = "ii"           # dpkg's abbreviated status; "ii" for rpm
    installed: int | None = None   # when it was last installed or upgraded, epoch seconds

    @property
    def family(self) -> str:
        return next((label for label, pattern in FAMILIES if pattern.match(self.name)), "other")


@dataclass
class Report:
    clock: logparse.Clock
    manager: str = ""            # "dpkg", "rpm", or "" when neither answers
    kernel: str = ""             # uname -r
    kernels: list[str] = field(default_factory=list)    # the kernels in /boot
    packages: list[Package] = field(default_factory=list)
    reboot: int | None = None    # when /var/run/reboot-required was written
    reboot_packages: list[str] = field(default_factory=list)
    updates: list[str] = field(default_factory=list)    # update-notifier's lines
    processes: dict[int, Process] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)


def parse(text: str) -> Report | None:
    """The output of tools/system.PACKAGES; None when it does not start with the server's clock."""
    clock, rest = logparse.read_clock(text)
    if clock is None:
        return None
    sections = confparse.sections(rest)
    found = Report(clock)
    found.kernel = next((raw.strip() for raw in sections.get("kernel", []) if raw.strip()), "")
    found.kernels = [name for raw in sections.get("boot", []) for name in [kernel_of(raw.strip())] if name]
    if "dpkg" in sections:
        found.manager = "dpkg"
        found.packages = parse_dpkg(sections["dpkg"])
        times = {match.group("name"): int(match.group(1)) for raw in sections.get("installed", [])
                 for match in [DPKG_LIST.match(raw.strip())] if match}
        for package in found.packages:
            package.installed = times.get(package.name)
    elif "rpm" in sections:
        found.manager = "rpm"
        found.packages = parse_rpm(sections["rpm"])
    elif "rpm-root" in sections:
        found.manager = "rpm"
        found.notes.append("the login user is root: rpm is not run, since rpm run by root may write its database "
                           "environment (/var/lib/rpm/__db.*). Use an alias that logs in as another user")
    else:
        found.notes.append("neither dpkg-query nor rpm answers on this host: no package is listed")
    reboot = sections.get("reboot", [])
    if reboot and reboot[0].startswith("required"):
        written = reboot[0].split()[1:2]
        found.reboot = int(written[0]) if written and written[0].isdigit() else 0
        found.reboot_packages = [raw.strip() for raw in reboot[1:] if raw.strip()]
    found.updates = [raw.strip() for raw in sections.get("updates", []) if raw.strip()]
    found.processes = parse_discovery("@@ processes\n" + "\n".join(sections.get("processes", []))).processes
    return found


def kernel_of(name: str) -> str:
    """The kernel version of a file of /boot: vmlinuz-6.1.0-18-amd64 is 6.1.0-18-amd64; rescue images are left out."""
    match = re.match(r"^(?:vmlinuz|vmlinux|kernel)-(.+)$", name)
    return match.group(1) if match and "rescue" not in match.group(1) else ""


def parse_dpkg(lines: list[str]) -> list[Package]:
    """`<status>|<name>|<version>` lines of dpkg-query -W: packages removed but whose configuration stays (rc) and
    names that are not installed (un) are left out."""
    found: list[Package] = []
    for raw in lines:
        parts = raw.split("|")
        if len(parts) != 3:
            continue
        status, name, version = parts[0].strip(), parts[1].strip(), parts[2].strip()
        if status[:1] in ("u", "r", "p") or not name or not version:
            continue
        found.append(Package(name, version, status))
    return found


def parse_rpm(lines: list[str]) -> list[Package]:
    """`<name>|<version>-<release>|<install time>` lines of rpm -qa --qf."""
    found: list[Package] = []
    for raw in lines:
        parts = raw.split("|")
        if len(parts) == 3 and parts[0].strip():
            found.append(Package(parts[0].strip(), parts[1].strip(), "ii",
                                 int(parts[2]) if parts[2].strip().isdigit() else None))
    return found


def version_key(version: str) -> list[tuple[int, int | str]]:
    """A version as a list that sorts the way version numbers do: 6.1.0-21 after 6.1.0-18, 5.14.0-427 after -362."""
    return [(0, int(part)) if part.isdigit() else (1, part) for part in re.findall(r"\d+|[A-Za-z]+", version)]


# -- the reply --------------------------------------------------------------------------------------------------------

def stamp(clock: logparse.Clock, epoch: int) -> str:
    return clock.show(datetime.fromtimestamp(epoch, timezone.utc))[:16]


def describe_kernel(found: Report) -> list[str]:
    if not found.kernels:
        return [f"kernel: {found.kernel or 'unknown'} runs; no kernel image in /boot (a container, or a VPS whose "
                "kernel belongs to the hypervisor)"]
    newest = max(found.kernels, key=version_key)
    line = f"kernel: {found.kernel or 'unknown'} runs; installed: {', '.join(sorted(found.kernels, key=version_key))}"
    if found.kernel and newest != found.kernel and version_key(newest) > version_key(found.kernel):
        line += f": {newest} is newer and starts at the next reboot"
    return [line]


def describe_families(found: Report) -> list[str]:
    out: list[str] = []
    for label, _ in FAMILIES:
        members = [package for package in found.packages if package.family == label]
        if not members:
            continue
        groups: dict[str, list[Package]] = {}
        for package in members:
            groups.setdefault(php_group(package) if label == "PHP" else label, []).append(package)
        for group, packages in groups.items():
            versions: dict[str, list[str]] = {}
            for package in packages:
                versions.setdefault(package.version, []).append(package.name)
            line = f"  {group}: " + "; ".join(f"{version} ({names_of(names)})" for version, names in versions.items())
            if len(versions) > 1 and label != "kernel":
                line += ": its packages are at different versions, an upgrade left half done"
            out.append(line)
        odd = [package for package in members if package.status not in ("ii", "hi")]
        out += [f"    {package.name}: dpkg status {package.status}: not fully installed or configured" for package in odd]
        held = [package.name for package in members if package.status.startswith("h")]
        if held:
            out.append(f"    held, so apt does not upgrade them: {names_of(held)}")
    return out


def php_group(package: Package) -> str:
    match = PHP_VERSION.match(package.name)
    if match and match.group(1):
        return f"PHP {match.group(1)}"
    if match:
        return f"PHP {match.group(2)}.{match.group(3)}"
    version = re.match(r"^(\d+\.\d+)", package.version)   # RHEL: php-fpm 8.1.27-1.el9
    return f"PHP {version.group(1)}" if version else "PHP"


def names_of(names: list[str]) -> str:
    shown = ", ".join(names[:MAX_NAMES])
    return shown + (f" and {len(names) - MAX_NAMES} more" if len(names) > MAX_NAMES else "")


def services(found: Report) -> list[tuple[str, Process, str]]:
    """(label, process, the family or PHP version whose packages it uses) of the main process of each service the
    host runs: a PHP-FPM master, the nginx master, the first Apache, MariaDB, MySQL or Redis process of its kind."""
    running: list[tuple[str, Process, str]] = []
    for process in found.processes.values():
        master = PHP_FPM_MASTER.match(process.args)
        if master:
            version = re.search(r"/php/(\d+\.\d+)/|/plesk/php/(\d+\.\d+)/|/ea-php(\d)(\d+)/", master.group("conf"))
            php = (version.group(1) or version.group(2) or f"{version.group(3)}.{version.group(4)}") if version else ""
            running.append((f"PHP-FPM {php}".rstrip() + f" (master {process.pid})", process,
                            f"PHP {php}" if php else "PHP"))
            continue
        parent = found.processes.get(process.ppid)
        for label, pattern in SERVICE_PROGRAMS:
            if pattern.match(process.args) and not (parent and pattern.match(parent.args)):
                running.append((f"{label} ({process.args.split()[0]} {process.pid})", process, label))
    return running


def uses(package: Package, wanted: str) -> bool:
    """A service of `wanted` (a family, or `PHP <version>`) runs the code of `package`: its own, or OpenSSL's."""
    if LIBRARIES.match(package.name):
        return True
    if wanted.startswith("PHP"):
        return package.family == "PHP" and wanted in ("PHP", php_group(package))
    return package.family == wanted


def stale_services(found: Report) -> list[str]:
    """The services started before the last upgrade of a package they use: their own packages, or OpenSSL's."""
    out: list[str] = []
    now = found.clock.now.timestamp()
    for label, process, wanted in services(found):
        started = now - process.elapsed
        newer = [package for package in found.packages
                 if package.installed and package.installed > started and uses(package, wanted)]
        if newer:
            latest = max(package.installed or 0 for package in newer)
            out.append(f"  {label}, up since {stamp(found.clock, int(started))}: {names_of([p.name for p in newer])} "
                       f"upgraded after it started (the last at {stamp(found.clock, latest)}): it runs the old code "
                       "until it restarts")
    return out


def describe(found: Report) -> str:
    clock = found.clock
    reader = {"dpkg": "dpkg-query", "rpm": "rpm -qa"}.get(found.manager, "no package manager")
    out = [f"server time {clock.show(clock.now)} (UTC{clock.offset()}); packages read with {reader}"]
    out += describe_kernel(found)
    if found.reboot is not None:
        since = f", since {stamp(clock, found.reboot)}" if found.reboot else ""
        out.append(f"reboot required (/var/run/reboot-required{since})" +
                   (f", for: {names_of(found.reboot_packages)}" if found.reboot_packages else ""))
    elif found.manager == "dpkg":
        out.append("reboot required: no (/var/run/reboot-required is absent)")
    out += [f"note: {note}" for note in found.notes]
    families = describe_families(found)
    if families:
        out += ["", "packages of the web stack, by family (version: packages):"] + families
    elif found.manager and not found.notes:
        out += ["", "no package of the web stack (PHP, nginx, Apache, MariaDB or MySQL, Redis, Node.js, OpenSSL) is "
                "installed: they may come from elsewhere (a hosting panel's build, nvm, a container)"]
    stale = stale_services(found)
    if stale:
        out += ["", "services started before an upgrade of their packages:"] + stale
    elif found.packages and any(package.installed for package in found.packages):
        out += ["", "services started before an upgrade of their packages: none"]
    if found.updates:
        out += ["", "updates (update-notifier):"] + [f"  {line}" for line in found.updates[:10]]
    out += ["", "note: Node.js from nvm, n, volta or a hosting panel is no package: node_runtime lists it"]
    return "\n".join(out).rstrip() + "\n"
