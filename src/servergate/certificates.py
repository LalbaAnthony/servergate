"""The TLS certificate each site serves, as a local handshake with the web server shows it: for tls_certificates.

Pure functions; never connects. `targets` takes from the configuration every site that listens with TLS, the name it
sends as SNI and the address and port it connects to: never a value the agent writes. `parse` reads what
tools/sites.TLS_HANDSHAKES printed, which went through SSH.read, redaction included; `describe` writes the reply.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

from servergate.confparse import SECTION
from servergate.logparse import Clock, read_clock
from servergate.webconfig import Site

MAX_HANDSHAKES = 100       # handshakes of one call; the others are named
HANDSHAKE_SECONDS = 5      # each handshake, where the host has `timeout`
BUDGET_SECONDS = 20        # no handshake starts after this: the call itself stops at 30 s
MIN_OPENSSL = "OpenSSL 1.1.1"
DAYS_SOON = 30

# A DNS name that can be sent as SNI: letters, digits and hyphens in labels, no wildcard, no leading dot.
NAME = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
                  r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")
IPV4 = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
IPV6 = re.compile(r"^\[[0-9A-Fa-f:.]+\]$")
WILDCARD_HOSTS = ("", "*", "0.0.0.0", "_default_")
LOOPBACK = "127.0.0.1"
LOOPBACK6 = "[::1]"


# -- what to check, from the configuration ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Target:
    """One handshake: the name sent as SNI, where to connect."""

    name: str
    address: str
    port: int

    @property
    def line(self) -> str:
        """The target as TLS_HANDSHAKES reads it, and prints it back."""
        return f"{self.name}|{self.address}|{self.port}"

    def shown(self) -> str:
        return f"{self.name} on {self.address}:{self.port}"


@dataclass
class Check:
    target: Target
    sites: list[Site] = field(default_factory=list)   # the sites this handshake answers for


def listen_address(token: str) -> tuple[str, int, bool] | None:
    """(address to connect to, port, whether the site listens on every address) of one listen address: nginx `443`,
    `*:443`, `127.0.0.1:8443`, `[::]:443`; Apache `*:443`, `_default_:443`, `203.0.113.5:443`. None when it names no
    TCP address servergate connects to: a socket, an address it does not read, no port (Apache)."""
    if token.isdigit():
        host, port = "", token
    elif token.startswith("["):
        host, _, rest = token[1:].partition("]")
        host = f"[{host}]"
        port = rest[1:] if rest.startswith(":") else ""
    else:
        host, _, port = token.rpartition(":") if ":" in token else (token, "", "")
    if not port.isdigit() or not 0 < int(port) < 65536:
        return None
    if host in WILDCARD_HOSTS:
        return LOOPBACK, int(port), True
    if host == "[::]":
        return LOOPBACK6, int(port), True
    if IPV4.match(host) or IPV6.match(host) or NAME.match(host):
        return host, int(port), False
    return None


def tls_addresses(site: Site) -> tuple[list[tuple[str, int]], list[str]]:
    """Where `site` listens with TLS, as addresses to connect to, and what was left out. A site that listens on every
    address is reached on 127.0.0.1, or on ::1 when it listens on IPv6 only."""
    found: list[tuple[str, int, bool]] = []
    notes: list[str] = []
    for listen in site.listen:
        words = listen.split()
        if not words:
            continue
        flags = [word.lower() for word in words[1:]]
        if site.server == "nginx":
            tls = ("ssl" in flags or site.tls) and "quic" not in flags
            token = words[0] if ":" in words[0] or words[0].isdigit() else f"{words[0]}:80"
        else:
            tls, token = site.tls, words[0]
        if not tls:
            continue
        address = listen_address(token)
        if address is None:
            notes.append(f"{site.label}: listen {listen!r} names no TCP address to connect to")
        elif address not in found:
            found.append(address)
    wildcard_v4 = {port for address, port, every in found if every and address == LOOPBACK}
    return [(address, port) for address, port, every in found
            if not (every and address == LOOPBACK6 and port in wildcard_v4)], notes


def sni_names(site: Site) -> list[str]:
    """The names of a site that can be sent as SNI: nginx's `.acme.example` is acme.example; wildcard and regex
    names are left out."""
    names = [name[1:] if name.startswith(".") else name for name in site.names]
    return list(dict.fromkeys(name for name in names if NAME.match(name)))


def targets(sites: list[Site], asked: str = "") -> tuple[list[Check], list[str]]:
    """The handshakes for `sites`, each with the sites it answers for, and what was left out. With `asked`, a name
    that configuration.find matched, the handshake sends the configured name equal to it, or the first name of a
    site that answers to it through a wildcard."""
    checks: dict[Target, Check] = {}
    notes: list[str] = []
    wanted = asked.strip().lower().rstrip(".")
    for site in sites:
        addresses, left_out = tls_addresses(site)
        notes += left_out
        if not addresses:
            continue
        names = sni_names(site)
        if not names:
            notes.append(f"{site.label} ({site.source}): no name to send as SNI, not checked")
            continue
        name = next((candidate for candidate in names if candidate.lower() == wanted), names[0])
        if wanted and name.lower() != wanted:
            notes.append(f"{asked} answers through a wildcard name of {site.label}: checked with {name}")
        for address, port in addresses:
            checks.setdefault(Target(name, address, port), Check(Target(name, address, port))).sites.append(site)
    found = list(checks.values())
    if len(found) > MAX_HANDSHAKES:
        notes.append(f"{len(found) - MAX_HANDSHAKES} more handshakes not made: "
                     + ", ".join(check.target.shown() for check in found[MAX_HANDSHAKES:]) + "; call it with site")
        found = found[:MAX_HANDSHAKES]
    return found, notes


# -- what the host answered ------------------------------------------------------------------------------------------

@dataclass
class Handshake:
    rc: int | None = None
    skipped: bool = False                                       # not started: the time budget was spent
    chain: list[list[str]] = field(default_factory=list)        # [subject, issuer] of each certificate sent
    verify: str = ""                                            # "0 (ok)"
    errors: list[str] = field(default_factory=list)
    subject: str = ""
    issuer: str = ""
    not_before: str = ""
    not_after: str = ""
    names: list[str] | None = None                              # its subjectAltName DNS names; None: no such extension

    def expires(self) -> datetime | None:
        return cert_time(self.not_after)


@dataclass
class Report:
    clock: Clock | None
    openssl: str
    handshakes: dict[str, Handshake] = field(default_factory=dict)   # by Target.line


def supported(version: str) -> bool:
    """OpenSSL 1.1.1 or later. Before it, `openssl` writes ~/.rnd when it exits and `x509` has no `-ext`; LibreSSL is
    left out too."""
    return version.startswith(MIN_OPENSSL) or re.match(r"OpenSSL [3-9]\.", version) is not None


CHAIN_SUBJECT = re.compile(r"^\s*(\d+) s:(.*)$")
CHAIN_ISSUER = re.compile(r"^\s+i:(.*)$")


def parse(text: str, marker: str) -> Report:
    clock, rest = read_clock(text)
    lines = rest.splitlines()
    openssl = ""
    if lines and lines[0].startswith(SECTION + "openssl"):
        openssl = lines[0][len(SECTION + "openssl"):].strip()
    report = Report(clock, openssl)
    current: Handshake | None = None
    san_next = False
    for raw in lines[1:]:
        if raw.startswith(marker + " "):
            kind, _, value = raw[len(marker) + 1:].partition(" ")
            if kind in ("target", "skipped"):
                current = report.handshakes.setdefault(value, Handshake(skipped=kind == "skipped"))
            elif kind == "rc" and current is not None and value.strip().isdigit():
                current.rc = int(value)
            san_next = False
            continue
        if current is None:
            continue
        line = raw.rstrip()
        subject, issuer = CHAIN_SUBJECT.match(line), CHAIN_ISSUER.match(line)
        if san_next:
            current.names = [entry.strip()[len("DNS:"):] for entry in line.split(",")
                             if entry.strip().startswith("DNS:")]
            san_next = False
        elif subject:
            current.chain.append([subject.group(2).strip(), ""])
        elif issuer and current.chain:
            current.chain[-1][1] = issuer.group(1).strip()
        elif line.startswith("Verify return code:"):
            current.verify = current.verify or line[len("Verify return code:"):].strip()
        elif line.startswith("subject="):
            current.subject = line[len("subject="):].strip()
        elif line.startswith("issuer="):
            current.issuer = line[len("issuer="):].strip()
        elif line.startswith("notBefore="):
            current.not_before = line[len("notBefore="):].strip()
        elif line.startswith("notAfter="):
            current.not_after = line[len("notAfter="):].strip()
        elif line.startswith("X509v3 Subject Alternative Name"):
            san_next = True
        elif "errno=" in line or ":error:" in line:
            current.errors.append(line.strip())
    return report


MONTHS = {name: number for number, name in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1)}


def cert_time(value: str) -> datetime | None:
    """`Mar  1 12:00:00 2027 GMT`, as openssl prints a validity date, read without the locale."""
    parts = value.split()
    if len(parts) != 5 or parts[4] != "GMT" or parts[0] not in MONTHS:
        return None
    try:
        hour, minute, second = (int(part) for part in parts[2].split(":"))
        return datetime(int(parts[3]), MONTHS[parts[0]], int(parts[1]), hour, minute, second, tzinfo=timezone.utc)
    except ValueError:
        return None


# -- the reply -------------------------------------------------------------------------------------------------------

VERIFY_HINTS = {
    "2": "the chain is incomplete: the certificate of an intermediate issuer is not sent",
    "10": "a certificate of the chain has expired",
    "18": "the certificate is self-signed",
    "19": "the chain ends with a self-signed root that this host does not trust",
    "20": "the chain is incomplete, or its root is not trusted on this host: the server does not send its "
          "intermediate certificate, or it was issued by a private authority",
    "21": "the chain is incomplete: the server sends its certificate without the intermediate one; browsers may "
          "cope, other clients (curl, PHP, Node.js, mobile apps) fail",
}


def name_covered(name: str, sans: list[str]) -> bool:
    """`name`, a name of a site, is one the certificate covers: the same name, or a `*.` name of its parent domain. A
    wildcard name of the site is covered only by the same wildcard."""
    name = name.lower().rstrip(".")
    for san in (entry.lower() for entry in sans):
        if san == name:
            return True
        if san.startswith("*.") and not name.startswith("*") and "." in name and name.split(".", 1)[1] == san[2:]:
            return True
    return False


def site_names_to_cover(site: Site) -> list[str]:
    """The names of a site a certificate should cover: nginx `.acme.example` stands for acme.example and
    *.acme.example; regex names, `_` and names with a variable or a trailing wildcard are left out."""
    found: list[str] = []
    for name in site.names:
        if not name or name.startswith("~") or name == "_" or "$" in name or name.endswith("*"):
            continue
        found += [name[1:], "*" + name] if name.startswith(".") else [name]
    return list(dict.fromkeys(found))


def common_name(subject: str) -> str | None:
    match = re.search(r"(?:^|[,/]\s*)CN\s*=\s*([^,/]+)", subject)
    return match.group(1).strip() if match else None


def describe(report: Report, checks: list[Check], notes: list[str]) -> str:
    clock = report.clock
    out = [f"{report.openssl} on the host" + (f"; server time {clock.show(clock.now)} (UTC{clock.offset()})"
                                              if clock else "")]

    def order(check: Check) -> tuple[int, float]:
        shake = report.handshakes.get(check.target.line)
        expires = shake.expires() if shake else None
        return (1, expires.timestamp()) if expires else (0, 0.0)

    for check in sorted(checks, key=order):
        out += [""] + describe_check(check, report.handshakes.get(check.target.line), clock)
    skipped = [check.target.shown() for check in checks
               if (shake := report.handshakes.get(check.target.line)) is not None and shake.skipped]
    if skipped:
        notes = [*notes, f"not checked: the handshakes before them took {BUDGET_SECONDS} s: " + ", ".join(skipped)
                 + "; call it with site"]
    if notes:
        out += [""] + [f"note: {note}" for note in notes]
    return "\n".join(out) + "\n"


def describe_check(check: Check, shake: Handshake | None, clock: Clock | None) -> list[str]:
    sites = "; ".join(f"{site.label} ({site.source})" for site in check.sites)
    out = [f"{check.target.shown()}, for {sites}"]
    if shake is None:
        return out + ["  no answer from the host for this handshake"]
    if shake.skipped:
        return out + [f"  not checked: the time budget of {BUDGET_SECONDS} s was spent"]
    if not shake.subject:
        if shake.rc == 124:
            return out + [f"  handshake failed: no answer within {HANDSHAKE_SECONDS} s"]
        reason = shake.errors[0] if shake.errors else f"openssl exited with {shake.rc}"
        return out + [f"  handshake failed: {reason}"]
    out.append(f"  subject: {shake.subject}")
    out.append(f"  issuer: {shake.issuer}")
    out.append("  " + validity(shake, clock))
    sans = shake.names if shake.names is not None else [name for name in [common_name(shake.subject)] if name]
    if shake.names is None:
        out.append("  names: no subjectAltName; browsers reject a certificate that names its site in its CN only"
                   + (f" ({sans[0]})" if sans else ""))
    else:
        out.append("  names: " + (", ".join(shake.names) or "(none)"))
    missing = [name for site in check.sites for name in site_names_to_cover(site) if not name_covered(name, sans)]
    if missing:
        out.append("  site names it does not cover: " + ", ".join(dict.fromkeys(missing)))
    out.append(f"  chain sent: {len(shake.chain)} certificate(s)")
    out += [f"    {depth} {subject}, issued by {issuer}" for depth, (subject, issuer) in enumerate(shake.chain)]
    code = shake.verify.split(" ", 1)[0] if shake.verify else ""
    hint = VERIFY_HINTS.get(code)
    if not hint and code != "0" and len(shake.chain) == 1 and shake.chain[0][0] != shake.chain[0][1]:
        hint = "only the site's certificate is sent, without its intermediate"
    out.append(f"  verify: {shake.verify or 'not printed'}" + (f": {hint}" if hint else ""))
    return out


def validity(shake: Handshake, clock: Clock | None) -> str:
    expires, starts = shake.expires(), cert_time(shake.not_before)
    if expires is None:
        return f"expires: {shake.not_after or 'not printed'}"
    shown = expires.strftime("%Y-%m-%d %H:%M:%S UTC")
    if clock is None:
        return f"expires: {shown}"
    if starts is not None and starts > clock.now:
        return f"NOT YET VALID: valid from {starts.strftime('%Y-%m-%d %H:%M:%S UTC')} to {shown}"
    days = (expires - clock.now).total_seconds() / 86400
    if days < 0:
        return f"EXPIRED on {shown}, {int(-days)} day(s) ago"
    soon = f"; renewal is due within {DAYS_SOON} days" if days < DAYS_SOON else ""
    return f"expires: {shown}, in {int(days)} day(s){soon}"
