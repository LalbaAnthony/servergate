"""Parse what `sites` and `php_effective` read in one call: nginx, Apache, PHP ini files and PHP-FPM pools.

Pure functions over text that already went through `SSH.read()`, redaction included: nothing here reaches a host or
decides a refusal. The text is the `file:line:content` output of `tools.active_lines`, in sections that a line
`@@ <name>` opens.

The model is small on purpose, and the replies say what it leaves out: regex server names, variables and `[PATH=]` /
`[HOST=]` ini sections are not evaluated. An include line is followed only when tools/declared.follow_includes read
what it names (`Included`): its lines take its place, inside the block or virtual host that holds it; any other
include line is listed with why it was not read.

`declared_logs` lists every log file these lines name, and those an application writes next to a docroot they
declare (policy.DOCROOT_LOGS), for the `logs` tool and for the rule that lets a declared log outside the readable
roots be read (policy.is_declared_log).
"""
from __future__ import annotations

import dataclasses
import fnmatch
import itertools
import posixpath
import re
from dataclasses import dataclass, field
from typing import Iterable, Iterator

from servergate import passenger, policy
from servergate.confparse import GREP_LINE, HEADER, Line, config_lines, file_of, sections
from servergate.logsource import DeclaredLog, declared_log
from servergate.output import TRUNCATED_PREFIX

ABSENT = "@@ absent"       # what a per-directory script prints when the file does not exist
NOT_FOUND = "NOT FOUND: "

MULTI_VALUED = frozenset({"extension", "zend_extension"})   # every line loads one more module
APPENDED_BY_FPM = frozenset({"disable_functions", "disable_classes"})

NOT_MODELLED = {
    "fastcgi": ("not read: .user.ini files in sub-directories of the docroot (PHP reads every one from the script's "
                "directory up to the docroot), ini_set() calls in the code. PHP rereads .user.ini every "
                "user_ini.cache_ttl seconds (300 by default)."),
    "module": ("not read: .htaccess files in sub-directories of the docroot, ini_set() calls in the code. .htaccess "
               "lines apply only where AllowOverride allows Options, and an <IfModule> around them is not evaluated."),
}


# -- model -----------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Setting:
    """A PHP directive set somewhere: an ini line, a php_value of a pool or a virtual host, an entry of an nginx
    fastcgi_param PHP_VALUE, a line of .user.ini or .htaccess."""

    name: str
    value: str
    source: str           # file:line
    written: str          # the line as written
    admin: bool = False   # php_admin_value, php_admin_flag, PHP_ADMIN_VALUE: a later non-admin setting cannot change it

    @property
    def file(self) -> str:
        return file_of(self.source)


@dataclass
class Pool:
    """A PHP-FPM pool: a `[name]` section of the FPM configuration of one PHP version."""

    name: str
    version: str | None          # from the path of its file (php_build); None on the RHEL layout (/etc/php-fpm.d)
    source: str                  # file:line of the [name] header
    directives: dict[str, str] = field(default_factory=dict)   # listen, user, pm...: the last line wins
    sources: dict[str, str] = field(default_factory=dict)      # directive -> file:line of the line that wins
    php: list[Setting] = field(default_factory=list)          # php_value, php_flag, php_admin_value, php_admin_flag

    def get(self, key: str) -> str | None:
        value = self.directives.get(key)
        return None if value is None else value.replace("$pool", self.name)

    def applied(self) -> list[Setting]:
        """The pool's PHP settings in the order PHP-FPM applies them: php_value and php_flag, then the admin ones."""
        return sorted(self.php, key=lambda setting: setting.admin)

    def summary(self) -> str:
        parts = [f"pool {self.name}", f"PHP {self.version}" if self.version else "PHP version not in the path"]
        for key, label in (("listen", "listen"), ("user", "user"), ("pm", "pm"), ("pm.max_children", "max_children"),
                           ("slowlog", "slowlog")):
            value = self.get(key)
            if value:
                parts.append(f"{label} {value}")
        error_logs = [setting.value for setting in self.applied() if setting.name == "error_log"]
        if error_logs:
            parts.append(f"PHP error_log {error_logs[-1]}")
        return ", ".join(parts) + f" ({self.source})"


@dataclass
class Handler:
    """What runs the PHP of a site: a FastCGI address (PHP-FPM), or the Apache PHP module."""

    kind: str                    # "fastcgi" or "module"
    target: str                  # the address as written, or the module file
    source: str                  # file:line that declares it
    where: str = ""              # the nginx location or Apache container it sits in
    addresses: list[str] = field(default_factory=list)   # the servers of an nginx upstream, else empty
    version: str | None = None   # PHP version of the Apache module
    pool: Pool | None = None     # the PHP-FPM pool of this host listening on that address
    note: str = ""               # why there is no pool

    def describe(self) -> str:
        if self.kind == "module":
            return f"Apache PHP module {self.version or '(version unknown)'} ({self.target})"
        where = f" in `{self.where}`" if self.where else ""
        if self.pool:
            return f"PHP-FPM at {self.target}{where} -> {self.pool.summary()}"
        return f"FastCGI at {self.target}{where}: {self.note or 'no PHP-FPM pool of this host listens there'}"


@dataclass(frozen=True)
class Include:
    """An nginx `include` or Apache `Include` / `IncludeOptional` line, and what became of it."""

    written: str                  # the target as the line writes it
    source: str                   # file:line
    files: tuple[str, ...] = ()   # the files read in its place, resolved, in the order of the glob
    note: str = ""                # why it, or some of the files it matches, was not read
    covered: bool = False         # what it names was read with the configuration itself

    def describe(self) -> str:
        if not self.files and not self.covered:
            return f"include, not read: {self.written}" + (f" ({self.note})" if self.note else "")
        shown = ", ".join(self.files[:MAX_FILES_SHOWN])
        if len(self.files) > MAX_FILES_SHOWN:
            shown += f" and {len(self.files) - MAX_FILES_SHOWN} more"
        line = f"include: {self.written}" + (f" -> {shown}" if shown else " (read with the configuration)")
        return line + (f"; not read: {self.note}" if self.note else "")


MAX_FILES_SHOWN = 5


@dataclass(frozen=True)
class Backend:
    """Where a site sends requests over HTTP: an nginx proxy_pass, an Apache ProxyPass."""

    target: str                  # the address as written: http://127.0.0.1:3000/, http://unix:/run/app.sock:, ...
    source: str                  # file:line
    where: str = ""              # the nginx location or Apache container it sits in
    addresses: tuple[str, ...] = ()   # the servers of an nginx upstream, else empty


@dataclass
class Site:
    """A server block of nginx or a <VirtualHost> of Apache."""

    server: str                  # "nginx" or "apache"
    source: str                  # file:line of the block
    names: list[str] = field(default_factory=list)
    listen: list[str] = field(default_factory=list)
    docroot: str | None = None
    handlers: list[Handler] = field(default_factory=list)
    php: list[Setting] = field(default_factory=list)   # set by the site itself: fastcgi_param PHP_VALUE, php_value
    proxies: list[str] = field(default_factory=list)
    backends: list[Backend] = field(default_factory=list)
    passenger: dict[str, str] = field(default_factory=dict)    # app_root, nodejs, startup_file...: the last line wins
    passenger_source: str = ""   # file:line of its first Passenger line
    redirects: list[str] = field(default_factory=list)
    access_logs: list[str] = field(default_factory=list)
    error_logs: list[str] = field(default_factory=list)
    log_sources: dict[str, str] = field(default_factory=dict)   # log path as written -> file:line that declares it
    certificates: list[str] = field(default_factory=list)
    includes: list[Include] = field(default_factory=list)
    tls: bool = False            # nginx `ssl on`, Apache `SSLEngine on`: every address of the site speaks TLS

    @property
    def label(self) -> str:
        return f"{self.server} site {' '.join(self.names) or '(no name)'}"


@dataclass(frozen=True)
class Layer:
    """One step of the order in which PHP applies its settings."""

    title: str
    settings: tuple[Setting, ...]
    notes: tuple[str, ...] = ()   # what this step holds that is not evaluated


@dataclass
class Configuration:
    sites: list[Site]
    pools: list[Pool]
    ini: list[Setting]           # every ini directive, in the order PHP loads the files
    scoped: list[Line]           # [PATH=] and [HOST=] section headers: not evaluated
    apache_php: list[Setting]    # php_value and friends outside any <VirtualHost>
    fpm_logs: list[tuple[str, str]]     # (path, file:line) of the error_log of the [global] FPM sections
    server_logs: list[DeclaredLog]      # nginx logs outside server blocks, Apache logs outside virtual hosts
    missing: list[str]           # sections whose files were not found or not readable
    web_server_read: bool        # some nginx or Apache line was read
    complete: bool               # False when the output was clipped
    apache_user: str | None = None    # Apache's User and Group: who runs the PHP of its PHP module
    apache_group: str | None = None
    apache_note: str = ""        # what was assumed to read them
    includes: list[Include] = field(default_factory=list)   # include lines outside the sites not read in full
    include_notes: list[str] = field(default_factory=list)  # why includes were not all followed: a failure, a loop

    def find(self, name: str) -> list[Site]:
        """The sites answering to `name`: exact names first, else wildcard names (*.example.com, .example.com)."""
        wanted = name.strip().lower().rstrip(".")
        exact = [site for site in self.sites if wanted in (n.lower() for n in site.names)]
        if exact:
            return exact
        return [site for site in self.sites if any(wildcard_match(n.lower(), wanted) for n in site.names)]

    def docroots(self) -> set[str]:
        """Every docroot the configuration declares, as written."""
        return {site.docroot for site in self.sites if site.docroot}

    def local_docroots(self) -> dict[str, list[Site]]:
        """The docroots that name a directory of this host (absolute, without a variable or a line break), each with
        the sites that declare it, in the order of the configuration."""
        found: dict[str, list[Site]] = {}
        for site in self.sites:
            if usable_docroot(site.docroot):
                found.setdefault(site.docroot, []).append(site)
        return found


def usable_docroot(docroot: str | None) -> bool:
    """A docroot as written names a directory of this host: absolute, without a variable or a line break."""
    return bool(docroot) and docroot.startswith("/") and "$" not in docroot and "\n" not in docroot


def wildcard_match(pattern: str, name: str) -> bool:
    if pattern.startswith("~"):          # nginx regex name: not evaluated
        return False
    if pattern.startswith("."):          # nginx: .example.com is example.com and *.example.com
        return name == pattern[1:] or name.endswith(pattern)
    return "*" in pattern and fnmatch.fnmatchcase(name, pattern)


# -- entry point -------------------------------------------------------------------------------------------------

def parse(text: str, included: Included | None = None) -> Configuration:
    """The configuration that tools/declared.CONFIGURATION printed, with the files its include lines led to when
    `included` holds them; without it, include lines are listed, not followed."""
    by_name = sections(text)
    nginx, _ = config_lines(by_name.get("nginx", []))
    apache, apache_other = config_lines(by_name.get("apache", []))
    php, _ = config_lines(by_name.get("php", []))
    pools, fpm_logs = fpm_pools([line for line in php if FPM_FILE.match(line.file)])
    ini, scoped = ini_settings([line for line in php if not FPM_FILE.match(line.file)])
    splice = Splice(included, apache_server_root(apache))
    statements = splice.nginx(nginx_statements(nginx))
    sites = nginx_sites(statements, splice)
    apache = splice.apache(apache)
    vhosts, apache_php, apache_logs, apache_includes = apache_sites(apache, apache_modules(apache_other), splice)
    sites += vhosts
    link(sites, pools)
    missing = [f"{name}: {raw[len(NOT_FOUND):]}" for name, raws in by_name.items() for raw in raws
               if raw.startswith(NOT_FOUND)]
    apache_user, apache_group, apache_note = apache_run_as(apache)
    includes = [] if included is None else [
        include for include in nginx_global_includes(statements, splice) + apache_includes
        if include.note or not (include.files or include.covered)]
    notes = [] if included is None else included.notes + list(dict.fromkeys(splice.loops))
    return Configuration(sites=sites, pools=pools, ini=ini, scoped=scoped, apache_php=apache_php, fpm_logs=fpm_logs,
                         server_logs=nginx_server_logs(statements) + apache_logs,
                         missing=missing, web_server_read=bool(nginx or apache),
                         complete=not any(raw.startswith(TRUNCATED_PREFIX) for raw in text.splitlines()),
                         apache_user=apache_user, apache_group=apache_group, apache_note=apache_note,
                         includes=list(dict.fromkeys(includes)), include_notes=notes)


def add(values: list, value: object) -> None:
    if value not in values:
        values.append(value)


# -- include lines -------------------------------------------------------------------------------------------------

NGINX_PREFIX = "/etc/nginx"          # nginx reads a relative include from the directory of its nginx.conf
APACHE_ROOTS = ("/etc/httpd", "/etc/apache2")   # Apache's ServerRoot on RHEL, and on Debian and cPanel
MAX_INCLUDE_DEPTH = 4                # levels of include followed below the files the configuration read names
INCLUDE_DIRECTIVES = {"nginx": frozenset({"include"}), "apache": frozenset({"include", "includeoptional"})}


@dataclass(frozen=True)
class IncludeRead:
    """What the host holds for the absolute pattern of an include line (tools/declared.follow_includes)."""

    files: tuple[str, ...] = ()   # the files read, resolved, in the order of the glob
    notes: tuple[str, ...] = ()   # the files it matches that were not read, and why; or why it matches none
    covered: int = 0              # files it matches that the configuration read had read already


@dataclass
class Included:
    """What the include lines of the configuration led to on the host: by absolute pattern, what was found; by
    resolved file, its active lines; by pattern found but not followed, why (a depth beyond MAX_INCLUDE_DEPTH, a
    failed read)."""

    patterns: dict[str, IncludeRead] = field(default_factory=dict)
    lines: dict[str, list[Line]] = field(default_factory=dict)
    covered: frozenset[str] = frozenset()   # the globs that the configuration read reads itself
    unfollowed: dict[str, str] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)   # why some include lines were not followed at all


def first_lines(text: str) -> dict[str, list[Line]]:
    """The nginx and Apache lines that tools/declared.CONFIGURATION printed, by server."""
    by_name = sections(text)
    return {server: config_lines(by_name.get(server, []))[0] for server in INCLUDE_DIRECTIVES}


def apache_server_root(lines: list[Line]) -> str:
    """The directory Apache reads a relative include from: the ServerRoot its lines set (the last one wins), else
    /etc/httpd when the RHEL files were read, else /etc/apache2."""
    root = None
    for line in lines:
        words = apache_words(line.text.strip())
        if len(words) > 1 and words[0].lower() == "serverroot":
            value = unquoted(words[1]).rstrip("/")
            if value.startswith("/") and "$" not in value:
                root = value
    if root:
        return root
    return APACHE_ROOTS[0] if any(line.file.startswith(APACHE_ROOTS[0] + "/") for line in lines) else APACHE_ROOTS[1]


def unquoted(value: str) -> str:
    value = value.strip()
    return value[1:-1] if len(value) > 1 and value[0] == value[-1] and value[0] in "\"'" else value


def include_pattern(server: str, written: str, server_root: str) -> tuple[str | None, str]:
    """The absolute pattern an include line names, or None and why it names none that servergate can follow. nginx
    reads a relative path from /etc/nginx, Apache from its ServerRoot."""
    value = unquoted(written)
    if not value:
        return None, "it names no file"
    if "$" in value:
        return None, "written with a variable"
    if not value.startswith("/"):
        value = posixpath.join(NGINX_PREFIX if server == "nginx" else server_root, value)
    return "/" + posixpath.normpath(value).lstrip("/"), ""


def include_lines(server: str, lines: list[Line]) -> Iterator[tuple[str, Line]]:
    """(target as written, line) of every include line of `lines`, files of one server."""
    if server == "nginx":
        for statement in walk(nginx_statements(lines)):
            if statement.name == "include" and statement.block is None and statement.args:
                yield statement.args[0], statement.line
        return
    for line in lines:
        words = apache_words(line.text.strip())
        if len(words) > 1 and words[0].lower() in INCLUDE_DIRECTIVES["apache"]:
            yield words[1], line


def include_patterns(server: str, lines: list[Line], server_root: str) -> list[str]:
    """The absolute pattern of every include line of `lines`, files of one server, in order and without repeats. A
    line whose target cannot be followed, a variable for instance, names none."""
    found = (include_pattern(server, written, server_root)[0] for written, _ in include_lines(server, lines))
    return list(dict.fromkeys(pattern for pattern in found if pattern))


@dataclass
class Splice:
    """Puts the lines of the files an include line led to in its place, and says what became of each include line."""

    included: Included | None
    server_root: str
    loops: list[str] = field(default_factory=list)

    def status(self, server: str, written: str, line: Line) -> Include:
        if self.included is None:
            return Include(written, line.source)
        pattern, why = include_pattern(server, written, self.server_root)
        if pattern is None:
            return Include(written, line.source, note=why)
        if pattern in self.included.covered:
            return Include(written, line.source, covered=True)
        read = self.included.patterns.get(pattern)
        if read is None:
            return Include(written, line.source, note=self.included.unfollowed.get(pattern, "not followed"))
        return Include(written, line.source, read.files, "; ".join(read.notes), covered=read.covered > 0)

    def files(self, server: str, written: str, line: Line, stack: tuple[str, ...]) -> list[str]:
        """The files whose lines take the place of an include line: those read, never one that `stack`, the files
        being spliced, already holds, never deeper than MAX_INCLUDE_DEPTH."""
        if self.included is None:
            return []
        found = []
        for path in self.status(server, written, line).files:
            if path in stack:
                self.loops.append(f"include loop: {line.source} leads back to {path}, not read again there")
            elif len(stack) >= MAX_INCLUDE_DEPTH:
                self.loops.append(f"{line.source}: more than {MAX_INCLUDE_DEPTH} levels of include, {path} not "
                                  "read there")
            else:
                found.append(path)
        return found

    def nginx(self, statements: list[Statement], stack: tuple[str, ...] = ()) -> list[Statement]:
        spliced: list[Statement] = []
        for statement in statements:
            if statement.block is not None:
                spliced.append(dataclasses.replace(statement, block=self.nginx(statement.block, stack)))
                continue
            spliced.append(statement)
            if statement.name == "include" and statement.args and self.included is not None:
                for path in self.files("nginx", statement.args[0], statement.line, stack):
                    spliced += self.nginx(nginx_statements(self.included.lines.get(path, [])), (*stack, path))
        return spliced

    def apache(self, lines: list[Line], stack: tuple[str, ...] = ()) -> list[Line]:
        spliced: list[Line] = []
        for line in lines:
            spliced.append(line)
            words = apache_words(line.text.strip())
            if len(words) > 1 and words[0].lower() in INCLUDE_DIRECTIVES["apache"] and self.included is not None:
                for path in self.files("apache", words[1], line, stack):
                    spliced += self.apache(self.included.lines.get(path, []), (*stack, path))
        return spliced


# -- nginx -------------------------------------------------------------------------------------------------------

NGINX_TOKEN = re.compile(r"""
      (?P<space>\s+)
    | (?P<comment>\#.*)
    | "(?P<double>(?:\\.|[^"\\])*)"
    | '(?P<single>(?:\\.|[^'\\])*)'
    | (?P<punct>[{};])
    | (?P<word>(?:\$\{[^}\s]*\}|[^\s{};"'])+)
""", re.VERBOSE)
ESCAPE = re.compile(r"\\(.)")
ESCAPED = {"n": "\n", "t": "\t", "r": "\r"}


@dataclass
class Statement:
    name: str
    args: list[str]
    line: Line                              # where the statement starts
    block: list[Statement] | None = None    # its children, when it opens a block


def nginx_tokens(text: str) -> list[tuple[str, bool]]:
    """The tokens of one line as (token, is_punctuation), quotes removed, the comment dropped."""
    tokens: list[tuple[str, bool]] = []
    position = 0
    while position < len(text):
        match = NGINX_TOKEN.match(text, position)
        if match is None:   # an unbalanced quote: the rest of the line is one word
            tokens.append((text[position:].strip("\"'"), False))
            break
        position = match.end()
        kind = match.lastgroup
        if kind == "comment":
            break
        if kind == "space":
            continue
        value = match.group(kind)
        if kind in ("double", "single"):
            value = ESCAPE.sub(lambda m: ESCAPED.get(m.group(1), m.group(1)), value)
        tokens.append((value, kind == "punct"))
    return tokens


def nginx_statements(lines: list[Line]) -> list[Statement]:
    """The statements of every file, in order. A file's unbalanced braces are closed at its end."""
    top: list[Statement] = []
    for _, file_lines in itertools.groupby(lines, key=lambda line: line.file):
        stack = [top]
        words: list[str] = []
        start: Line | None = None
        for line in file_lines:
            for token, punctuation in nginx_tokens(line.text):
                if not punctuation:
                    if not words:
                        start = line
                    words.append(token)
                    continue
                if token == "}":
                    if len(stack) > 1:
                        stack.pop()
                elif words or token == "{":
                    statement = Statement(words[0] if words else "", words[1:], start or line,
                                          [] if token == "{" else None)
                    stack[-1].append(statement)
                    if statement.block is not None:
                        stack.append(statement.block)
                words, start = [], None
    return top


def walk(statements: list[Statement]) -> Iterator[Statement]:
    for statement in statements:
        yield statement
        if statement.block:
            yield from walk(statement.block)


def nginx_directives(block: list[Statement], where: str = "") -> Iterator[tuple[Statement, str]]:
    """Every simple directive of a server block, with the location (or if) it sits in."""
    for statement in block:
        if statement.block is None:
            yield statement, where
        else:
            inner = " ".join([statement.name, *statement.args]) if statement.name in ("location", "if") else where
            yield from nginx_directives(statement.block, inner)


def nginx_sites(statements: list[Statement], splice: Splice) -> list[Site]:
    upstreams = {statement.args[0]: [server.args[0] for server in statement.block or []
                                     if server.name == "server" and server.block is None and server.args]
                 for statement in walk(statements)
                 if statement.name == "upstream" and statement.block is not None and statement.args}
    sites: list[Site] = []

    def visit(block: list[Statement], parent: str) -> None:
        for statement in block:
            if statement.block is None:
                continue
            if statement.name == "server" and parent in ("", "http"):
                sites.append(nginx_site(statement, upstreams, splice))
            else:
                visit(statement.block, statement.name)

    visit(statements, "")
    return sites


def nginx_global_includes(statements: list[Statement], splice: Splice) -> list[Include]:
    """The include lines outside server blocks: main, http, events, stream."""
    found: list[Include] = []
    for statement in statements:
        if statement.block is not None:
            if statement.name != "server":
                found += nginx_global_includes(statement.block, splice)
        elif statement.name == "include" and statement.args:
            found.append(splice.status("nginx", statement.args[0], statement.line))
    return found


def nginx_site(server: Statement, upstreams: dict[str, list[str]], splice: Splice) -> Site:
    site = Site("nginx", server.line.source)
    location_root: str | None = None
    for statement, where in nginx_directives(server.block or []):
        name, args = statement.name, statement.args
        if not args:
            continue
        if not where and name in ("server_name", "listen", "root", "return", "ssl"):
            if name == "server_name":
                site.names.extend(args)
            elif name == "listen":
                site.listen.append(" ".join(args))
            elif name == "root":
                site.docroot = args[0]
            elif name == "ssl":
                site.tls = args[0].lower() == "on"
            else:
                site.redirects.append(" ".join(["return", *args]))
        elif name == "root":
            location_root = location_root or args[0]
        elif name == "fastcgi_pass":
            target = args[0]
            servers = upstreams.get(target, []) if ":" not in target and not target.startswith("/") else []
            shown = f"{target} (upstream: {', '.join(servers)})" if servers else target
            site.handlers.append(Handler("fastcgi", shown, statement.line.source, where, addresses=servers))
        elif name in ("proxy_pass", "uwsgi_pass", "scgi_pass", "grpc_pass"):
            add(site.proxies, args[0] + (f" in `{where}`" if where else ""))
            if name == "proxy_pass":
                servers = tuple(upstreams.get(upstream_name(args[0]) or "", []))
                site.backends.append(Backend(args[0], statement.line.source, where, servers))
        elif name.startswith("passenger_") and name[len("passenger_"):] in passenger.PASSENGER_KEYS:
            site.passenger[name[len("passenger_"):]] = args[0]
            site.passenger_source = site.passenger_source or statement.line.source
        elif name == "fastcgi_param" and args[0].upper() in ("PHP_VALUE", "PHP_ADMIN_VALUE") and len(args) > 1:
            site.php.extend(php_value_settings(statement))
        elif name == "access_log" and args[0] != "off":
            add(site.access_logs, args[0])
            site.log_sources.setdefault(args[0], statement.line.source)
        elif name == "error_log":
            add(site.error_logs, args[0])
            site.log_sources.setdefault(args[0], statement.line.source)
        elif name == "ssl_certificate":
            add(site.certificates, args[0])
        elif name == "include":
            add(site.includes, splice.status("nginx", args[0], statement.line))
    if site.docroot is None:
        site.docroot = location_root
    return site


def nginx_server_logs(statements: list[Statement]) -> list[DeclaredLog]:
    """The access_log, error_log and passenger_log_file lines outside server blocks: main, http, events, stream."""
    logs: list[DeclaredLog] = []
    for statement in statements:
        if statement.block is not None:
            if statement.name != "server":
                logs += nginx_server_logs(statement.block)
        elif statement.name in ("access_log", "error_log") and statement.args and statement.args[0] != "off":
            kind = "access" if statement.name == "access_log" else "errors"
            logs.append(declared_log(statement.args[0], statement.line.file, statement.line.source, kind,
                                     f"{statement.name} of nginx, outside server blocks"))
        elif statement.name == "passenger_log_file" and statement.args:
            logs.append(declared_log(statement.args[0], statement.line.file, statement.line.source, "errors",
                                     "log file of Passenger in nginx: the output of its applications"))
    return logs


def upstream_name(target: str) -> str | None:
    """The upstream a proxy_pass target names (http://backend/path), or None for an address or a socket."""
    host = re.sub(r"^[a-z][a-z0-9+.-]*://", "", target.strip(), flags=re.IGNORECASE).split("/", 1)[0]
    if not host or ":" in host or "$" in host or host.lower().startswith("unix"):
        return None
    return host


def php_value_settings(statement: Statement) -> list[Setting]:
    """The entries of `fastcgi_param PHP_VALUE "a=1\\nb=2"`: PHP-FPM reads one ini line per line of the value."""
    admin = statement.args[0].upper() == "PHP_ADMIN_VALUE"
    settings = []
    for entry in statement.args[1].splitlines():
        name, separator, value = entry.partition("=")
        if separator and name.strip():
            settings.append(Setting(name.strip(), ini_value(value), statement.line.source,
                                    statement.line.text.strip(), admin))
    return settings


# -- Apache ------------------------------------------------------------------------------------------------------

CONTAINER = re.compile(r"^<\s*(/?)\s*([A-Za-z][\w.-]*)\s*(.*?)\s*>$")
APACHE_WORD = re.compile(r'"((?:\\.|[^"\\])*)"|(\S+)')
MODULES = re.compile(r"^# modules in (\S+): (.*)$")
PHP_MODULE = re.compile(r"^(?:mod_)?php(\d+(?:\.\d+)*)\.load$")
PHP_DIRECTIVES = ("php_value", "php_flag", "php_admin_value", "php_admin_flag")
PHP_IN_MODULE_NAME = re.compile(r"php(\d*)", re.IGNORECASE)


@dataclass(frozen=True)
class ApacheModules:
    php_version: str | None = None   # version of the enabled PHP module, from mods-enabled/php<version>.load
    php_file: str | None = None


def apache_words(text: str) -> list[str]:
    return [m.group(1) if m.group(1) is not None else m.group(2) for m in APACHE_WORD.finditer(text)]


def apache_modules(other_lines: Iterable[str]) -> ApacheModules:
    """The PHP module among the enabled Apache modules (Debian layout: mods-enabled/php8.3.load)."""
    for raw in other_lines:
        listing = MODULES.match(raw)
        if not listing:
            continue
        for name in listing.group(2).split():
            php = PHP_MODULE.match(name)
            if php:
                return ApacheModules(php.group(1), f"{listing.group(1)}/{name}")
    return ApacheModules()


def apache_active(stack: list[tuple[str, str, str]], modules: ApacheModules) -> bool:
    """False inside an <IfModule> about the PHP module that the enabled modules rule out, such as Debian's
    `<IfModule !mod_php8.c>` around the PHP-FPM handler when the PHP module is enabled. Other conditions: true."""
    for name, _, args in stack:
        if name != "ifmodule":
            continue
        mentioned = PHP_IN_MODULE_NAME.search(args)
        if not mentioned:
            continue
        major = mentioned.group(1)
        enabled = modules.php_version is not None and (not major or modules.php_version.split(".")[0] == major)
        if args.startswith("!") == enabled:
            return False
    return True


def apache_handler(directive: str, args: list[str], line: Line, where: str) -> Handler | None:
    if directive == "sethandler" and args and args[0].lower().startswith("proxy:"):
        return Handler("fastcgi", args[0], line.source, where)
    if directive in ("proxypass", "proxypassmatch") and len(args) > 1 and fastcgi_target(args[1]):
        return Handler("fastcgi", args[1], line.source, where)
    return None


def fastcgi_target(target: str) -> bool:
    """fcgi://127.0.0.1:9000/ or unix:/run/php/x.sock|fcgi://localhost/. A unix socket followed by http:// is an
    HTTP backend, such as a Node.js application."""
    lowered = target.lower()
    return lowered.startswith("fcgi://") or (lowered.startswith("unix:") and "|fcgi://" in lowered)


def server_name(value: str) -> str:
    """ServerName without its scheme or port."""
    value = re.sub(r"^[a-z][a-z0-9+.-]*://", "", value, flags=re.IGNORECASE)
    host, separator, port = value.rpartition(":")
    return host if separator and port.isdigit() else value


APACHE_LOGS = {"errorlog": "errors", "customlog": "access", "transferlog": "access"}


def apache_sites(lines: list[Line], modules: ApacheModules,
                 splice: Splice) -> tuple[list[Site], list[Setting], list[DeclaredLog], list[Include]]:
    """The virtual hosts, and the php_value, log and include lines outside any of them."""
    sites: list[Site] = []
    global_handlers: list[Handler] = []
    global_php: list[Setting] = []
    global_logs: list[DeclaredLog] = []
    global_includes: list[Include] = []
    stack: list[tuple[str, str, str]] = []   # (lower-case name, name as written, arguments) of open containers
    site: Site | None = None
    for line in lines:
        text = line.text.strip()
        container = CONTAINER.match(text)
        if container:
            closing, written, args = container.group(1) == "/", container.group(2), container.group(3)
            name = written.lower()
            if closing:
                while stack and stack.pop()[0] != name:
                    pass
                if name == "virtualhost":
                    site = None
            else:
                stack.append((name, written, args))
                if name == "virtualhost":
                    site = Site("apache", line.source, listen=args.split())
                    sites.append(site)
            continue
        words = apache_words(text)
        if not words or not apache_active(stack, modules):
            continue
        directive, args = words[0].lower(), words[1:]
        where = next((f"<{written} {container_args}>" for name, written, container_args in reversed(stack)
                      if name not in ("virtualhost", "ifmodule")), "")
        handler = apache_handler(directive, args, line, where)
        if handler:
            (site.handlers if site else global_handlers).append(handler)
        elif directive in PHP_DIRECTIVES and args:
            (site.php if site else global_php).append(
                Setting(args[0], " ".join(args[1:]), line.source, text, directive.startswith("php_admin")))
        elif directive in APACHE_LOGS and args and site is None:
            global_logs.append(declared_log(args[0], line.file, line.source, APACHE_LOGS[directive],
                                            f"{words[0]} of Apache, outside virtual hosts"))
        elif directive == "passengerlogfile" and args and site is None:
            global_logs.append(declared_log(args[0], line.file, line.source, "errors",
                                            "PassengerLogFile of Apache: the output of its applications"))
        elif directive in INCLUDE_DIRECTIVES["apache"] and args:
            add(site.includes if site else global_includes, splice.status("apache", args[0], line))
        elif site is None:
            continue
        elif directive in passenger.APACHE_PASSENGER and args:
            site.passenger[passenger.APACHE_PASSENGER[directive]] = args[0]
            site.passenger_source = site.passenger_source or line.source
        elif directive == "servername" and args:
            site.names.insert(0, server_name(args[0]))
        elif directive == "serveralias":
            site.names.extend(args)
        elif directive == "documentroot" and args:
            site.docroot = args[0]
        elif directive in APACHE_LOGS and args:
            add(site.error_logs if directive == "errorlog" else site.access_logs, args[0])
            site.log_sources.setdefault(args[0], line.source)
        elif directive == "sslcertificatefile" and args:
            add(site.certificates, args[0])
        elif directive == "sslengine" and args:
            site.tls = args[0].lower() == "on"
        elif directive in ("redirect", "redirectmatch", "redirectpermanent", "redirecttemp"):
            site.redirects.append(text)
        elif directive in ("proxypass", "proxypassmatch") and len(args) > 1 and args[1] != "!":
            add(site.proxies, args[1])
            site.backends.append(Backend(args[1], line.source, where))
    for site in sites:
        if site.handlers:
            continue
        if global_handlers:
            site.handlers = [dataclasses.replace(handler) for handler in global_handlers]
        elif modules.php_version and modules.php_file:
            site.handlers = [Handler("module", modules.php_file, modules.php_file, version=modules.php_version)]
    return sites, global_php, global_logs, global_includes


# Debian's /etc/apache2/envvars, which apache2.conf names in its User and Group lines.
APACHE_RUN = {"${APACHE_RUN_USER}": "www-data", "${APACHE_RUN_GROUP}": "www-data"}


def apache_run_as(lines: list[Line]) -> tuple[str | None, str | None, str]:
    """Apache's User and Group (server configuration only: the last line of each wins), and what was assumed to read
    them. A value written with another variable is not read."""
    found: dict[str, str | None] = {}
    notes: list[str] = []
    for line in lines:
        words = apache_words(line.text.strip())
        if len(words) < 2 or words[0].lower() not in ("user", "group"):
            continue
        value = words[1]
        if value in APACHE_RUN:
            notes.append(f"{value} read as {APACHE_RUN[value]}, its value in Debian's /etc/apache2/envvars")
            value = APACHE_RUN[value]
        found[words[0].lower()] = None if "$" in value else value
    return found.get("user"), found.get("group"), "; ".join(dict.fromkeys(notes))


# -- PHP-FPM and ini files -----------------------------------------------------------------------------------------

FPM_FILE = re.compile(r"^/etc/php/[^/]+/fpm/(?:php-fpm\.conf$|pool\.d/)|^/etc/php-fpm\.(?:conf$|d/)"
                      r"|^/opt/plesk/php/[^/]+/etc/php-fpm\.(?:conf$|d/)"
                      r"|^/opt/cpanel/ea-php\d+/root/etc/php-fpm\.(?:conf$|d/)")
POOL_PHP = re.compile(r"^(php(?:_admin)?_(?:value|flag))\[([^\]]+)\]$")
# The PHP builds whose version is in their path: Debian's, one directory per SAPI with its conf.d; Plesk's and
# cPanel EasyApache 4's, one etc directory per version with its php.d, for every SAPI (ea-php82 is PHP 8.2).
DEBIAN_PHP = re.compile(r"^(/etc/php/([^/]+)/[^/]+/)")
PLESK_PHP = re.compile(r"^(/opt/plesk/php/([^/]+)/etc/)")
CPANEL_PHP = re.compile(r"^(/opt/cpanel/ea-php(\d)(\d+)/root/etc/)")


@dataclass(frozen=True)
class PhpBuild:
    """The PHP a configuration file belongs to, and the ini files it loads."""

    version: str | None   # None on the RHEL layout, whose paths carry no version
    ini: str              # the php.ini
    scan: str             # the directory of the other ini files, read in name order


def php_build(file: str) -> PhpBuild:
    """The PHP build of an FPM or ini file, from its path; the RHEL layout (/etc/php.ini, /etc/php.d) otherwise."""
    debian, plesk, cpanel = DEBIAN_PHP.match(file), PLESK_PHP.match(file), CPANEL_PHP.match(file)
    if debian:
        return PhpBuild(debian.group(2), debian.group(1) + "php.ini", debian.group(1) + "conf.d/")
    if plesk:
        return PhpBuild(plesk.group(2), plesk.group(1) + "php.ini", plesk.group(1) + "php.d/")
    if cpanel:
        return PhpBuild(f"{cpanel.group(2)}.{cpanel.group(3)}", cpanel.group(1) + "php.ini", cpanel.group(1) + "php.d/")
    return PhpBuild(None, "/etc/php.ini", "/etc/php.d/")


def ini_value(raw: str) -> str:
    """An ini value without its quotes or its trailing `; comment`."""
    value = raw.strip()
    if value[:1] in ('"', "'"):
        end = value.find(value[0], 1)
        return value[1:end] if end > 0 else value[1:]
    return value.split(";", 1)[0].strip()


def ini_setting(text: str, source: str) -> Setting | None:
    name, separator, value = text.partition("=")
    name = name.strip()
    if not separator or not name or name.startswith((";", "#", "[")):
        return None
    return Setting(name, ini_value(value), source, text.strip())


def fpm_pools(lines: list[Line]) -> tuple[list[Pool], list[tuple[str, str]]]:
    """The pools of the PHP-FPM files, and the error_log of their [global] sections with the line that sets it."""
    pools: dict[tuple[str | None, str], Pool] = {}
    logs: list[tuple[str, str]] = []
    for file, file_lines in itertools.groupby(lines, key=lambda line: line.file):
        version = php_build(file).version
        section: str | None = None
        for line in file_lines:
            text = line.text.strip()
            header = HEADER.match(text)
            if header:
                section = header.group(1).strip()
                if section != "global":
                    pools.setdefault((version, section), Pool(section, version, line.source))
                continue
            name, separator, value = text.partition("=")
            name = name.strip()
            if not separator or not name or section is None:
                continue
            if section == "global":
                if name == "error_log":
                    logs.append((ini_value(value), line.source))
                continue
            pool = pools[(version, section)]
            php = POOL_PHP.match(name)
            if php:   # PHP-FPM replaces $pool in the values of a pool
                pool.php.append(Setting(php.group(2).strip(), ini_value(value).replace("$pool", section), line.source,
                                        text, php.group(1).startswith("php_admin")))
            else:
                pool.directives[name] = ini_value(value)
                pool.sources[name] = line.source
    return list(pools.values()), logs


def ini_settings(lines: list[Line]) -> tuple[list[Setting], list[Line]]:
    """Every directive of the ini files, in file order, and the [PATH=] / [HOST=] headers whose lines are left out."""
    settings: list[Setting] = []
    scoped: list[Line] = []
    for _, file_lines in itertools.groupby(lines, key=lambda line: line.file):
        in_scope = False
        for line in file_lines:
            text = line.text.strip()
            header = HEADER.match(text)
            if header:
                in_scope = header.group(1).upper().startswith(("PATH=", "HOST="))
                if in_scope:
                    scoped.append(line)
                continue
            setting = None if in_scope else ini_setting(text, line.source)
            if setting:
                settings.append(setting)
    return settings, scoped


def address_key(raw: str) -> str | None:
    """A FastCGI address in a form that nginx, Apache and PHP-FPM writings of it share, or None.

    unix:/run/php/x.sock, proxy:unix:/run/php/x.sock|fcgi://localhost and /var/run/php/x.sock are one socket;
    127.0.0.1:9000, localhost:9000, fcgi://127.0.0.1:9000/path and a pool listening on 9000 are one port.
    """
    address = raw.strip().strip("\"'")
    if address.lower().startswith("proxy:"):
        address = address[len("proxy:"):]
    address = address.split("|", 1)[0]
    if address.lower().startswith("unix:"):
        address = address[len("unix:"):].rstrip(":")
    if address.startswith("/"):
        address = "/" + address.lstrip("/")   # Plesk's Apache writes proxy:unix:///var/www/vhosts/system/...
        path = "/run/" + address[len("/var/run/"):] if address.startswith("/var/run/") else address
        return None if "$" in path else f"unix:{path}"
    if address.lower().startswith("fcgi://"):
        address = address[len("fcgi://"):]
    address = address.split("/", 1)[0]
    host, separator, port = address.rpartition(":")
    if not separator:
        host, port = "", address
    if not port.isdigit() or "$" in host:
        return None
    host = host.strip("[]").lower()
    if host in ("", "*", "0.0.0.0", "::", "127.0.0.1", "localhost", "::1"):
        host = "local"
    return f"tcp:{host}:{port}"


def link(sites: list[Site], pools: list[Pool]) -> None:
    """Give each FastCGI handler the pool of this host that listens on its address."""
    by_address: dict[str, Pool] = {}
    for pool in pools:
        key = address_key(pool.get("listen") or "")
        if key:
            by_address.setdefault(key, pool)
    for site in sites:
        for handler in site.handlers:
            if handler.kind != "fastcgi":
                continue
            keys = [address_key(address) for address in (handler.addresses or [handler.target])]
            handler.pool = next((by_address[key] for key in keys if key in by_address), None)
            if handler.pool is None and not any(keys):
                handler.note = ("the address is written with a variable" if "$" in handler.target
                                else "no address can be read in it, and no upstream of that name was read")


# -- log files -----------------------------------------------------------------------------------------------------

def declared_logs(configuration: Configuration) -> list[DeclaredLog]:
    """Every log file the lines read name: the sites, the web servers outside them, the PHP-FPM pools (slowlog,
    access.log, PHP error_log), PHP-FPM itself, the ini files. The lines of an include file count when it was read."""
    logs: list[DeclaredLog] = []
    for site in configuration.sites:
        for kind, label, paths in (("access", "access log", site.access_logs), ("errors", "error log", site.error_logs)):
            for written in paths:
                source = site.log_sources.get(written, site.source)
                logs.append(declared_log(written, file_of(source), source, kind, f"{label} of {site.label}"))
    logs += configuration.server_logs
    for pool in configuration.pools:
        owner = f"pool {pool.name}" + (f" (PHP {pool.version})" if pool.version else "")
        for key, label, kind in (("slowlog", "slow log", "errors"), ("access.log", "access log", "access")):
            value = pool.get(key)
            if value:
                source = pool.sources.get(key, pool.source)
                logs.append(declared_log(value, file_of(source), source, kind, f"PHP-FPM {label} of {owner}"))
        logs += [declared_log(setting.value, setting.file, setting.source, "errors", f"PHP error_log of {owner}")
                 for setting in pool.php if setting.name == "error_log"]
    logs += [declared_log(path, file_of(source), source, "errors", "error_log of PHP-FPM")
             for path, source in configuration.fpm_logs]
    logs += [declared_log(setting.value, setting.file, setting.source, "errors", f"PHP error_log of {setting.file}")
             for setting in configuration.ini if setting.name == "error_log"]
    return logs + docroot_logs(configuration)


INSIDE_DOCROOT = "inside the docroot: anyone can download it over HTTP unless the web server denies it"


def docroot_logs(configuration: Configuration) -> list[DeclaredLog]:
    """The log files an application writes next to each docroot (policy.DOCROOT_LOGS): WordPress's debug.log,
    Laravel's storage/logs, Symfony's var/log. Presumed, not declared by a line: `logs` lists only those that exist.
    A custom path, such as a WP_DEBUG_LOG set in wp-config.php, is not found."""
    logs: list[DeclaredLog] = []
    for docroot, sites in configuration.local_docroots().items():
        owners = ", ".join(site.label for site in sites)
        inside = posixpath.normpath(docroot).rstrip("/") + "/"
        for path, label in policy.docroot_logs(docroot):
            note = INSIDE_DOCROOT if path.startswith(inside) or inside == "/" else ""
            logs.append(DeclaredLog(path, path, "errors", f"{label} of {owners}", sites[0].source, note,
                                    presumed=True))
    return logs


# -- replies -------------------------------------------------------------------------------------------------------

def describe_sites(configuration: Configuration) -> str:
    out: list[str] = []
    if not configuration.complete:
        out += ["[the configuration was longer than the read limit: this list may be incomplete]", ""]
    if not configuration.sites:
        out += ["no site declared in the nginx or Apache files read", ""]
    for site in configuration.sites:
        out.append(f"{site.server}  {site.source}")
        out.append("  names: " + (" ".join(site.names) or "(none: the default server of its address)"))
        if site.listen:
            out.append("  listen: " + " | ".join(site.listen))
        out.append("  docroot: " + (site.docroot or "(not declared)"))
        out += [f"  php: {handler.describe()}" for handler in site.handlers] or ["  php: none declared in these lines"]
        out += [f"  php setting: {source}: {written}"
                for source, written in dict.fromkeys((setting.source, setting.written) for setting in site.php)]
        if passenger.enabled(site.passenger):
            out.append(f"  passenger: {describe_passenger(site)}")
        out += [f"  proxy: {proxy}" for proxy in site.proxies]
        out += [f"  redirect: {redirect}" for redirect in site.redirects]
        out += [f"  access log: {path}" for path in site.access_logs]
        out += [f"  error log: {path}" for path in site.error_logs]
        out += [f"  certificate: {path}" for path in site.certificates]
        out += [f"  {include.describe()}" for include in site.includes]
        out.append("")
    linked = {id(handler.pool) for site in configuration.sites for handler in site.handlers if handler.pool}
    idle = [pool for pool in configuration.pools if id(pool) not in linked]
    if idle:
        out += ["PHP-FPM pools that no site above points to:"] + [f"  {pool.summary()}" for pool in idle] + [""]
    out += [f"PHP-FPM log: {path} ({source})" for path, source in configuration.fpm_logs]
    if configuration.includes:
        out += ["include lines outside the sites, not read in full: sites or logs they declare are missing above:"]
        out += [f"  {include.source}: {include.describe()}" for include in configuration.includes]
    out += configuration.include_notes
    out += configuration.missing
    return "\n".join(out).rstrip() + "\n"


def describe_passenger(site: Site) -> str:
    root = passenger.root(site.passenger, site.docroot)
    parts = [f"app root {root}" + ("" if site.passenger.get("app_root") else " (the parent of the docroot)")
             if root else "app root not read"]
    for key, label in (("app_type", "type"), ("startup_file", "startup file"), ("nodejs", "node"),
                       ("app_env", "environment"), ("user", "user")):
        if site.passenger.get(key):
            parts.append(f"{label} {site.passenger[key]}")
    return ", ".join(parts) + f" ({site.passenger_source}); node_apps describes it"


def php_layers(configuration: Configuration, site: Site, handler: Handler) -> list[Layer] | None:
    """The settings that apply to `site` through `handler`, in the order PHP applies them, before the per-directory
    file. None when they cannot be read from this host: a FastCGI address no local pool listens on."""
    if handler.kind == "module":
        if not handler.version:
            return None
        return [ini_layer(configuration, php_build(f"/etc/php/{handler.version}/apache2/")),
                Layer("Apache php_value / php_admin_value outside virtual hosts", tuple(configuration.apache_php)),
                Layer(f"Apache php_value / php_admin_value of {site.source}",
                      tuple(site.php) if site.server == "apache" else ())]
    pool = handler.pool
    if pool is None:
        return None
    layers = [ini_layer(configuration, php_build(file_of(pool.source))),
              Layer(f"pool {pool.name} ({pool.source}): php_value and php_flag, then php_admin_value and "
                    "php_admin_flag", tuple(pool.applied()))]
    if site.server == "nginx":
        layers.append(Layer(f"fastcgi_param PHP_VALUE / PHP_ADMIN_VALUE of {site.source}", tuple(site.php)))
    return layers


def ini_layer(configuration: Configuration, build: PhpBuild) -> Layer:
    """The php.ini of a PHP build, then the ini files of its scan directory: Debian's conf.d of one SAPI, Plesk's and
    cPanel's php.d, or /etc/php.ini then /etc/php.d/*.ini (RHEL)."""
    main, conf_d = build.ini, build.scan

    def in_chain(file: str) -> bool:
        return file == main or file.startswith(conf_d)

    settings = tuple(setting for setting in configuration.ini if in_chain(setting.file))
    files = list(dict.fromkeys(setting.file for setting in settings))
    extra = len([file for file in files if file != main])
    notes = tuple(f"{line.source}: [{line.text.strip()[1:-1]}] section not evaluated"
                  for line in configuration.scoped if in_chain(line.file))
    return Layer(f"ini files: {main}, then {extra} file(s) of {conf_d} in name order", settings, notes)


def per_directory_file(layers: list[Layer], handler: Handler) -> tuple[str | None, str]:
    """The per-directory file PHP reads for this handler, or None and the reason it reads none."""
    if handler.kind == "module":
        return ".htaccess", ""
    steps = effective(layers, "user_ini.filename")
    if steps:
        value = winner(steps).value
        if value == "":
            return None, "user_ini.filename is empty: PHP reads no .user.ini"
        if value != ".user.ini":
            return None, f"user_ini.filename is {value!r}: that file is not read, only .user.ini is"
    return ".user.ini", ""


def per_directory_layer(name: str, path: str, text: str) -> tuple[Layer, list[str]]:
    """The settings of a .user.ini or of the php_value lines of a .htaccess, as `grep -n` printed them."""
    if text.strip() == ABSENT:
        return Layer(f"{path}: absent", ()), []
    settings: list[Setting] = []
    notes: list[str] = []
    for raw in text.splitlines():
        match = GREP_LINE.match(raw)
        if not match:
            continue
        source, written = f"{path}:{match.group(1)}", match.group(2).strip()
        if name == ".htaccess":
            words = apache_words(written)
            if len(words) < 2:
                continue
            if words[0].lower().startswith("php_admin"):
                notes.append(f"{source}: {words[0]} is not allowed in .htaccess (Apache answers 500); not applied")
                continue
            settings.append(Setting(words[1], " ".join(words[2:]), source, written))
        else:
            setting = ini_setting(written, source)
            if setting:
                settings.append(setting)
    return Layer(path, tuple(settings)), notes


def htaccess_passenger(text: str) -> dict[str, str]:
    """The Passenger settings of the Passenger lines that CloudLinux and cPanel write in a docroot's .htaccess, as
    `grep -n` printed them."""
    found: dict[str, str] = {}
    for raw in text.splitlines():
        match = GREP_LINE.match(raw)
        words = apache_words(match.group(2).strip()) if match else []
        if len(words) >= 2 and words[0].lower() in passenger.APACHE_PASSENGER:
            found[passenger.APACHE_PASSENGER[words[0].lower()]] = words[1]
    return found


def effective(layers: Iterable[Layer], name: str) -> list[tuple[Setting, str]]:
    """Every setting of `name`, in the order PHP applies them, with what became of it: the last one wins, except
    that a non-admin setting cannot change a value an admin one set before."""
    steps: list[tuple[Setting, str]] = []
    current: int | None = None
    for layer in layers:
        for setting in layer.settings:
            if setting.name != name:
                continue
            if current is not None and steps[current][0].admin and not setting.admin:
                steps.append((setting, "ignored: an admin value set before cannot be changed"))
                continue
            if current is not None:
                steps[current] = (steps[current][0], "overridden")
            steps.append((setting, "effective"))
            current = len(steps) - 1
    return steps


def winner(steps: list[tuple[Setting, str]]) -> Setting:
    return next(setting for setting, outcome in steps if outcome == "effective")


def explain(site: Site, handler: Handler, layers: list[Layer] | None, directive: str, notes: list[str]) -> str:
    lines = [f"site {' '.join(site.names) or '(no name)'}: {site.server} {site.source}, "
             f"docroot {site.docroot or '(not declared)'}",
             f"php: {handler.describe()}"]
    if layers is None:
        return "\n".join(lines + ["its PHP settings cannot be read from this host"])
    lines.append("applied in this order; the last one wins, but a non-admin setting cannot change an admin value:")
    lines += [f"  {number}. {layer.title}" + ("" if layer.settings else " (nothing)")
              for number, layer in enumerate(layers, 1)]
    lines.append("")
    lines += explain_directive(layers, directive, handler) if directive else explain_all(layers)
    notes = [*notes, *(note for layer in layers for note in layer.notes), NOT_MODELLED[handler.kind]]
    return "\n".join(lines + [""] + [f"note: {note}" for note in notes])


def explain_directive(layers: list[Layer], name: str, handler: Handler) -> list[str]:
    steps = effective(layers, name)
    if not steps:
        similar = sorted({setting.name for layer in layers for setting in layer.settings
                          if setting.name.lower() == name.lower()})
        hint = f" (names are case-sensitive: {', '.join(similar)} is set)" if similar else ""
        return [f"{name}: set by none of these files; PHP's built-in default applies{hint}"]
    if name in MULTI_VALUED:
        return [f"{name}: every line loads one module"] + [f"  {s.source}: {s.written}" for s, _ in steps]
    chosen = winner(steps)
    lines = [f"{name} = {chosen.value}" + ("   (admin value: ini_set() and later non-admin settings cannot "
                                           "change it)" if chosen.admin else "")]
    lines += [f"  {setting.source}: {setting.written}   [{outcome}]" for setting, outcome in steps]
    if name in APPENDED_BY_FPM and handler.kind == "fastcgi":
        lines.append(f"  PHP-FPM adds a pool's {name} to the ini value instead of replacing it")
    return lines


def explain_all(layers: list[Layer]) -> list[str]:
    names = dict.fromkeys(setting.name for layer in layers for setting in layer.settings
                          if setting.name not in MULTI_VALUED)
    rows = ["every directive these files set, with the value that wins:"]
    for name in sorted(names):
        chosen = winner(effective(layers, name))
        rows.append(f"  {name} = {chosen.value}   ({chosen.source}{', admin' if chosen.admin else ''})")
    modules = [setting.value for layer in layers for setting in layer.settings if setting.name in MULTI_VALUED]
    if modules:
        rows.append("modules loaded by these files: " + ", ".join(modules))
    return rows
