"""WordPress as its files show it, without running it: the version of its core, the headers of its plugins, must-use
plugins, themes and drop-ins, and the PHP files of its uploads directory.

Pure functions over text that already went through `SSH.read()`, redaction included: nothing here reaches a host or
decides a refusal. The paths come from policy.WORDPRESS_FILES and policy.WORDPRESS_UPLOADS, under a docroot that the
web server configuration declares; tools/deployed.py finds, checks and reads them.
"""
from __future__ import annotations

import posixpath
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone

from servergate import confparse, logparse, policy
from servergate.nodeconfig import File, Wanted

# A header line as WordPress's get_file_data() reads it in the first 8 KiB of a file: `Plugin Name: Akismet`, after
# comment characters, case-insensitive. The first line of a name wins.
HEADER_LINE = re.compile(r"^(?:[ \t]*<\?php)?[ \t/*#@]*(Plugin Name|Theme Name|Version|Requires PHP|Update URI):(.*)$",
                         re.IGNORECASE)
HEADER_END = re.compile(r"\s*(?:\*/|\?>).*")
WP_VERSION = re.compile(r"""\$wp_version\s*=\s*['"]([^'"]+)['"]""")
# The content directories that go with a core, in the order they are tried.
CONTENTS_OF_CORE = {"": ("wp-content",), "wp": ("wp-content", "app", "wp/wp-content")}

LIMITS = ("Installed is not active: which plugins and theme are active is in the database, which is not read. "
          "WordPress is looked for in the docroot, in wp/ (its own directory, Bedrock) with its content in wp-content, "
          "app (Bedrock) or wp/wp-content; a WP_CONTENT_DIR or WP_PLUGIN_DIR that wp-config.php sets elsewhere is not "
          "seen. Headers are read in the first 8 KiB of each file, as WordPress reads them.")


def header(body: str | None) -> dict[str, str]:
    """The header values of a file, by lower-case name."""
    values: dict[str, str] = {}
    for raw in (body or "").splitlines():
        line, _ = confparse.unseal(raw)   # a masked line keeps its mask: the value shows [REDACTED]
        match = HEADER_LINE.match(line)
        if match:
            values.setdefault(match.group(1).lower(), HEADER_END.sub("", match.group(2)).strip())
    return values


def wp_version(body: str | None) -> str | None:
    match = WP_VERSION.search(body or "")
    return match.group(1) if match else None


@dataclass
class Install:
    """A WordPress core in a docroot and the content directory that goes with it, as paths relative to the docroot."""

    core: str
    version: str | None
    version_file: str
    content: str | None
    others: list[str] = field(default_factory=list)   # other candidate content directories that hold files


def installs(files: dict[Wanted, File]) -> list[Install]:
    """The WordPress cores found in one docroot (`files`: its read files, by relative path) and their content."""
    by_name = {item.name: read for item, read in files.items()}
    found: list[Install] = []
    for core in policy.WORDPRESS_CORES:
        read = by_name.get(posixpath.join(core, "wp-includes/version.php"))
        if read is None:
            continue
        holding = [content for content in CONTENTS_OF_CORE[core]
                   if any(name.startswith(content + "/") for name in by_name)]
        found.append(Install(core, wp_version(read.body), read.path, holding[0] if holding else None, holding[1:]))
    return found


def describe_install(docroot: str, real: str, owners: str, install: Install, files: dict[Wanted, File],
                     refused: list[File]) -> list[str]:
    core = posixpath.join(real, install.core) if install.core else real
    out = [f"{docroot}" + (f" -> {real}" if real != docroot else "") + f" ({owners})",
           f"  WordPress {install.version or '(no $wp_version line)'}, core in {core}"
           + (f", content in {posixpath.join(real, install.content)}" if install.content else
              ", no content directory found (no plugin, theme or drop-in in the places looked at)")]
    if install.content:
        out += describe_content(install.content, files)
    for other in install.others:
        count = sum(1 for item in files if item.name.startswith(other + "/"))
        out.append(f"  also found: {posixpath.join(real, other)}, {count} files, not the content directory of this core "
                   "(the one tried first wins)")
    out += [f"  not read: {read.note}" for read in refused]
    return out


def describe_content(content: str, files: dict[Wanted, File]) -> list[str]:
    inside = {item.name[len(content) + 1:]: read for item, read in files.items() if item.name.startswith(content + "/")}
    plugins: dict[str, list[tuple[str, dict[str, str]]]] = defaultdict(list)
    for name, read in sorted(inside.items()):
        parts = name.split("/")
        if parts[0] == "plugins" and len(parts) in (2, 3):   # plugins/hello.php, plugins/akismet/akismet.php
            plugins[parts[1]].append((name, header(read.body)))
    out: list[str] = []
    listed = [(slug, name, values) for slug, entries in sorted(plugins.items()) for name, values in entries
              if values.get("plugin name")]
    without = sorted(slug for slug, entries in plugins.items()
                     if not any(values.get("plugin name") for _, values in entries) and not slug.endswith(".php"))
    out.append(f"  plugins: {len(listed)} installed" + ("" if listed else ", none"))
    out += [f"    {slug}: {describe_header(values, 'plugin name')} ({content}/{name})" for slug, name, values in listed]
    if without:
        out.append("    directories without a Plugin Name header, which WordPress does not list: " + ", ".join(without))
    must_use = sorted((name, read) for name, read in inside.items() if name.startswith("mu-plugins/"))
    out.append(f"  must-use plugins (loaded on every request, whatever their header): {len(must_use)}"
               + ("" if must_use else ", none"))
    out += [f"    {name[len('mu-plugins/'):]}: {describe_header(header(read.body), 'plugin name')}"
            + written(read.mtime) for name, read in must_use]
    themes = sorted((name.split("/")[1], header(read.body)) for name, read in inside.items()
                    if name.startswith("themes/"))
    out.append(f"  themes: {len(themes)}" + ("" if themes else ", none"))
    out += [f"    {slug}: {describe_header(values, 'theme name')}" for slug, values in themes]
    drop_ins = []
    for name in policy.WORDPRESS_DROP_INS:
        read = inside.get(name)
        drop_ins.append(f"    {name}: " + (f"{describe_header(header(read.body), 'plugin name')}{written(read.mtime)}"
                                          if read else "absent"))
    out += ["  drop-ins (replace a part of WordPress when present):"] + drop_ins
    return out


def describe_header(values: dict[str, str], title: str) -> str:
    if not values:
        return "(no header)"
    parts = [values.get(title) or "(no name)"]
    if values.get("version"):
        parts[0] += f" {values['version']}"
    if values.get("requires php"):
        parts.append(f"requires PHP {values['requires php']}")
    if values.get("update uri"):
        parts.append(f"Update URI {values['update uri']}: not updated from wordpress.org")
    return ", ".join(parts)


def written(mtime: int | None) -> str:
    if mtime is None:
        return ""
    return f", written {datetime.fromtimestamp(mtime, timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}"


# -- PHP files in uploads -----------------------------------------------------------------------------------------

@dataclass
class Walk:
    """What the walk of one uploads directory found."""

    directory: str
    php: list[tuple[str, int, str, int, bool]] = field(default_factory=list)   # (path, size, owner, mtime, link)
    deep: list[str] = field(default_factory=list)       # directories below the depth bound, not walked
    shut: list[str] = field(default_factory=list)       # subdirectories the login user cannot list
    closed: bool = False                                # the login user cannot list it
    entries: int | None = None                          # entries seen when it ended; None: the walk stopped first
    masked: int = 0                                     # lines that redaction masked: a PHP file may hide among them


@dataclass
class Walks:
    clock: logparse.Clock | None
    walks: dict[str, Walk]
    stopped: str = ""        # "entries" or "time": the bound that ended the walk early


def parse_walks(text: str, marker: str) -> Walks:
    """The output of tools/deployed.UPLOADS_WALK: the server's clock, then each walked directory."""
    clock, rest = logparse.read_clock(text)
    walks: dict[str, Walk] = {}
    current: Walk | None = None
    stopped = ""
    for raw in rest.splitlines():
        line, sealed = confparse.unseal(raw)
        if not sealed:   # masked by redaction: counted, and a masked `walk` line ends the walk before it
            if raw.startswith(marker + " walk "):
                current = None
            elif current is not None and raw:
                current.masked += 1
            continue
        if line.startswith(marker + " "):
            word, _, value = line[len(marker) + 1:].partition(" ")
            if word == "walk":
                current = walks.setdefault(value, Walk(value))
            elif current is None:
                continue
            elif word == "closed":
                current.closed = True
            elif word == "deep":
                current.deep.append(value)
            elif word == "shut":
                current.shut.append(value)
            elif word == "entries" and value.isdigit():
                current.entries = int(value)
            elif word == "stopped":
                stopped = value
            continue
        parts = line.split("|", 4)
        if current is None or len(parts) != 5 or parts[0] not in ("file", "link") or not parts[1].isdigit() \
                or not parts[3].isdigit():
            continue
        current.php.append((parts[4], int(parts[1]), parts[2], int(parts[3]), parts[0] == "link"))
    return Walks(clock, walks, stopped)


def describe_walk(walk: Walk, clock: logparse.Clock | None, before: int) -> list[str]:
    """The lines of one walked directory; `before`: the entries counted before it, the count being cumulative."""
    if walk.closed:
        return ["  not walked: the login user cannot list it"]
    out = []
    if walk.entries is not None:
        out.append(f"  {walk.entries - before} entries looked at")
    out.append(f"  PHP files (.php, .phtml, .phar): {len(walk.php)}" + ("" if walk.php else ", none"))
    for path, size, owner, mtime, link in sorted(walk.php, key=lambda entry: -entry[3]):
        when = (clock.show(datetime.fromtimestamp(mtime, clock.zone)) if clock
                else datetime.fromtimestamp(mtime, timezone.utc).strftime("%Y-%m-%d %H:%M UTC"))
        kind = ", a symbolic link, not followed" if link else ""
        out.append(f"    {path}  {size} B, owner {owner}, written {when}{kind}")
    if walk.masked:
        out.append(f"  lines masked by redaction (a name holding password, secret, token... before a space): "
                   f"{walk.masked}; a PHP file may be among them")
    for paths, label in ((walk.deep, f"deeper than {DEPTH} levels, not walked"),
                         (walk.shut, "subdirectories the login user cannot list, not walked")):
        if paths:
            out.append(f"  {label}: " + ", ".join(paths[:20])
                       + (f", and {len(paths) - 20} more" if len(paths) > 20 else ""))
    return out


# The bounds of the walk, spliced into tools/deployed.UPLOADS_WALK: it must end within the 30 s timeout of a call.
DEPTH = 12
MAX_ENTRIES = 200_000
BUDGET_SECONDS = 20
