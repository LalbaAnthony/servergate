"""The code deployed on a host, without running it: the WordPress core, plugins and themes a docroot holds, the PHP
files of its uploads, the Composer and Node.js dependencies as installed, the permissions of the paths the code
needs against the user that runs it, and the drift between a deployed directory and the local repository.

Nothing here loads wp-config.php or runs PHP, Node.js, Composer or a package manager (invariant 10). Each directory is
named by the host, a docroot that the web server configuration declares, its project directory or an application
root, never by the agent; only drift takes a directory from the agent, which must be one of those
(policy.check_drift_root). The files under it are found at fixed relative paths (policy.WORDPRESS_FILES,
COMPOSER_FILES, NODE_LOCKFILES, WORDPRESS_UPLOADS), resolved on the host and checked by policy.py before a read, and
a read prints only the lines the reply needs: header lines, `name` and `version` lines, top-level entries. A walk
lists names, sizes, owners and digests, never content.
"""
from __future__ import annotations

import posixpath
from collections import defaultdict
from pathlib import Path

from servergate import confparse, manifest, nodeconfig, packages, policy, webconfig, wpfiles
from servergate import permissions as access   # `permissions` is the name of a tool below
from servergate.nodeconfig import Wanted
from servergate.output import Failed, NotFound, Refused, clip
from servergate.script import Script
from servergate.ssh import new_marker
from servergate.tools.declared import (Expansion, accept, expand, fetch, inspect, matching, read_accepted,
                                       web_configuration, web_configuration_if_readable)
from servergate.tools.reading import SCAN_LIMIT
from servergate.tools.registry import Context, tool

# -- scripts -------------------------------------------------------------------------------------------------------

# Every line these scripts print after the clock ends with SEAL (confparse.SEAL): a line that redaction masked shows
# it, and the line after it stays whole. SEALED, after a command, seals each line that it prints.
SEAL = confparse.SEAL
SEALED = " | sed 's/$/" + SEAL + "/'"

# The WordPress files of each docroot, found by the patterns of policy.WORDPRESS_FILES and resolved.
WP_MATCHES = Script(matching(policy.WORDPRESS_FILES))
# What WordPress itself reads of them, after a line `<marker> <last write> <path>`: the $wp_version line of
# version.php, the header lines in the first 8 KiB of the others.
WP_HEADERS = Script(
    "printf '%s\\n' {paths} | while IFS= read -r p; do "
    "printf '%s %s %s\\n' {marker} \"$(stat -c %Y -- \"$p\" 2>/dev/null)\" \"$p\"; [ -f \"$p\" ] || continue; "
    "case \"$p\" in */wp-includes/version.php) grep -m 1 -E '^[[:space:]]*\\$wp_version[[:space:]]*=' -- \"$p\""
    + SEALED + ";; "
    "*) head -c 8192 -- \"$p\" | grep -i -E "
    "'^([[:space:]]*<\\?php)?[[:space:]/*#@]*(Plugin Name|Theme Name|Version|Requires PHP|Update URI):'"
    + SEALED + ";; esac; done; true")

# The uploads directories of each docroot (policy.WORDPRESS_UPLOADS), resolved.
UPLOADS_MATCHES = Script(matching(policy.WORDPRESS_UPLOADS))
PHP_NAMES = "*.[pP][hH][pP]|*.[pP][hH][tT][mM][lL]|*.[pP][hH][aA][rR]"
# The server's clock, then a walk of each uploads directory without `find`: a recursive function over globs, hidden
# names included, symbolic links never followed, bounded in depth, in entries and in time. It prints `stat` of the
# .php, .phtml and .phar files only (size, owner, last write), never a byte of a file.
UPLOADS_WALK = Script(
    "date '+%s %z'; t=$(date +%s); n=0; s=0; "
    "w() {{ for f in \"$1\"/* \"$1\"/.[!.]* \"$1\"/..?*; do "
    "[ \"$s\" = 0 ] || return 0; [ -e \"$f\" ] || [ -L \"$f\" ] || continue; n=$((n+1)); "
    "if [ \"$n\" -gt " + str(wpfiles.MAX_ENTRIES) + " ]; then s=1; printf '%s stopped entries" + SEAL + "\\n' "
    "{marker}; return 0; fi; "
    "if [ $((n % 1000)) = 0 ] && [ $(($(date +%s) - t)) -ge " + str(wpfiles.BUDGET_SECONDS) + " ]; then "
    "s=1; printf '%s stopped time" + SEAL + "\\n' {marker}; return 0; fi; "
    "if [ -L \"$f\" ]; then case \"$f\" in " + PHP_NAMES + ") stat -c 'link|%s|%U|%Y|%n" + SEAL + "' -- \"$f\";; "
    "esac; elif [ -d \"$f\" ]; then "
    "if [ ! -r \"$f\" ] || [ ! -x \"$f\" ]; then printf '%s shut %s" + SEAL + "\\n' {marker} \"$f\"; "
    "elif [ \"$2\" -lt " + str(wpfiles.DEPTH) + " ]; then w \"$f\" $(($2+1)); "
    "else printf '%s deep %s" + SEAL + "\\n' {marker} \"$f\"; fi; "
    "elif [ -f \"$f\" ]; then case \"$f\" in " + PHP_NAMES + ") stat -c 'file|%s|%U|%Y|%n" + SEAL + "' -- \"$f\";; "
    "esac; fi; done; }}; "
    "printf '%s\\n' {directories} | while IFS= read -r d; do printf '%s walk %s" + SEAL + "\\n' {marker} \"$d\"; "
    "if [ -d \"$d\" ] && [ -r \"$d\" ] && [ -x \"$d\" ]; then w \"$d\" 1; "
    "[ \"$s\" = 0 ] && printf '%s entries %s" + SEAL + "\\n' {marker} \"$n\"; "
    "else printf '%s closed %s" + SEAL + "\\n' {marker} \"$d\"; fi; done; true")

# The lines of a Composer file or a lockfile that packages.py reads, after a line `<marker> <last write> <path>`:
# Composer's sections and `name` / `version` lines (four spaces a level, as Composer writes; eight in the bare list of
# Composer 1's installed.json, whose dev-package-names are listed too); yarn.lock's entries and
# the line after each; pnpm-lock.yaml up to its `packages:` section; the top-level entries of an npm lockfile and the
# two lines after each.
DEPENDENCY_LINES = Script(
    "printf '%s\\n' {paths} | while IFS= read -r p; do "
    "printf '%s %s %s\\n' {marker} \"$(stat -c %Y -- \"$p\" 2>/dev/null)\" \"$p\"; [ -f \"$p\" ] || continue; "
    "case \"$p\" in "
    "*/composer.lock) grep -n -E '^ {{4}}\"(packages|packages-dev)\": |^ {{12}}\"(name|version)\": ' -- \"$p\""
    + SEALED + ";; "
    "*/installed.json) grep -n -E '^ {{4}}\"(packages|dev|dev-package-names)\": "
    "|^( {{8}}| {{12}})\"(name|version)\": |^ {{8}}\"[^\"]*\",?$' -- \"$p\"" + SEALED + ";; "
    "*/yarn.lock) grep -n -A 1 -E '^[^[:space:]#].*:$' -- \"$p\"" + SEALED + ";; "
    "*/pnpm-lock.yaml) sed -n '/^packages:/q;s/$/" + SEAL + "/;p' -- \"$p\";; "
    "*) grep -n -A 2 -E '^  \"lockfileVersion\"|^ {{4}}\"(node_modules/)?(@[^/\"]+/)?[^/\"]*\": \\{{$' -- \"$p\""
    + SEALED + ";; esac; done; true")

# For each path, the nearest part of it that exists and where that resolves, each with the owner, group, mode and type
# of every component up to /; a `hidden` line when that part is a directory the login user cannot search, the path
# then perhaps existing out of its sight; then the groups of each user.
STAT_PATHS = Script(
    "printf '%s\\n' {paths} | while IFS= read -r p; do printf '%s path %s" + SEAL + "\\n' {marker} \"$p\"; "
    "q=$p; while [ -n \"$q\" ] && [ ! -e \"$q\" ] && [ ! -L \"$q\" ]; do q=${{q%/*}}; done; [ -n \"$q\" ] || q=/; "
    "[ \"$q\" = \"$p\" ] || [ ! -d \"$q\" ] || [ -x \"$q\" ] || printf '%s hidden %s" + SEAL + "\\n' {marker} \"$q\"; "
    "r=$(readlink -f -- \"$q\") || r=''; "
    "for c in \"$q\" \"$r\"; do [ -n \"$c\" ] || continue; printf '%s chain %s" + SEAL + "\\n' {marker} \"$c\"; "
    "while :; do stat -c '%a|%U|%G|%F|%n" + SEAL + "' -- \"$c\" 2>/dev/null "
    "|| printf '?|||unknown|%s" + SEAL + "\\n' \"$c\"; "
    "[ \"$c\" = / ] && break; c=${{c%/*}}; [ -n \"$c\" ] || c=/; done; done; done; "
    "printf '%s\\n' {users} | while IFS= read -r u; do [ -n \"$u\" ] || continue; "
    "printf '%s user %s|%s" + SEAL + "\\n' {marker} \"$u\" \"$(id -Gn -- \"$u\" 2>/dev/null)\"; done; true")


def nocase(glob: str) -> str:
    """A shell glob that matches whatever the case of its letters: .env* -> .[eE][nN][vV]*."""
    return "".join(f"[{c.lower()}{c.upper()}]" if c.isalpha() else c for c in glob)


SECRET_CASES = "|".join(nocase(glob) for glob in policy.SECRET_GLOBS)
# The size and SHA-256 of every regular file of a resolved directory, outside the excluded directories (manifest.py)
# and the secrets files by name, which are never opened: a recursive function over globs, symbolic links listed and
# never followed, bounded in depth, in files and in time. One `stat` and one `sha256sum` per directory.
MANIFEST = Script(
    "R={directory}; t=$(date +%s); n=0; s=0; k=0; "
    "m() {{ [ \"$s\" = 0 ] || return 0; "
    "for f in \"$1\"/* \"$1\"/.[!.]* \"$1\"/..?*; do [ -d \"$f\" ] && [ ! -L \"$f\" ] || continue; "
    "case \"${{f##*/}}\" in " + "|".join(manifest.EXCLUDED_NAMES) + ") continue;; esac; "
    "case \"${{f#\"$R\"/}}\" in " + "|".join(manifest.EXCLUDED_PATHS) + ") continue;; esac; "
    "if [ \"$2\" -lt " + str(manifest.DEPTH) + " ]; then m \"$f\" $(($2+1)); "
    "else printf '%s deep %s" + SEAL + "\\n' {marker} \"$f\"; fi; done; "
    "[ \"$s\" = 0 ] || return 0; k=$((k+1)); "
    "if [ $((k % 50)) = 0 ] && [ $(($(date +%s) - t)) -ge " + str(manifest.BUDGET_SECONDS) + " ]; then "
    "s=1; printf '%s stopped time" + SEAL + "\\n' {marker}; return 0; fi; "
    "d=$1; set --; "
    "for f in \"$d\"/* \"$d\"/.[!.]* \"$d\"/..?*; do "
    "if [ -L \"$f\" ]; then printf '%s link %s" + SEAL + "\\n' {marker} \"$f\"; continue; fi; "
    "[ -f \"$f\" ] || continue; "
    "case \"${{f##*/}}\" in " + SECRET_CASES + ") continue;; esac; "
    "n=$((n+1)); if [ \"$n\" -gt " + str(manifest.MAX_FILES) + " ]; then s=1; "
    "printf '%s stopped files" + SEAL + "\\n' {marker}; break; fi; set -- \"$@\" \"$f\"; done; "
    "[ \"$#\" -eq 0 ] || {{ stat -c 'size %s %n" + SEAL + "' -- \"$@\"; sha256sum -- \"$@\"" + SEALED + "; }} "
    "2>/dev/null; }}; "
    "[ -d \"$R\" ] && m \"$R\" 1; true")


# -- shared --------------------------------------------------------------------------------------------------------

def owners(sites: list[webconfig.Site]) -> str:
    return ", ".join(dict.fromkeys(site.label for site in sites))


def docroots(ctx: Context, host: str) -> dict[str, list[webconfig.Site]]:
    """The docroots of this host that the web server configuration declares, with their sites. A failed read raises
    Failed; none raises NotFound."""
    found = web_configuration(ctx, host).local_docroots()
    if not found:
        raise NotFound("no docroot of this host in the nginx or Apache configuration read; call sites")
    return found


def app_labels(apps: list[nodeconfig.App]) -> dict[str, list[str]]:
    """The applications of each root directory, by their title up to its details."""
    labels: dict[str, list[str]] = defaultdict(list)
    for app in apps:
        if app.root:
            labels[posixpath.normpath(app.root)].append(app.title.split(" (")[0].split(", ")[0])
    return labels


def masked_paths(expansions: dict[str, Expansion], what: str) -> list[str]:
    """The line that says how many paths of each directory redaction masked: a name holding a secret word before a
    space hides a path, which is then not read, and the reply must not pass over it."""
    counts = [f"{directory}: {expansion.masked}" for directory, expansion in expansions.items() if expansion.masked]
    if not counts:
        return []
    return [f"paths masked by redaction (a name holding password, secret, token... before a space), {what}: "
            + ", ".join(counts), ""]


# -- tools ---------------------------------------------------------------------------------------------------------

@tool
def wordpress_inventory(ctx: Context, host: str) -> str:
    """Which WordPress each docroot runs, without WP-CLI and without running PHP: the core version
    (wp-includes/version.php), every installed plugin, must-use plugin and theme with its version, Requires PHP and
    Update URI headers, and the drop-ins (object-cache.php, advanced-cache.php, db.php, sunrise.php). Looks for WordPress
    in each docroot the web server configuration declares, in wp/ (its own directory, Bedrock), with its content in
    wp-content, app (Bedrock) or wp/wp-content. Installed is not active: that is in the database. The opt-in wordpress
    tool asks WP-CLI instead."""
    roots = docroots(ctx, host)
    expansions = expand(ctx, host, WP_MATCHES, roots)
    accepted, refused = accept("wordpress", set(roots), expansions)
    files = read_accepted(ctx, host, accepted, WP_HEADERS)
    out: list[str] = []
    without: list[str] = []
    for docroot, sites in roots.items():
        expansion = expansions.get(docroot)
        if expansion is None or expansion.real is None:
            without.append(f"{docroot} (not a directory of the host)")
            continue
        mine = {item: read for item, read in files.items() if item.directory == docroot}
        notes = [read for item, read in refused.items() if item.directory == docroot]
        found = wpfiles.installs(mine)
        if not found:
            without.append(docroot + (f" ({len(notes)} files refused: {notes[0].note})" if notes else ""))
            continue
        for index, install in enumerate(found):
            out += wpfiles.describe_install(docroot, expansion.real, owners(sites), install, mine,
                                            notes if index == 0 else []) + [""]
    if without:
        out += ["no WordPress in: " + "; ".join(without), ""]
    out += masked_paths(expansions, "not read")
    out.append(wpfiles.LIMITS)
    return clip("\n".join(out) + "\n")


@tool
def uploads_php(ctx: Context, host: str) -> str:
    """PHP files where WordPress keeps uploads: a .php, .phtml or .phar file under wp-content/uploads (or Bedrock's
    app/uploads, wp/wp-content/uploads) of a docroot the web server configuration declares is almost always an
    injected backdoor. Lists each one's path, size, owner and last write, never its content; a tiny index.php is often
    a plugin's guard against directory listing. The walk is bounded in depth, entries and time, and says when it
    stopped early. Compare the owner and time with the logs of the site."""
    roots = docroots(ctx, host)
    expansions = expand(ctx, host, UPLOADS_MATCHES, roots)
    accepted, refused = accept("uploads", set(roots), expansions)
    if not accepted and not refused and not any(expansion.masked for expansion in expansions.values()):
        raise NotFound("no uploads directory (" + ", ".join(policy.WORDPRESS_UPLOADS) + ") in the docroots of this "
                       "host: " + ", ".join(roots))
    out: list[str] = []
    if accepted:
        marker = new_marker()
        walks = wpfiles.parse_walks(ctx.ssh.read(host, UPLOADS_WALK.render(directories="\n".join(accepted),
                                                                            marker=marker)), marker)
        if walks.clock:
            out += [f"server time {walks.clock.show(walks.clock.now)} (UTC{walks.clock.offset()})", ""]
        before = 0
        for real, items in accepted.items():
            asked = list(dict.fromkeys(posixpath.join(item.directory, item.name) for item in items))
            sites = owners([site for item in items for site in roots[item.directory]])
            out.append(real + ("" if asked == [real] else " <- " + ", ".join(asked)) + f" ({sites})")
            walk = walks.walks.get(real)
            if walk is None:
                out += ["  not walked: the walk stopped before it", ""]
                continue
            out += wpfiles.describe_walk(walk, walks.clock, before) + [""]
            before = walk.entries if walk.entries is not None else before
        if walks.stopped:
            out.append(f"the walk stopped early ({wpfiles.MAX_ENTRIES} entries or {wpfiles.BUDGET_SECONDS} s): "
                       "the directories after it were not looked at")
    out += [f"not walked: {read.note}" for read in refused.values()]
    out += masked_paths(expansions, "not walked")
    return clip("\n".join(out).rstrip() + "\n")


@tool
def composer_packages(ctx: Context, host: str) -> str:
    """The PHP dependencies as deployed: in each docroot the web server configuration declares and in its parent
    (Laravel, Symfony, Bedrock), what composer.lock pins and what vendor/composer/installed.json says is installed,
    with the exact version of each package, where they differ, and whether the development packages were deployed
    (composer install without --no-dev). Reads only the name and version lines; auth.json is never read."""
    directories: dict[str, list[str]] = {}
    for docroot, sites in docroots(ctx, host).items():
        clean = posixpath.normpath(docroot)
        directories.setdefault(clean, []).append(f"docroot of {owners(sites)}")
        parent = posixpath.dirname(clean)
        if parent != clean:
            directories.setdefault(parent, []).append(f"parent of the docroot of {owners(sites)}")
    wanted = [Wanted("composer", directory, name) for directory in directories for name in policy.COMPOSER_FILES]
    files = fetch(ctx, host, wanted, {"composer": set(directories)}, DEPENDENCY_LINES)
    out: list[str] = []
    for directory, labels in directories.items():
        read = {name: files.get(Wanted("composer", directory, name)) for name in policy.COMPOSER_FILES}
        present = {name: entry for name, entry in read.items() if entry and entry.body is not None and not entry.note}
        notes = [f"  {name}: not read: {entry.note}" for name, entry in read.items() if entry and entry.note]
        if not present and not notes:
            continue
        lock, installed = present.get("composer.lock"), present.get("vendor/composer/installed.json")
        out.append(f"{directory} ({'; '.join(labels)})")
        out += notes
        out += packages.describe_composer(
            (packages.parse_composer(lock.body or ""), lock.mtime) if lock else None,
            (packages.parse_composer(installed.body or ""), installed.mtime) if installed else None)
        out.append("")
    if not out:
        raise NotFound("no composer.lock or vendor/composer/installed.json in the docroots of this host or their "
                       "parents: " + ", ".join(directories))
    return clip("\n".join(out).rstrip() + "\n")


@tool
def node_lockfiles(ctx: Context, host: str) -> str:
    """The Node.js dependencies as deployed: in each application root node_apps finds, every direct dependency of
    package.json with its range, the version package-lock.json, npm-shrinkwrap.json, yarn.lock or pnpm-lock.yaml pins,
    and the version npm really installed (node_modules/.package-lock.json); which development dependencies were
    installed, several lockfiles, and none. Reads only the top-level entries of a lockfile; .npmrc and .yarnrc.yml are
    never read."""
    inspected = inspect(ctx, host)
    roots = sorted({posixpath.normpath(root) for root in inspected.roots})
    if not roots:
        raise NotFound("no Node.js application root on this host; node_apps says what it found")
    wanted = [Wanted("app", root, name) for root in roots for name in policy.NODE_LOCKFILES]
    files = fetch(ctx, host, wanted, {"app": set(roots)}, DEPENDENCY_LINES)
    labels = app_labels(nodeconfig.applications(inspected.found, inspected.configuration, inspected.files))
    out: list[str] = []
    empty: list[str] = []
    for root in roots:
        package = inspected.files.get(Wanted("app", root, "package.json"))
        lockfiles: dict[str, tuple[packages.Lockfile, int | None]] = {}
        notes: list[str] = []
        for name in policy.NODE_LOCKFILES:
            read = files.get(Wanted("app", root, name))
            if read is not None and read.note:
                notes.append(f"  {name}: not read: {read.note}")
            elif read is not None and read.body is not None:
                lockfiles[name] = (packages.PARSERS[name](read.body), read.mtime)
        body = package.body if package and package.body is not None and not package.note else None
        if body is None and not lockfiles and not notes:
            empty.append(root)
            continue
        out.append(root + (f" ({'; '.join(dict.fromkeys(labels[root]))})" if labels.get(root) else ""))
        out += notes + packages.describe_lockfiles(body, lockfiles) + [""]
    if empty:
        out.append("no package.json and no lockfile in: " + ", ".join(empty))
    return clip("\n".join(out).rstrip() + "\n")


@tool
def permissions(ctx: Context, host: str) -> str:
    """Why an upload, a cache write or a log file fails: for each docroot, the user that runs its PHP (the PHP-FPM
    pool's user, or Apache's for its PHP module), and for each Node.js application its user (the unit's User=, the PM2
    daemon's user), checked against the owner, group and mode of every component of the paths that code needs: the
    docroot, WordPress uploads and cache, Laravel's storage and bootstrap/cache, Symfony's var, the pool's PHP
    error_log, the application root and its PM2 logs. Says which component denies and why. ACLs and SELinux are not
    compared."""
    configuration = web_configuration(ctx, host)
    subjects: list[access.Subject] = []
    seen: set[tuple[str, str]] = set()
    for docroot, sites in configuration.local_docroots().items():
        for site in sites:
            for handler in site.handlers:
                subject = php_subject(configuration, docroot, site, handler)
                if subject and (docroot, subject.title) not in seen:
                    seen.add((docroot, subject.title))
                    subjects.append(subject)
    notes: list[str] = []
    try:
        inspected = inspect(ctx, host)
        apps = nodeconfig.applications(inspected.found, inspected.configuration, inspected.files)
        subjects += [subject for app in apps for subject in [node_subject(app)] if subject]
    except Failed as failure:
        notes.append("Node.js applications not looked at: " + " ".join(str(failure).splitlines()[:2]))
    if not subjects:
        raise NotFound("no site with a PHP handler and no Node.js application with a root on this host; call sites "
                       "and node_apps")
    paths = list(dict.fromkeys(target.path for subject in subjects for target in subject.targets))
    users = sorted({subject.user for subject in subjects if subject.user and subject.user != "root"})
    marker = new_marker()
    text = ctx.ssh.read(host, STAT_PATHS.render(paths="\n".join(paths), users="\n".join(users), marker=marker))
    chains, groups = access.parse_stat(text, marker)
    out = access.describe(subjects, chains, groups) + notes + [access.LIMITS]
    return clip("\n".join(out).rstrip() + "\n")


def php_subject(configuration: webconfig.Configuration, docroot: str, site: webconfig.Site,
                handler: webconfig.Handler) -> access.Subject | None:
    """Who runs the PHP of a site through `handler`, and the paths that PHP needs; None for a handler that is not
    PHP's."""
    project = policy.project_directory(docroot)
    if handler.kind == "fastcgi" and handler.pool is None:
        return access.Subject(f"{site.label} ({docroot}): FastCGI {handler.target}", "", None, [],
                              handler.note or "no PHP-FPM pool of this host listens there: its user is not known")
    if handler.kind == "fastcgi" and handler.pool is not None:
        pool = handler.pool
        user, group = pool.get("user"), pool.get("group")
        title = f"{site.label} ({docroot}): PHP-FPM pool {pool.name}"
        targets = access.php_targets(docroot, project)
        error_logs = [setting.value for setting in pool.applied() if setting.name == "error_log"]
        if error_logs and error_logs[-1].startswith("/") and "$" not in error_logs[-1]:
            targets.append(access.Target(posixpath.normpath(error_logs[-1]), "write",
                                         f"PHP error_log of pool {pool.name}", optional=False))
        note = ""
    elif handler.kind == "module":
        user, group = configuration.apache_user, configuration.apache_group
        title = f"{site.label} ({docroot}): Apache PHP module"
        targets = access.php_targets(docroot, project)
        note = configuration.apache_note
    else:
        return None
    if not access.usable_user(user):
        return access.Subject(title, "", None, [], f"its user is not set, or written with a variable ({user or 'none'}):"
                              " not compared")
    return access.Subject(title, user or "", group if access.usable_user(group) else None, targets, note)


def node_subject(app: nodeconfig.App) -> access.Subject | None:
    """Who runs a Node.js application, and the paths it needs: its root, and the PM2 logs its user writes. None
    without a root."""
    if not app.root or not app.root.startswith("/"):
        return None
    title = app.title.split(" (")[0].split(", ")[0]
    targets = [access.Target(posixpath.normpath(app.root), "read", "application root", optional=False)]
    targets += [access.Target(posixpath.normpath(path), "write", "PM2 log", optional=False) for path in app.writes]
    if not access.usable_user(app.user):
        return access.Subject(title, "", None, [], f"its user is not known ({app.user or 'not set'}): not compared")
    return access.Subject(title, app.user, None, targets)


@tool
def drift(ctx: Context, host: str, root: str, path: str = ".") -> str:
    """Hotfixes made on the server and files injected there: compares the size and SHA-256 of every file of `root`, a
    docroot that sites lists, the project directory of a `public` docroot (Laravel, Symfony) or an application root
    that node_apps lists, with the directory `path` of the local repository (relative to it, "." by default). Leaves
    out .git, vendor, node_modules, uploads, cache, dist and build directories, the runtime data of Laravel and
    Symfony, secrets files by name and symbolic links, on both sides. Lists the files that differ, those only on the
    host and those only in the repository; CRLF line ends of a Windows checkout are told apart."""
    local = policy.check_repository_path(Path.cwd(), path)
    configuration = web_configuration_if_readable(ctx, host)
    declared: set[str] = set()
    if configuration:
        for docroot in configuration.local_docroots():
            declared |= {posixpath.normpath(docroot), policy.project_directory(docroot)}
    unknown = ""
    if root.startswith("/") and posixpath.normpath(root) not in declared:
        try:
            declared |= {posixpath.normpath(found) for found in inspect(ctx, host).roots}
        except Failed as failure:   # the refusal below says the application roots are not known
            unknown = " ".join(str(failure).splitlines()[:2])
    try:
        policy.check_drift_root(declared, root)
    except Refused as refusal:
        if not unknown:
            raise
        raise Refused(f"{refusal.message} (the Node.js applications could not be listed: {unknown})") from None
    real = ctx.ssh.resolve(host, posixpath.normpath(root))
    policy.check_drift_real(root, real)
    marker = new_marker()
    text = ctx.ssh.read(host, MANIFEST.render(directory=real, marker=marker), limit=SCAN_LIMIT)
    remote = manifest.parse_host(text, marker, real)
    mine = manifest.local_side(local)
    head = [f"{root}" + (f" -> {real}" if real != posixpath.normpath(root) else "") + f" on {host}, against {local}",
            "left out on both sides: directories named " + ", ".join(manifest.EXCLUDED_NAMES) + "; "
            + ", ".join(manifest.EXCLUDED_PATHS) + "; secrets files by name; symbolic links", ""]
    return clip("\n".join(head + manifest.compare(remote, mine, local)) + "\n")


