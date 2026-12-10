"""tools/deployed.py: wordpress_inventory, uploads_php, composer_packages, node_lockfiles, permissions and drift.

The marker of each script is pinned to MARKER, so that a test answers the exact script a tool sends.
"""
import hashlib
import posixpath

import pytest
from conftest import FAILED_REPLY, FAILURE, FILE_MTIME, SERVER_CLOCK

from servergate import permissions as access
from servergate import policy, wpfiles
from servergate.tools import Context, declared, deployed
from servergate.tools.declared import CONFIGURATION, DISCOVERY
from servergate.tools.deployed import (DEPENDENCY_LINES, MANIFEST, STAT_PATHS, UPLOADS_MATCHES, UPLOADS_WALK,
                                       WP_HEADERS, WP_MATCHES)

MARKER = "@@m"
NOW = int(SERVER_CLOCK.split()[0])
ACME = "/var/www/acme/current/public"
RELEASE = "/var/www/acme/releases/42/public"
DOCROOTS = "\n".join([ACME, "/var/www/legacy", "/var/www/remote"])
ACME_SITE = "nginx site acme.example www.acme.example"


@pytest.fixture(autouse=True)
def pinned_marker(monkeypatch):
    for module in (declared, deployed):
        monkeypatch.setattr(module, "new_marker", lambda: MARKER)


@pytest.fixture
def web(host, site_configuration):
    host.scripts[CONFIGURATION.render().text] = (0, site_configuration)
    return host


def matches(*found: tuple[str, str, list[tuple[str, str]]]) -> str:
    """What a `matching` script prints: each directory, where it resolves, and each path found in it."""
    out = []
    for directory, real, paths in found:
        out += [f"{MARKER} dir {directory}|", f"{real}|"]
        for path, resolved in paths:
            out += [f"{MARKER} match {path}|", f"{resolved}|"]
    return "".join(line + "\n" for line in out)


def documents(bodies: dict[str, str | None]) -> str:
    """What a reader prints: each path after its header line, with its last write when it exists."""
    return "".join(f"{MARKER} {FILE_MTIME if body is not None else ''} {path}\n{body or ''}"
                   for path, body in bodies.items())


# -- wordpress_inventory ---------------------------------------------------------------------------------------------

def test_wordpress_inventory_reads_the_headers_of_what_a_docroot_holds(tools, web):
    web.scripts[WP_MATCHES.render(directories=DOCROOTS, marker=MARKER).text] = (0, matches(
        (ACME, RELEASE, [(f"{ACME}/wp-includes/version.php", f"{RELEASE}/wp-includes/version.php"),
                         (f"{ACME}/wp-content/plugins/akismet/akismet.php",
                          f"{RELEASE}/wp-content/plugins/akismet/akismet.php"),
                         (f"{ACME}/wp-content/plugins/linked/linked.php", "/opt/plugins/linked/linked.php"),
                         (f"{ACME}/wp-content/plugins/../../wp-config.php", f"{RELEASE}/wp-config.php"),
                         ("/etc/passwd", "/etc/passwd"),
                         (f"{ACME}/wp-content/themes/acme/style.css", f"{RELEASE}/wp-content/themes/acme/style.css")]),
        ("/var/www/legacy", "/var/www/legacy", [])))
    read = [f"{RELEASE}/wp-includes/version.php", f"{RELEASE}/wp-content/plugins/akismet/akismet.php",
            f"{RELEASE}/wp-content/themes/acme/style.css"]
    web.scripts[WP_HEADERS.render(paths="\n".join(read), marker=MARKER).text] = (0, documents({
        read[0]: "$wp_version = '6.7.1';|\n", read[1]: " * Plugin Name: Akismet Anti-spam|\n * Version: 5.3|\n",
        read[2]: "Theme Name: Acme|\nVersion: 3.1|\n"}))
    out = tools.wordpress_inventory("acme-prod")
    assert web.calls[-1] == WP_HEADERS.render(paths="\n".join(read), marker=MARKER).text   # nothing else is read
    assert out.startswith(f"{ACME} -> {RELEASE} ({ACME_SITE})\n"
                          f"  WordPress 6.7.1, core in {RELEASE}, content in {RELEASE}/wp-content\n"
                          "  plugins: 1 installed\n"
                          "    akismet: Akismet Anti-spam 5.3 (wp-content/plugins/akismet/akismet.php)\n")
    assert "    acme: Acme 3.1\n" in out and "    object-cache.php: absent\n" in out
    assert (f"  not read: REFUSED: 'wp-content/plugins/linked/linked.php' of '{ACME}' resolves to "
            "'/opt/plugins/linked/linked.php': only the version.php of WordPress, the headers of its plugins, themes "
            "and drop-ins at their place under the docroot are read\n") in out
    assert "  not read: REFUSED: 'wp-content/plugins/../../wp-config.php'" in out and "/etc/passwd" not in out
    assert "no WordPress in: /var/www/legacy; /var/www/remote (not a directory of the host)\n" in out
    assert out.endswith(wpfiles.LIMITS + "\n")


def test_a_path_that_redaction_masks_is_counted_not_passed_over(tools, web):
    """A plugin directory named `token x` would hide behind the redaction: its line loses its seal and is counted."""
    web.scripts[WP_MATCHES.render(directories=DOCROOTS, marker=MARKER).text] = (0, matches(
        (ACME, RELEASE, [(f"{ACME}/wp-includes/version.php", f"{RELEASE}/wp-includes/version.php"),
                         (f"{ACME}/wp-content/plugins/token x/x.php", f"{RELEASE}/wp-content/plugins/token x/x.php"),
                         (f"{ACME}/wp-content/plugins/ok/ok.php", f"{RELEASE}/wp-content/plugins/password y/ok.php")])))
    read = [f"{RELEASE}/wp-includes/version.php"]
    web.scripts[WP_HEADERS.render(paths="\n".join(read), marker=MARKER).text] = (0, documents({
        read[0]: "$wp_version = '6.7.1';|\n"}))
    out = tools.wordpress_inventory("acme-prod")
    assert web.calls[-1] == WP_HEADERS.render(paths="\n".join(read), marker=MARKER).text   # version.php is still read
    assert f"  WordPress 6.7.1, core in {RELEASE}" in out
    assert (f"paths masked by redaction (a name holding password, secret, token... before a space), not read: "
            f"{ACME}: 2\n") in out
    web.scripts[UPLOADS_MATCHES.render(directories=DOCROOTS, marker=MARKER).text] = (0, matches(
        (ACME, RELEASE, [(f"{ACME}/wp-content/uploads", "/srv/secret uploads")])))
    assert tools.uploads_php("acme-prod") == (f"paths masked by redaction (a name holding password, secret, token... "
                                              f"before a space), not walked: {ACME}: 1\n")


def test_wordpress_inventory_needs_a_docroot(tools, host):
    host.scripts[CONFIGURATION.render().text] = (0, "@@ nginx\nNOT FOUND: none\n@@ apache\nNOT FOUND: none\n@@ php\n")
    assert tools.wordpress_inventory("acme-prod").startswith("NOT FOUND: no docroot of this host")


def test_wordpress_inventory_returns_the_failed_search(tools, web):
    web.failing[WP_MATCHES.render(directories=DOCROOTS, marker=MARKER).text] = FAILURE
    assert tools.wordpress_inventory("acme-prod") == FAILED_REPLY


# -- uploads_php -----------------------------------------------------------------------------------------------------

def test_uploads_php_walks_the_uploads_directories_a_docroot_leads_to(tools, web):
    web.scripts[UPLOADS_MATCHES.render(directories=DOCROOTS, marker=MARKER).text] = (0, matches(
        (ACME, RELEASE, [(f"{ACME}/wp-content/uploads", "/var/www/acme/shared/uploads")]),
        ("/var/www/legacy", "/var/www/legacy", [("/var/www/legacy/wp-content/uploads", "/etc")])))
    walk = UPLOADS_WALK.render(directories="/var/www/acme/shared/uploads", marker=MARKER).text
    web.scripts[walk] = (0, f"{SERVER_CLOCK}\n{MARKER} walk /var/www/acme/shared/uploads|\n"
                            f"file|35|www-data|{NOW - 60}|/var/www/acme/shared/uploads/2026/12/x.php|\n"
                            f"{MARKER} entries 1500|\n")
    out = tools.uploads_php("acme-prod")
    assert web.calls[-1] == walk
    assert out == (
        "server time 2026-12-05 10:00:00 (UTC+0100)\n\n"
        f"/var/www/acme/shared/uploads <- {ACME}/wp-content/uploads ({ACME_SITE})\n"
        "  1500 entries looked at\n  PHP files (.php, .phtml, .phar): 1\n"
        "    /var/www/acme/shared/uploads/2026/12/x.php  35 B, owner www-data, written 2026-12-05 09:59:00\n\n"
        "not walked: REFUSED: 'wp-content/uploads' of '/var/www/legacy' resolves to '/etc': only wp-content/uploads, "
        "app/uploads, wp/wp-content/uploads at their place under the docroot, or a directory named uploads that they "
        "lead to are read\n")


def test_uploads_php_without_uploads_and_a_walk_stopped_early(tools, web):
    search = UPLOADS_MATCHES.render(directories=DOCROOTS, marker=MARKER).text
    web.scripts[search] = (0, matches((ACME, RELEASE, [])))
    assert tools.uploads_php("acme-prod").startswith("NOT FOUND: no uploads directory (wp-content/uploads, "
                                                     "app/uploads, wp/wp-content/uploads)")
    web.scripts[search] = (0, matches((ACME, RELEASE, [(f"{ACME}/wp-content/uploads", f"{RELEASE}/wp-content/uploads"),
                                                       (f"{ACME}/app/uploads", "/srv/uploads")])))
    web.scripts[UPLOADS_WALK.render(directories=f"{RELEASE}/wp-content/uploads\n/srv/uploads", marker=MARKER).text] = (
        0, f"{SERVER_CLOCK}\n{MARKER} walk {RELEASE}/wp-content/uploads|\n{MARKER} stopped time|\n")
    out = tools.uploads_php("acme-prod")
    assert f"/srv/uploads <- {ACME}/app/uploads ({ACME_SITE})\n  not walked: the walk stopped before it\n" in out
    assert out.endswith("the walk stopped early (200000 entries or 20 s): the directories after it were not "
                        "looked at\n")


# -- composer_packages -----------------------------------------------------------------------------------------------

COMPOSER_DIRECTORIES = [ACME, "/var/www/acme/current", "/var/www/legacy", "/var/www", "/var/www/remote"]


def test_composer_packages_reads_the_lock_and_what_is_installed_in_a_docroot_and_its_parent(tools, web):
    project = "/var/www/acme/current"
    for directory in COMPOSER_DIRECTORIES:
        for name in policy.COMPOSER_FILES:
            if directory != project:
                web.missing.add(posixpath.join(directory, name))
    web.links[f"{project}/composer.lock"] = "/home/deploy/.config/composer/auth.json"
    installed = f"{project}/vendor/composer/installed.json"
    reader = DEPENDENCY_LINES.render(paths=installed, marker=MARKER).text
    web.scripts[reader] = (0, documents({installed: '2:    "packages": [|\n4:            "name": "laravel/framework",|\n'
                                                    '5:            "version": "v11.9.3",|\n9:    "dev": false,|\n'}))
    out = tools.composer_packages("acme-prod")
    assert web.calls[-1] == reader and "auth.json" not in reader
    assert out == (
        f"{project} (parent of the docroot of {ACME_SITE})\n"
        "  composer.lock: not read: REFUSED: 'composer.lock' of '/var/www/acme/current' resolves to "
        "'/home/deploy/.config/composer/auth.json': only composer.lock, vendor/composer/installed.json at their place "
        "under that directory are read\n"
        "  composer.lock: absent\n"
        "  vendor/composer/installed.json, written 2026-12-04 18:00 UTC: 1 installed, without the development "
        "packages (composer install --no-dev)\n"
        "  installed: laravel/framework v11.9.3\n")


def test_composer_packages_without_composer(tools, web):
    for directory in COMPOSER_DIRECTORIES:
        web.missing.update(posixpath.join(directory, name) for name in policy.COMPOSER_FILES)
    assert tools.composer_packages("acme-prod").startswith(
        "NOT FOUND: no composer.lock or vendor/composer/installed.json in the docroots of this host or their parents: "
        f"{ACME}, /var/www/acme/current, /var/www/legacy, /var/www, /var/www/remote")


# -- node_lockfiles --------------------------------------------------------------------------------------------------

def node_roots(tools) -> list[str]:
    return sorted({posixpath.normpath(root) for root in declared.inspect(Context(tools.config, tools.ssh),
                                                                         "acme-prod").roots})


def test_node_lockfiles_pins_and_installed_versions_of_each_application(tools, node_host):
    roots = node_roots(tools)
    assert "/srv/acme-api" in roots and "/srv/acme-web" in roots
    node_host.links["/srv/acme-web/pnpm-lock.yaml"] = "/root/pnpm-lock.yaml"
    bodies = {f"{root}/{name}": None for root in roots for name in policy.NODE_LOCKFILES}
    del bodies["/srv/acme-web/pnpm-lock.yaml"]
    bodies["/srv/acme-api/package-lock.json"] = ('3:  "lockfileVersion": 3,|\n20:    "node_modules/express": {|\n'
                                                 '21-      "version": "4.19.2",|\n30:    "node_modules/pg": {|\n'
                                                 '31-      "version": "8.11.3",|\n')
    bodies["/srv/acme-api/node_modules/.package-lock.json"] = bodies["/srv/acme-api/package-lock.json"].replace(
        "8.11.3", "8.11.5")
    bodies["/srv/acme-web/yarn.lock"] = '5:next@14.2.3:|\n6-  version "14.2.3"|\n'
    reader = DEPENDENCY_LINES.render(paths="\n".join(bodies), marker=MARKER).text
    node_host.scripts[reader] = (0, documents(bodies))
    out = tools.node_lockfiles("acme-prod")
    assert reader in node_host.calls and "/root/pnpm-lock.yaml" not in reader
    api = out[out.index("/srv/acme-api"):]
    assert ("  package.json: 2 dependencies\n"
            "  express ^4.19.2: package-lock.json 4.19.2, installed 4.19.2\n"
            "  pg ^8.11.0: package-lock.json 8.11.3, installed 8.11.5 (installed differs from the lockfile)\n") in api
    web = out[out.index("/srv/acme-web"):]
    assert ("  pnpm-lock.yaml: not read: REFUSED: 'pnpm-lock.yaml' of '/srv/acme-web' resolves to "
            "'/root/pnpm-lock.yaml'") in web
    assert "  next 14.2.3: yarn.lock 14.2.3\n" in web


def test_node_lockfiles_without_an_application(tools, host):
    host.scripts[DISCOVERY.render().text] = (0, "")
    assert tools.node_lockfiles("acme-prod").startswith("NOT FOUND: no Node.js application root on this host")


# -- permissions -----------------------------------------------------------------------------------------------------

def stat_script() -> str:
    """STAT_PATHS for the site configuration of conftest: the paths of pool acme, whose user is acme."""
    targets = access.php_targets(ACME, "/var/www/acme/current")
    targets.append(access.Target("/var/log/php/acme.error.log", "write", "PHP error_log of pool acme", optional=False))
    return STAT_PATHS.render(paths="\n".join(target.path for target in targets), users="acme", marker=MARKER).text


def test_permissions_compares_the_pool_user_with_the_paths_its_php_writes(tools, web):
    web.scripts[DISCOVERY.render().text] = (0, "")
    script = stat_script()
    root ="755|root|root|directory|/var/www|\n755|root|root|directory|/var|\n755|root|root|directory|/|\n"
    web.scripts[script] = (0, (
        f"{MARKER} path {ACME}|\n{MARKER} chain {ACME}|\n755|deploy|deploy|directory|{ACME}|\n"
        "755|deploy|deploy|directory|/var/www/acme/current|\n755|deploy|deploy|directory|/var/www/acme|\n" + root
        + f"{MARKER} chain {ACME}|\n755|deploy|deploy|directory|{ACME}|\n"
        "755|deploy|deploy|directory|/var/www/acme/current|\n755|deploy|deploy|directory|/var/www/acme|\n" + root
        + f"{MARKER} path {ACME}/wp-content/uploads|\n{MARKER} chain {ACME}/wp-content/uploads|\n"
        f"755|deploy|deploy|directory|{ACME}/wp-content/uploads|\n"
        f"{MARKER} chain {ACME}/wp-content/uploads|\n755|deploy|deploy|directory|{ACME}/wp-content/uploads|\n"
        f"{MARKER} path /var/log/php/acme.error.log|\n{MARKER} chain /var/log/php|\n"
        "775|root|acme|directory|/var/log/php|\n"
        f"{MARKER} chain /var/log/php|\n775|root|acme|directory|/var/log/php|\n{MARKER} user acme|acme|\n"))
    out = tools.permissions("acme-prod")
    assert web.calls[-1] == script
    assert out.startswith(
        f"{ACME_SITE} ({ACME}): PHP-FPM pool acme: runs as acme (groups acme)\n"
        f"  read  {ACME} (docroot): allowed\n"
        f"  write {ACME}/wp-content/uploads (WordPress uploads): write DENIED at {ACME}/wp-content/uploads "
        "(755 deploy:deploy): acme is neither owner nor in group deploy, which has r-x\n"
        "  write /var/log/php/acme.error.log (PHP error_log of pool acme): absent; can be created in /var/log/php\n\n")
    assert ("nginx site legacy.acme.example (/var/www/legacy): PHP-FPM pool legacy: its user is not set, or written "
            "with a variable (none): not compared\n") in out
    assert "nginx site remote.acme.example (/var/www/remote): FastCGI 203.0.113.20:9000: " in out
    assert out.endswith(access.LIMITS + "\n")


def test_permissions_says_when_the_node_applications_could_not_be_listed(tools, web):
    web.failing[DISCOVERY.render().text] = FAILURE
    web.scripts[stat_script()] = (0, f"{MARKER} user acme|acme|\n")
    out = tools.permissions("acme-prod")
    assert "Node.js applications not looked at: exit 255 ssh: connect to host 203.0.113.10 port 22: timed out, " \
           "token=[REDACTED]\n" in out


# -- drift -----------------------------------------------------------------------------------------------------------

@pytest.fixture
def repository(tmp_path, monkeypatch):
    """The repository whose .mcp.json starts this server, the working directory of the server."""
    root = tmp_path / "repo"
    (root / "web").mkdir(parents=True)
    (root / ".mcp.json").write_text("{}")
    (root / "web" / "index.php").write_bytes(b"<?php\n")
    (root / "web" / "new.php").write_bytes(b"new\n")
    monkeypatch.chdir(root)
    return root


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def test_drift_compares_a_declared_directory_with_the_repository(tools, web, repository):
    web.links["/var/www/acme/current"] = "/var/www/acme/releases/42"
    script = MANIFEST.render(directory="/var/www/acme/releases/42", marker=MARKER).text
    base = "/var/www/acme/releases/42"
    hotfix, injected = sha(b"<?php!\n"), sha(b"evil\n")
    web.scripts[script] = (0, f"size 7 {base}/index.php|\nsize 5 {base}/x.php|\n{hotfix}  {base}/index.php|\n"
                              f"{injected}  {base}/x.php|\n")
    out = tools.drift("acme-prod", "/var/www/acme/current", "web")
    assert web.calls[-1] == script and web.calls[-2] == "readlink -f -- /var/www/acme/current"
    assert out.startswith(f"/var/www/acme/current -> {base} on acme-prod, against {repository.resolve() / 'web'}\n")
    assert ("host: 2 files; repository: 2 files; the same content: 0\n"
            "different on the host (a hotfix, or a deployment from another commit): 1\n"
            "  index.php  host 7 B, repository 6 B\n"
            "only on the host (injected, generated, or deleted from the repository): 1\n  x.php\n"
            "only in the repository (not deployed, or built elsewhere): 1\n  new.php\n") in out


@pytest.mark.parametrize("path", ["..", "../..", "/etc", "C:\\Windows", "web/../../.."])
def test_drift_refuses_a_path_out_of_the_repository_before_any_connection(tools, web, repository, path):
    assert tools.drift("acme-prod", "/var/www/acme/current", path).startswith("REFUSED")
    assert web.calls == []


@pytest.mark.parametrize("root", ["/", "/etc", "/var/www", f"{ACME}/wp-content", "/var/www/acme/current/../..",
                                  "var/www/legacy", "$(touch /tmp/pwn)"])
def test_drift_refuses_a_root_the_host_does_not_declare(tools, web, repository, root):
    web.scripts[DISCOVERY.render().text] = (0, "")
    assert tools.drift("acme-prod", root).startswith("REFUSED")
    assert not any(call.startswith(("readlink", "R=")) for call in web.calls)


def test_drift_never_walks_the_whole_file_system(tools, web, repository):
    web.links["/var/www/legacy"] = "/"
    assert tools.drift("acme-prod", "/var/www/legacy").startswith(
        "REFUSED: '/var/www/legacy' resolves to /: the whole file system is never walked")
    assert web.calls[-1] == "readlink -f -- /var/www/legacy"


def test_drift_says_why_an_application_root_is_not_known(tools, web, repository):
    web.failing[DISCOVERY.render().text] = FAILURE
    out = tools.drift("acme-prod", "/srv/acme-api")
    assert out.startswith("REFUSED: '/srv/acme-api' is not a docroot") and "could not be listed: exit 255" in out


def test_drift_takes_an_application_root(tools, node_host, repository):
    script = MANIFEST.render(directory="/srv/acme-api", marker=MARKER).text
    node_host.scripts[script] = (0, "")
    out = tools.drift("acme-prod", "/srv/acme-api")
    assert node_host.calls[-1] == script and out.startswith("/srv/acme-api on acme-prod, against ")


def test_drift_outside_a_repository(make_tools, host, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert make_tools().drift("acme-prod", ACME).startswith("REFUSED: this server does not run in a repository")
    assert host.calls == []


def test_the_secret_globs_reach_the_walk_without_their_case():
    assert deployed.nocase(".env*") == ".[eE][nN][vV]*" and deployed.nocase("*.p12") == "*.[pP]12"
    for glob in policy.SECRET_GLOBS:
        assert deployed.nocase(glob) in MANIFEST.template
