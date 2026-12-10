"""wpfiles.py: WordPress as its files show it, and the PHP files of its uploads, without a host."""
from conftest import SERVER_CLOCK

from servergate import wpfiles
from servergate.nodeconfig import File, Wanted
from servergate.output import redact

NOW = int(SERVER_CLOCK.split()[0])   # 2026-12-05 10:00:00 +0100
DOCROOT = "/var/www/acme/current/public"
REAL = "/var/www/acme/releases/42/public"
YESTERDAY = ", written 2026-12-04 09:00 UTC"


def read(bodies: dict[str, str]) -> dict[Wanted, File]:
    """The files of DOCROOT as tools/deployed.WP_HEADERS prints them, written a day before the server's clock."""
    return {Wanted("wordpress", DOCROOT, name): File(f"{REAL}/{name}", body, NOW - 86400)
            for name, body in bodies.items()}


def test_a_header_is_read_as_wordpress_reads_it():
    body = (" * Plugin Name: Akismet Anti-spam: Spam Protection|\n * Version: 5.3|\n * Requires PHP: 7.2|\n"
            " * Update URI: https://plugins.acme.example/akismet|\n * version: 9.9|\n")
    assert wpfiles.header(body) == {"plugin name": "Akismet Anti-spam: Spam Protection", "version": "5.3",
                                    "requires php": "7.2", "update uri": "https://plugins.acme.example/akismet"}
    assert wpfiles.header("<?php /* Plugin Name: Hello Dolly */ ?>|\n") == {"plugin name": "Hello Dolly"}
    assert wpfiles.header("Theme Name: Acme|\n# Version: 3.1|\n") == {"theme name": "Acme", "version": "3.1"}
    assert wpfiles.header(None) == {} and wpfiles.header("Description: none|\n") == {}


def test_a_masked_header_line_keeps_the_lines_after_it():
    """Redaction masks the value after a word such as Password or Token: the seal keeps the mask on its line."""
    assert wpfiles.header(redact("Plugin Name: WP Password Policy|\nVersion: 1.0|\n")) == {
        "plugin name": "WP Password [REDACTED]", "version": "1.0"}
    assert wpfiles.header(redact("Plugin Name: Secure Token|\nVersion: 2.0|\n")) == {
        "plugin name": "Secure Token", "version": "2.0"}
    assert "Version" not in redact("Plugin Name: Secure Token\nVersion: 2.0\n")   # what the seal prevents


def test_the_version_of_the_core():
    assert wpfiles.wp_version("$wp_version = '6.7.1';|\n") == "6.7.1"
    assert wpfiles.wp_version('  $wp_version="6.8-RC1";|\n') == "6.8-RC1"
    assert wpfiles.wp_version(None) is None and wpfiles.wp_version("$wp_db_version = 58975;|\n") is None


def test_installs_find_each_core_and_the_content_tried_first():
    classic = wpfiles.installs(read({"wp-includes/version.php": "$wp_version = '6.7.1';|\n",
                                     "wp-content/plugins/hello.php": ""}))
    assert classic == [wpfiles.Install("", "6.7.1", f"{REAL}/wp-includes/version.php", "wp-content", [])]
    bedrock = wpfiles.installs(read({"wp/wp-includes/version.php": "$wp_version = '6.6.2';|\n",
                                     "app/plugins/acme/acme.php": "", "wp/wp-content/themes/twentytwentyfour/style.css": ""}))
    assert bedrock == [wpfiles.Install("wp", "6.6.2", f"{REAL}/wp/wp-includes/version.php", "app", ["wp/wp-content"])]
    moved = wpfiles.installs(read({"wp/wp-includes/version.php": "", "wp/wp-content/db.php": ""}))
    assert [(found.core, found.version, found.content) for found in moved] == [("wp", None, "wp/wp-content")]
    assert wpfiles.installs(read({"wp-content/plugins/hello.php": ""})) == []
    empty = wpfiles.installs(read({"wp-includes/version.php": "$wp_version = '6.7.1';|\n"}))
    assert empty[0].content is None


def test_an_install_lists_plugins_must_use_plugins_themes_and_drop_ins():
    files = read({
        "wp-includes/version.php": "$wp_version = '6.7.1';|\n",
        "wp-content/plugins/hello.php": "Plugin Name: Hello Dolly|\nVersion: 1.7.2|\n",
        "wp-content/plugins/index.php": "",
        "wp-content/plugins/akismet/akismet.php": "Plugin Name: Akismet Anti-spam|\nVersion: 5.3|\nRequires PHP: 7.2|\n",
        "wp-content/plugins/akismet/class.akismet.php": "",
        "wp-content/plugins/broken/broken.php": "",
        "wp-content/plugins/acme-private/acme-private.php": "Plugin Name: Acme Private|\nVersion: 2.0|\nUpdate URI: false|\n",
        "wp-content/mu-plugins/loader.php": "",
        "wp-content/themes/acme/style.css": "Theme Name: Acme|\nVersion: 3.1|\nRequires PHP: 8.1|\n",
        "wp-content/object-cache.php": "Plugin Name: Redis Object Cache Drop-In|\nVersion: 2.5.4|\n",
    })
    install, = wpfiles.installs(files)
    refused = [File(f"{REAL}/wp-content/db.php", note="REFUSED: 'wp-content/db.php' of ... resolves elsewhere")]
    assert wpfiles.describe_install(DOCROOT, REAL, "nginx site acme.example", install, files, refused) == [
        f"{DOCROOT} -> {REAL} (nginx site acme.example)",
        f"  WordPress 6.7.1, core in {REAL}, content in {REAL}/wp-content",
        "  plugins: 3 installed",
        "    acme-private: Acme Private 2.0, Update URI false: not updated from wordpress.org "
        "(wp-content/plugins/acme-private/acme-private.php)",
        "    akismet: Akismet Anti-spam 5.3, requires PHP 7.2 (wp-content/plugins/akismet/akismet.php)",
        "    hello.php: Hello Dolly 1.7.2 (wp-content/plugins/hello.php)",
        "    directories without a Plugin Name header, which WordPress does not list: broken",
        "  must-use plugins (loaded on every request, whatever their header): 1",
        f"    loader.php: (no header){YESTERDAY}",
        "  themes: 1",
        "    acme: Acme 3.1, requires PHP 8.1",
        "  drop-ins (replace a part of WordPress when present):",
        f"    object-cache.php: Redis Object Cache Drop-In 2.5.4{YESTERDAY}",
        "    advanced-cache.php: absent",
        "    db.php: absent",
        "    sunrise.php: absent",
        "  not read: REFUSED: 'wp-content/db.php' of ... resolves elsewhere",
    ]


def test_an_install_without_content_says_so():
    files = read({"wp/wp-includes/version.php": "", "wp/wp-content/themes/a/style.css": "", "app/plugins/x/x.php": ""})
    install, = wpfiles.installs(files)
    lines = wpfiles.describe_install(DOCROOT, DOCROOT, "apache site shop", install, files, [])
    assert lines[:2] == [f"{DOCROOT} (apache site shop)",
                         f"  WordPress (no $wp_version line), core in {DOCROOT}/wp, content in {DOCROOT}/app"]
    assert lines[-1] == (f"  also found: {DOCROOT}/wp/wp-content, 1 files, not the content directory of this core "
                         "(the one tried first wins)")


WALK = (f"{SERVER_CLOCK}\n@@m walk /srv/uploads|\n"
        f"link|20|deploy|{NOW - 120}|/srv/uploads/evil.PHP|\n"
        f"file|35|www-data|{NOW - 60}|/srv/uploads/2026/12/x.php|\n"
        "@@m shut /srv/uploads/private|\n@@m deep /srv/uploads/a/b/c/d/e/f/g/h/i/j/k/l|\n@@m entries 1500|\n"
        "@@m walk /srv/other|\n@@m closed /srv/other|\n")


def test_the_walk_of_the_uploads_lists_php_files_only():
    walks = wpfiles.parse_walks(WALK, "@@m")
    assert walks.stopped == "" and list(walks.walks) == ["/srv/uploads", "/srv/other"]
    assert wpfiles.describe_walk(walks.walks["/srv/uploads"], walks.clock, 0) == [
        "  1500 entries looked at",
        "  PHP files (.php, .phtml, .phar): 2",
        "    /srv/uploads/2026/12/x.php  35 B, owner www-data, written 2026-12-05 09:59:00",
        "    /srv/uploads/evil.PHP  20 B, owner deploy, written 2026-12-05 09:58:00, a symbolic link, not followed",
        "  deeper than 12 levels, not walked: /srv/uploads/a/b/c/d/e/f/g/h/i/j/k/l",
        "  subdirectories the login user cannot list, not walked: /srv/uploads/private",
    ]
    assert wpfiles.describe_walk(walks.walks["/srv/other"], walks.clock, 1500) == [
        "  not walked: the login user cannot list it"]


def test_a_walk_stopped_early_counts_nothing_and_says_why():
    walks = wpfiles.parse_walks(f"{SERVER_CLOCK}\n@@m walk /srv/uploads|\n@@m stopped time|\n", "@@m")
    assert walks.stopped == "time" and walks.walks["/srv/uploads"].entries is None
    assert wpfiles.describe_walk(walks.walks["/srv/uploads"], walks.clock, 0) == [
        "  PHP files (.php, .phtml, .phar): 0, none"]


def test_a_masked_line_of_the_walk_is_left_out_and_never_joins_another_directory():
    text = redact(f"{SERVER_CLOCK}\n@@m walk /srv/uploads|\n"
                  f"file|10|www-data|{NOW}|/srv/uploads/password reset.php|\n"
                  f"file|11|www-data|{NOW}|/srv/uploads/ok.php|\n"
                  "@@m walk /srv/my secret uploads|\n"
                  f"file|12|www-data|{NOW}|/srv/my secret uploads/x.php|\n")
    walks = wpfiles.parse_walks(text, "@@m")
    assert list(walks.walks) == ["/srv/uploads"]
    assert [entry[0] for entry in walks.walks["/srv/uploads"].php] == ["/srv/uploads/ok.php"]
    assert walks.walks["/srv/uploads"].masked == 1   # the file named to hide behind the redaction is still counted
    assert ("  lines masked by redaction (a name holding password, secret, token... before a space): 1; a PHP file "
            "may be among them") in wpfiles.describe_walk(walks.walks["/srv/uploads"], walks.clock, 0)
