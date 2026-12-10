"""tools/declared.py: the paths a fixed pattern finds under a declared directory (`matching`), as parsed and checked
before anything is read."""
import pytest

from servergate import webconfig
from servergate.output import redact
from servergate.tools.registry import Context
from servergate.tools import declared
from servergate.tools.declared import Expansion, matching, parse_expansions

ASKED = ["/var/www/acme", "/var/www/acme/shop"]


def test_matching_takes_plain_relative_patterns_only():
    template = matching(("wp-includes/version.php", "wp-content/plugins/*/*.php"))
    assert '"$d"/wp-includes/version.php "$d"/wp-content/plugins/*/*.php' in template
    for pattern in ("/etc/*", "a/../b", "$(id)", "a b", "x;y", "*/`id`", "a//b", ""):
        with pytest.raises(ValueError):
            matching((pattern,))


def test_each_path_is_the_one_absolute_line_after_its_marker():
    text = ("@@m dir /var/www/acme|\n/srv/acme|\n"
            "@@m match /var/www/acme/wp-includes/version.php|\n/srv/acme/wp-includes/version.php|\n"
            "@@m match /etc/passwd|\n/etc/passwd|\n"                                   # not under the directory
            "@@m match /var/www/acme/twice.php|\n/srv/acme/twice.php|\n"
            "@@m match /var/www/acme/twice.php|\n/srv/acme/twice.php|\n"               # shows twice: left out
            "@@m match /var/www/acme/relative.php|\nrelative.php|\n"                    # not absolute
            "@@m match /var/www/acme/two.php|\n/a|\n/b|\n"                              # two answers
            "@@m match /var/www/acme/none.php|\n"
            "@@m dir /var/www/other|\n/srv/other|\n@@m match /var/www/other/x.php|\n/srv/other/x.php|\n")
    assert parse_expansions(text, "@@m", ASKED) == {
        "/var/www/acme": Expansion("/srv/acme", {"wp-includes/version.php": "/srv/acme/wp-includes/version.php"})}


def test_a_masked_line_answers_nothing_and_never_moves_a_path_to_another_directory():
    """A directory named `tokens` ends its marker line with a secret-like name: the seal keeps the mask on its line."""
    text = redact("@@m dir /var/www/acme|\n/srv/acme|\n"
                  "@@m match /var/www/acme/plugins/tokens|\n/srv/acme/plugins/tokens|\n"
                  "@@m match /var/www/acme/plugins/x.php|\n/srv/acme/plugins/x.php|\n"
                  "@@m dir /var/www/acme/shop|\n/srv/my password dir|\n"
                  "@@m match /var/www/acme/shop/a.php|\n/srv/shop/a.php|\n")
    found = parse_expansions(text, "@@m", ASKED)
    assert found == {"/var/www/acme": Expansion("/srv/acme", {"plugins/tokens": "/srv/acme/plugins/tokens",
                                                              "plugins/x.php": "/srv/acme/plugins/x.php"})}
    masked_dir = redact("@@m dir /var/www/acme/shop with password x|\n/srv/shop|\n"
                        "@@m match /var/www/acme/shop/a.php|\n/srv/shop/a.php|\n")
    assert parse_expansions(masked_dir, "@@m", ASKED) == {}


def test_a_masked_marker_line_leaves_the_path_before_it_and_is_counted():
    text = redact("@@m dir /var/www/acme|\n/srv/acme|\n"
                  "@@m match /var/www/acme/version.php|\n/srv/acme/version.php|\n"
                  "@@m match /var/www/acme/plugins/token x/x.php|\n/srv/acme/plugins/token x/x.php|\n"
                  "@@m match /var/www/acme/plugins/y.php|\n/srv/acme/plugins/secret y.php|\n")
    found = parse_expansions(text, "@@m", ASKED)["/var/www/acme"]
    assert found.found == {"version.php": "/srv/acme/version.php"} and found.masked == 2


def test_accept_checks_each_path_against_its_declared_directory():
    expansions = {"/var/www/acme": Expansion("/srv/acme", {"composer.lock": "/srv/acme/composer.lock",
                                                           "auth.json": "/srv/acme/auth.json"}),
                  "/var/www/other": Expansion("/srv/other", {"composer.lock": "/srv/other/composer.lock"})}
    accepted, refused = declared.accept("composer", {"/var/www/acme"}, expansions)
    assert list(accepted) == ["/srv/acme/composer.lock"]
    notes = {item.name + " " + item.directory: read.note for item, read in refused.items()}
    assert notes["auth.json /var/www/acme"].startswith("REFUSED: 'auth.json' of '/var/www/acme' resolves to")
    assert notes["composer.lock /var/www/other"] == ("REFUSED: '/var/www/other' is not a docroot declared by the web "
                                                     "server configuration, or its parent")


# -- follow_includes: the files the include lines of nginx and Apache lead to -------------------------------------

def follow(tools, text):
    return declared.follow_includes(Context(tools.config, tools.ssh), "acme-prod", text)


NGINX_CONF = "@@ nginx\n/etc/nginx/nginx.conf:1:http {\n{lines}/etc/nginx/nginx.conf:9:}\n"


def nginx_conf(*includes):
    return NGINX_CONF.replace("{lines}", "".join(f"/etc/nginx/nginx.conf:{n}:include {target};\n"
                                                 for n, target in enumerate(includes, 2)))


def test_plesk_vhosts_are_reached_through_links_into_the_panel_roots(tools, host):
    conf = "/var/www/vhosts/system/acme.example/conf"
    host.files["/etc/nginx/plesk.conf.d/vhosts/acme.example.conf"] = ""
    host.links["/etc/nginx/plesk.conf.d/vhosts/acme.example.conf"] = f"{conf}/nginx.conf"
    host.files[f"{conf}/nginx.conf"] = f"server {{\n  # Plesk\n  include \"{conf}/vhost_nginx.conf\";\n}}\n"
    host.files[f"{conf}/vhost_nginx.conf"] = "client_max_body_size 128m;\n"
    found = follow(tools, nginx_conf("/etc/nginx/conf.d/*.conf", "/etc/nginx/plesk.conf.d/vhosts/*.conf"))
    assert found.patterns["/etc/nginx/plesk.conf.d/vhosts/*.conf"] == webconfig.IncludeRead((f"{conf}/nginx.conf",))
    assert found.patterns[f"{conf}/vhost_nginx.conf"] == webconfig.IncludeRead((f"{conf}/vhost_nginx.conf",))
    assert "/etc/nginx/conf.d/*.conf" not in found.patterns   # the configuration read reads it itself
    assert [line.source for line in found.lines[f"{conf}/nginx.conf"]] == [
        f"{conf}/nginx.conf:1", f"{conf}/nginx.conf:3", f"{conf}/nginx.conf:4"]
    assert len(host.calls) == 4 and found.notes == [] and found.unfollowed == {}


def test_a_file_the_configuration_read_already_holds_is_counted_not_read_again(tools, host):
    host.files["/etc/nginx/sites-enabled/acme"] = "server { }\n"
    text = nginx_conf("/etc/nginx/sites-enabled/ac*") + "/etc/nginx/sites-enabled/acme:1:server { }\n"
    found = follow(tools, text)
    assert found.patterns == {"/etc/nginx/sites-enabled/ac*": webconfig.IncludeRead((), (), 1)}
    assert len(host.calls) == 1   # nothing left to read


def test_matches_that_are_refused_missing_or_not_files_are_said(tools, host):
    host.files["/etc/nginx/snippets/ok.conf"] = "gzip on;\n"
    host.links["/etc/nginx/snippets/dir.conf"] = "/etc/nginx/snippets/dir.conf"   # a directory: not in `files`
    host.files["/etc/nginx/snippets/out.conf"] = "x;\n"
    host.links["/etc/nginx/snippets/out.conf"] = "/srv/acme/nginx.conf"
    found = follow(tools, nginx_conf("snippets/*.conf", "/etc/nginx/none/*.conf", "$prefix/x.conf"))
    assert found.patterns["/etc/nginx/snippets/*.conf"] == webconfig.IncludeRead(
        ("/etc/nginx/snippets/ok.conf",), (
            "/etc/nginx/snippets/out.conf resolves to /srv/acme/nginx.conf, which is outside the readable roots",
            "/etc/nginx/snippets/dir.conf is not a regular file, not read"))
    assert found.patterns["/etc/nginx/none/*.conf"] == webconfig.IncludeRead((), ("no file matches /etc/nginx/none/*.conf",))
    assert set(found.patterns) == {"/etc/nginx/snippets/*.conf", "/etc/nginx/none/*.conf"}


def test_includes_stop_at_the_depth_bound(tools, host):
    for n in range(6):
        host.files[f"/etc/nginx/{n}.conf"] = f"include /etc/nginx/{n + 1}.conf;\n"
    found = follow(tools, nginx_conf("/etc/nginx/0.conf"))
    assert sorted(found.lines) == [f"/etc/nginx/{n}.conf" for n in range(webconfig.MAX_INCLUDE_DEPTH)]
    assert found.unfollowed == {"/etc/nginx/4.conf": f"more than {webconfig.MAX_INCLUDE_DEPTH} levels of include"}
    assert len(host.calls) == 2 * webconfig.MAX_INCLUDE_DEPTH


def test_a_loop_is_read_once(tools, host):
    host.files["/etc/nginx/a.conf"] = "include /etc/nginx/b.conf;\n"
    host.files["/etc/nginx/b.conf"] = "include /etc/nginx/a.conf;\n"
    found = follow(tools, nginx_conf("/etc/nginx/a.conf"))
    assert sorted(found.lines) == ["/etc/nginx/a.conf", "/etc/nginx/b.conf"] and len(host.calls) == 4
    configuration = webconfig.parse(nginx_conf("/etc/nginx/a.conf"), found)
    assert configuration.include_notes == [
        "include loop: /etc/nginx/b.conf:1 leads back to /etc/nginx/a.conf, not read again there"]


def test_a_failed_read_of_the_includes_is_said_and_stops(tools, host):
    host.files["/etc/nginx/a.conf"] = "gzip on;\n"
    host.failing["grep -H -n -v"] = (1, "Connection reset by peer")
    found = follow(tools, nginx_conf("/etc/nginx/a.conf"))
    assert found.notes == ["the include files could not be read: exit 1 Connection reset by peer"]
    assert found.patterns["/etc/nginx/a.conf"].files == () and found.lines == {}
    assert found.patterns["/etc/nginx/a.conf"].notes == (found.notes[0],)


def test_apache_includes_follow_its_server_root(tools, host):
    host.files["/etc/httpd/conf.d/extra/a.conf"] = "<VirtualHost *:443>\nServerName a.acme.example\n</VirtualHost>\n"
    text = ("@@ apache\n/etc/httpd/conf/httpd.conf:1:ServerRoot /etc/httpd\n"
            "/etc/httpd/conf/httpd.conf:2:IncludeOptional conf.d/extra/*.conf\n")
    found = follow(tools, text)
    assert found.patterns["/etc/httpd/conf.d/extra/*.conf"].files == ("/etc/httpd/conf.d/extra/a.conf",)
    assert webconfig.parse(text, found).sites[0].names == ["a.acme.example"]


def test_each_found_path_is_the_one_sealed_line_after_its_match():
    text = ("@@m pattern /etc/nginx/a/*|\n@@m match /etc/nginx/a/x|\n/etc/nginx/a/x|\n"
            "@@m match /etc/nginx/a/y|\nrelative|\n"                     # not absolute: left out
            "@@m match /etc/nginx/a/[MASKED]\n/etc/nginx/a/z|\n"         # its match line lost its seal: counted
            "@@m match /etc/nginx/a/w|\n/etc/nginx/a/[MASKED]\n"         # its answer lost its seal: counted
            "@@m pattern /etc/nginx/b/*|\n@@m more|\n"
            "@@m pattern /etc/nginx/a/*|\n@@m match /etc/nginx/a/dup|\n/etc/nginx/a/dup|\n"   # shows twice: left out
            "@@m pattern /etc/unasked/*|\n@@m match /etc/unasked/x|\n/etc/unasked/x|\n")
    found = declared.parse_include_matches(text, "@@m", ["/etc/nginx/a/*", "/etc/nginx/b/*"])
    assert found["/etc/nginx/a/*"] == declared.Matches([("/etc/nginx/a/x", "/etc/nginx/a/x")], masked=2)
    assert found["/etc/nginx/b/*"] == declared.Matches(more=True)
    assert set(found) == {"/etc/nginx/a/*", "/etc/nginx/b/*"}
