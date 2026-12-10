"""tools/declared.py: the paths a fixed pattern finds under a declared directory (`matching`), as parsed and checked
before anything is read."""
import pytest

from servergate.output import redact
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
