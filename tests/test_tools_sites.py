"""tools/sites.py: sites and php_effective."""
import pytest

from servergate.tools.declared import CONFIGURATION
from servergate.tools.sites import PER_DIRECTORY


def configure_acme(host, site_configuration, user_ini="1:memory_limit = 1G\n2:upload_max_filesize = 128M\n"):
    """The configuration of conftest, a docroot that is a symbolic link to a release, and its .user.ini."""
    host.scripts[CONFIGURATION.render().text] = (0, site_configuration)
    host.links["/var/www/acme/current/public"] = "/var/www/acme/releases/42/public"
    host.scripts[PER_DIRECTORY[".user.ini"].render(path="/var/www/acme/releases/42/public/.user.ini").text] = (
        0, user_ini)


def test_sites_reads_the_configuration_in_one_call(tools, host, site_configuration):
    host.scripts[CONFIGURATION.render().text] = (0, site_configuration)
    out = tools.sites("acme-prod")
    assert host.calls == [CONFIGURATION.render().text]
    assert "PHP-FPM at unix:/var/run/php/php8.3-fpm-acme.sock" in out and "pool acme, PHP 8.3" in out
    assert "privkey.pem" not in out


def test_sites_parses_a_configuration_longer_than_a_reply(tools, host, site_configuration):
    filler = "".join(f"/etc/nginx/conf.d/filler.conf:{n}:add_header X-Filler-{n} value;\n" for n in range(1, 2001))
    assert len(filler) > 60_000
    host.scripts[CONFIGURATION.render().text] = (0, site_configuration.replace("@@ nginx\n", "@@ nginx\n" + filler))
    out = tools.sites("acme-prod")
    assert "pool acme, PHP 8.3" in out and "[truncated" not in out and "incomplete" not in out


def test_sites_without_a_web_server_or_a_connection(tools, host):
    host.scripts[CONFIGURATION.render().text] = (0, "@@ nginx\nNOT FOUND: x\n@@ apache\nNOT FOUND: y\n@@ php\n")
    assert tools.sites("acme-prod") == "NOT FOUND: no readable nginx or Apache configuration on this host"
    host.scripts[CONFIGURATION.render().text] = (255, "ssh: connect to host 203.0.113.10 port 22: timed out")
    assert tools.sites("acme-prod").startswith("exit 255\n")
    assert tools.php_effective("acme-prod", "acme.example").startswith("exit 255\n")


def test_php_effective_follows_the_order_php_applies(tools, host, site_configuration):
    configure_acme(host, site_configuration)
    out = tools.php_effective("acme-prod", "www.acme.example", "memory_limit")
    assert out.splitlines()[0] == ("site acme.example www.acme.example: nginx /etc/nginx/sites-enabled/acme:1, "
                                   "docroot /var/www/acme/current/public")
    assert "\nmemory_limit = 512M   (admin value" in out
    assert "\n  /var/www/acme/releases/42/public/.user.ini:1: memory_limit = 1G   [ignored" in out
    assert host.commands() == ["echo", "readlink", "readlink", "if"]
    out = tools.php_effective("acme-prod", "acme.example", "upload_max_filesize")
    assert "\nupload_max_filesize = 128M\n" in out and out.count("\nsite ") == 0   # one block: port 80 has no PHP


def test_php_effective_says_when_the_user_ini_is_absent(tools, host, site_configuration):
    configure_acme(host, site_configuration, user_ini="@@ absent\n")
    out = tools.php_effective("acme-prod", "acme.example", "memory_limit")
    assert "\n  4. /var/www/acme/releases/42/public/.user.ini: absent (nothing)\n" in out


def test_php_effective_refuses_a_user_ini_that_leads_out_of_the_docroot(tools, host, site_configuration):
    configure_acme(host, site_configuration)
    host.links["/var/www/acme/releases/42/public/.user.ini"] = "/etc/shadow"
    out = tools.php_effective("acme-prod", "acme.example", "memory_limit")
    assert out.startswith("REFUSED") and "only .user.ini, .htaccess directly inside the docroot" in out
    assert host.commands() == ["echo", "readlink", "readlink"]


def test_php_effective_without_a_site_a_handler_or_a_local_pool(tools, host, site_configuration):
    configure_acme(host, site_configuration)
    assert tools.php_effective("acme-prod", "other.example").startswith("NOT FOUND: no site named 'other.example'")
    assert tools.php_effective("acme-prod", "shop.acme.example").startswith(
        "NOT FOUND: 'shop.acme.example' declares no PHP handler")
    remote = tools.php_effective("acme-prod", "remote.acme.example")
    assert remote.endswith("its PHP settings cannot be read from this host")
    assert "readlink" not in host.commands()


def test_php_effective_reads_only_the_php_lines_of_htaccess(tools, host, apache_configuration):
    host.scripts[CONFIGURATION.render().text] = (0, apache_configuration)
    read = PER_DIRECTORY[".htaccess"].render(path="/var/www/shop/.htaccess").text
    host.scripts[read] = (0, "3:php_value upload_max_filesize 32M\n")
    assert "\nupload_max_filesize = 32M\n" in tools.php_effective("acme-prod", "shop.acme.example", "upload_max_filesize")
    assert host.calls[-1] == read and "php_(admin_)?(value|flag)" in read


@pytest.mark.parametrize("site, directive", [
    ("acme.example; touch /tmp/pwn", ""), ("$(touch /tmp/pwn)", "memory_limit"),
    ("acme.example", "memory_limit'; touch /tmp/pwn; '"), ("-oProxyCommand=id", "-e x -f /etc/passwd"),
])
def test_php_effective_never_sends_its_arguments_to_the_host(tools, host, site_configuration, site, directive):
    """`site` selects among the parsed sites and `directive` filters locally: neither enters a script."""
    configure_acme(host, site_configuration)
    tools.php_effective("acme-prod", site, directive)
    assert not any("pwn" in call or "ProxyCommand" in call or "passwd" in call for call in host.calls)
    assert host.calls[0] == CONFIGURATION.render().text


def test_php_effective_says_when_the_user_ini_cannot_be_read(tools, host, site_configuration):
    configure_acme(host, site_configuration)
    host.scripts[PER_DIRECTORY[".user.ini"].render(path="/var/www/acme/releases/42/public/.user.ini").text] = (
        2, "grep: /var/www/acme/releases/42/public/.user.ini: Permission denied")
    out = tools.php_effective("acme-prod", "acme.example", "memory_limit")
    assert ("\nnote: /var/www/acme/releases/42/public/.user.ini could not be read: grep: "
            "/var/www/acme/releases/42/public/.user.ini: Permission denied\n") in out
