"""tools/sites.py: sites, php_effective and tls_certificates."""
import pytest
from conftest import HANDSHAKE, INCLUDE_MATCHES_TEXT, INCLUDED_LINES_TEXT, TLS_HANDSHAKES_TEXT, value

from servergate.tools.declared import CONFIGURATION
from servergate.tools.sites import PER_DIRECTORY


def configure_acme(host, site_configuration, user_ini="1:memory_limit = 1G\n2:upload_max_filesize = 128M\n"):
    """The configuration of conftest, a docroot that is a symbolic link to a release, and its .user.ini."""
    host.scripts[CONFIGURATION.render().text] = (0, site_configuration)
    host.links["/var/www/acme/current/public"] = "/var/www/acme/releases/42/public"
    host.scripts[PER_DIRECTORY[".user.ini"].render(path="/var/www/acme/releases/42/public/.user.ini").text] = (
        0, user_ini)


def test_sites_reads_the_configuration_in_one_call_then_follows_its_includes(tools, host, site_configuration):
    host.scripts[CONFIGURATION.render().text] = (0, site_configuration)
    out = tools.sites("acme-prod")
    assert host.calls[0] == CONFIGURATION.render().text and len(host.calls) == 2
    assert value(INCLUDE_MATCHES_TEXT.fullmatch(host.calls[1])["patterns"]) == "/etc/nginx/snippets/fastcgi-php.conf"
    assert "PHP-FPM at unix:/var/run/php/php8.3-fpm-acme.sock" in out and "pool acme, PHP 8.3" in out
    assert "privkey.pem" not in out
    assert ("  include, not read: snippets/fastcgi-php.conf (no file matches /etc/nginx/snippets/fastcgi-php.conf)\n"
            in out)


def test_sites_counts_the_lines_of_an_include_in_the_block_that_includes_it(tools, host, site_configuration):
    """Debian's snippet holds the FastCGI handler and includes fastcgi.conf: two levels, two connections each."""
    host.scripts[CONFIGURATION.render().text] = (0, site_configuration.replace(
        "        fastcgi_pass unix:/var/run/php/php8.3-fpm-acme.sock;\n", ""))
    host.files["/etc/nginx/snippets/fastcgi-php.conf"] = (
        "# regex to split $uri\nfastcgi_split_path_info ^(.+?\\.php)(/.*)$;\ninclude fastcgi.conf;\n"
        "fastcgi_pass unix:/var/run/php/php8.3-fpm-acme.sock;\n")
    host.files["/etc/nginx/fastcgi.conf"] = "fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;\n"
    out = tools.sites("acme-prod")
    assert [INCLUDE_MATCHES_TEXT.fullmatch(call) is not None for call in host.calls[1:]] == [True, False, True, False]
    assert value(INCLUDED_LINES_TEXT.fullmatch(host.calls[2])["paths"]) == "/etc/nginx/snippets/fastcgi-php.conf"
    assert value(INCLUDED_LINES_TEXT.fullmatch(host.calls[4])["paths"]) == "/etc/nginx/fastcgi.conf"
    assert ("  php: PHP-FPM at unix:/var/run/php/php8.3-fpm-acme.sock in `location ~ \\.php$` -> pool acme, PHP 8.3"
            in out)
    assert "  include: snippets/fastcgi-php.conf -> /etc/nginx/snippets/fastcgi-php.conf\n" in out
    assert "  include: fastcgi.conf -> /etc/nginx/fastcgi.conf\n" in out


def test_sites_never_reads_an_include_outside_the_roots_or_a_secrets_file(tools, host, site_configuration):
    host.scripts[CONFIGURATION.render().text] = (0, site_configuration.replace(
        "include snippets/fastcgi-php.conf;", "include snippets/*.conf;"))
    host.files["/etc/nginx/snippets/a.conf"] = "fastcgi_param A 1;\n"
    host.files["/etc/nginx/snippets/b.conf"] = "fastcgi_param B 1;\n"
    host.links["/etc/nginx/snippets/b.conf"] = "/home/deploy/notes.conf"
    host.files["/etc/nginx/snippets/site.key.conf"] = "x\n"
    host.links["/etc/nginx/snippets/site.key.conf"] = "/etc/nginx/ssl/site.key"
    out = tools.sites("acme-prod")
    assert value(INCLUDED_LINES_TEXT.fullmatch(host.calls[2])["paths"]) == "/etc/nginx/snippets/a.conf"
    assert ("  include: snippets/*.conf -> /etc/nginx/snippets/a.conf; not read: /etc/nginx/snippets/b.conf resolves "
            "to /home/deploy/notes.conf, which is outside the readable roots; /etc/nginx/snippets/site.key.conf is a "
            "secrets file by name; it is never read\n") in out


def test_sites_says_when_its_includes_cannot_be_followed(tools, host, site_configuration):
    host.scripts[CONFIGURATION.render().text] = (0, site_configuration)
    host.failing["while IFS= read -r g"] = (255, "ssh: connect to host 203.0.113.10 port 22: timed out")
    out = tools.sites("acme-prod")
    assert "pool acme, PHP 8.3" in out
    assert ("  include, not read: snippets/fastcgi-php.conf (the include lines could not be expanded: exit 255 ssh: "
            "connect to host 203.0.113.10 port 22: timed out)\n") in out
    assert out.count("the include lines could not be expanded") == 2   # the site's line, and the note at the end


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
    assert host.commands() == ["echo", "printf", "readlink", "readlink", "if"]   # printf: the include line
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
    assert host.commands() == ["echo", "printf", "readlink", "readlink"]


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


# -- tls_certificates ------------------------------------------------------------------------------------------------

def test_tls_certificates_checks_each_site_that_listens_with_tls(tools, host, site_configuration):
    host.scripts[CONFIGURATION.render().text] = (0, site_configuration)
    host.handshakes["acme.example|127.0.0.1|443"] = HANDSHAKE
    out = tools.tls_certificates("acme-prod")
    assert value(TLS_HANDSHAKES_TEXT.fullmatch(host.calls[-1])["targets"]) == "acme.example|127.0.0.1|443"
    assert out.startswith("OpenSSL 3.0.13 30 Jan 2024 on the host; server time 2026-12-05 10:00:00 (UTC+0100)\n\n"
                          "acme.example on 127.0.0.1:443, for nginx site acme.example www.acme.example "
                          "(/etc/nginx/sites-enabled/acme:1)\n")
    assert "  expires: 2027-03-01 12:00:00 UTC, in 86 day(s)\n" in out and "  verify: 0 (ok)\n" in out


def test_tls_certificates_of_one_site_sends_its_configured_name(tools, host, apache_configuration):
    host.scripts[CONFIGURATION.render().text] = (0, apache_configuration.replace(
        "    SSLCertificateFile /etc/ssl/certs/shop.crt\n",
        "    SSLCertificateFile /etc/ssl/certs/shop.crt\n/etc/apache2/sites-enabled/shop.conf:9:    SSLEngine on\n"))
    out = tools.tls_certificates("acme-prod", "WWW.shop.acme.example")
    assert value(TLS_HANDSHAKES_TEXT.fullmatch(host.calls[-1])["targets"]) == "www.shop.acme.example|127.0.0.1|443"
    assert "  handshake failed: connect:errno=111\n" in out


@pytest.mark.parametrize("site", ["acme.example; touch /tmp/pwn", "$(touch /tmp/pwn).acme.example",
                                  "-servername pwn", "acme.example|203.0.113.66|22"])
def test_tls_certificates_never_sends_the_site_it_is_given(tools, host, site_configuration, site):
    host.scripts[CONFIGURATION.render().text] = (0, site_configuration.replace(
        "server_name acme.example www.acme.example;", "server_name acme.example www.acme.example *.acme.example;"))
    out = tools.tls_certificates("acme-prod", site)
    assert not any("pwn" in call or "203.0.113.66" in call for call in host.calls)
    if TLS_HANDSHAKES_TEXT.fullmatch(host.calls[-1]):
        assert value(TLS_HANDSHAKES_TEXT.fullmatch(host.calls[-1])["targets"]) == "acme.example|127.0.0.1|443"
    else:
        assert out.startswith("NOT FOUND")


def test_tls_certificates_without_a_tls_site_or_a_recent_openssl(tools, host, site_configuration):
    host.scripts[CONFIGURATION.render().text] = (0, site_configuration)
    assert tools.tls_certificates("acme-prod", "legacy.acme.example") == (
        "NOT FOUND: 'legacy.acme.example' does not listen with TLS in the nginx or Apache lines read")
    assert tools.tls_certificates("acme-prod", "shop.example.org").startswith(
        "NOT FOUND: no site named 'shop.example.org'")
    calls = len(host.calls)
    host.openssl = "OpenSSL 1.0.2k-fips  26 Jan 2017"
    assert tools.tls_certificates("acme-prod") == (
        "NOT FOUND: OpenSSL 1.1.1 or later is needed for the handshake; this host has OpenSSL 1.0.2k-fips  26 Jan 2017")
    host.openssl = ""
    assert tools.tls_certificates("acme-prod").endswith("this host has no openssl command")
    assert not any(TLS_HANDSHAKES_TEXT.fullmatch(call) for call in host.calls[:calls])
    host.scripts[CONFIGURATION.render().text] = (0, site_configuration.replace("listen 443 ssl http2;", "listen 80;"))
    assert tools.tls_certificates("acme-prod") == (
        "NOT FOUND: no site listens with TLS in the nginx or Apache lines read")
