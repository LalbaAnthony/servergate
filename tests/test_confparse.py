from servergate import confparse


def test_sections_by_name_without_the_lines_before_the_first():
    text = "noise before\n@@ nginx\n/etc/nginx/nginx.conf:1:user www-data;\n@@ empty\n@@  php \n;x\n"
    assert confparse.sections(text) == {
        "nginx": ["/etc/nginx/nginx.conf:1:user www-data;"],
        "empty": [],
        "php": [";x"],
    }


def test_a_repeated_section_gathers_its_lines():
    assert confparse.sections("@@ units\na\n@@ pm2\nb\n@@ units\nc\n") == {"units": ["a", "c"], "pm2": ["b"]}


def test_config_lines_keep_the_other_lines_apart():
    lines, other = confparse.config_lines([
        "/etc/nginx/sites-enabled/acme:12:    root /var/www/acme;",
        "NOT FOUND",
        "/etc/php/8.3/fpm/php.ini:3:memory_limit = 256M:x",
        "relative/file:1:not a path",
    ])
    assert lines == [confparse.Line("/etc/nginx/sites-enabled/acme", 12, "    root /var/www/acme;"),
                     confparse.Line("/etc/php/8.3/fpm/php.ini", 3, "memory_limit = 256M:x")]
    assert other == ["NOT FOUND", "relative/file:1:not a path"]
    assert lines[0].source == "/etc/nginx/sites-enabled/acme:12"


def test_file_of_a_source():
    assert confparse.file_of("/etc/nginx/sites-enabled/acme:12") == "/etc/nginx/sites-enabled/acme"
    assert confparse.file_of("/etc/odd:name.conf:3") == "/etc/odd:name.conf"


def test_header_and_grep_line():
    assert confparse.HEADER.match("[www]").group(1) == "www"
    assert confparse.HEADER.match("[www] ; comment") is None
    assert confparse.GREP_LINE.match("7:PassengerEnabled on").groups() == ("7", "PassengerEnabled on")


def test_a_sealed_line_loses_its_seal_and_a_masked_one_says_so():
    assert confparse.unseal("@@m dir /var/www/acme|") == ("@@m dir /var/www/acme", True)
    assert confparse.unseal("a|b||") == ("a|b|", True)
    assert confparse.unseal('"node_modules/jsonwebtoken": [REDACTED]') == (
        '"node_modules/jsonwebtoken": [REDACTED]', False)
    assert confparse.unseal("") == ("", False)
