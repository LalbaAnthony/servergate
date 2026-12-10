"""certificates.py without a host: the handshakes the configuration calls for, and what openssl printed."""
from datetime import datetime, timezone

import pytest
from conftest import HANDSHAKE, SERVER_CLOCK

from servergate import certificates
from servergate.certificates import Target
from servergate.webconfig import Site

MARKER = "@@m"


def nginx_site(listen, names=("acme.example",), tls=False):
    return Site("nginx", "/etc/nginx/sites-enabled/acme:1", names=list(names), listen=list(listen), tls=tls)


def apache_site(address, names=("shop.acme.example",), tls=True):
    return Site("apache", "/etc/apache2/sites-enabled/shop.conf:1", names=list(names), listen=[address], tls=tls)


def checks_of(*sites, asked=""):
    found, notes = certificates.targets(list(sites), asked)
    return [(check.target.line, len(check.sites)) for check in found], notes


@pytest.mark.parametrize("token, expected", [
    ("443", ("127.0.0.1", 443, True)), ("*:443", ("127.0.0.1", 443, True)),
    ("0.0.0.0:8443", ("127.0.0.1", 8443, True)), ("_default_:443", ("127.0.0.1", 443, True)),
    ("[::]:443", ("[::1]", 443, True)), ("203.0.113.5:443", ("203.0.113.5", 443, False)),
    ("[2001:db8::1]:443", ("[2001:db8::1]", 443, False)), ("localhost:443", ("localhost", 443, False)),
    ("*", None), ("unix:/run/nginx.sock", None), ("*:0", None), ("*:70000", None), ("a;b:443", None),
    ("$(id):443", None), ("[::1];x]:443", None),
])
def test_a_listen_address_becomes_an_address_to_connect_to(token, expected):
    assert certificates.listen_address(token) == expected


def test_only_the_tls_addresses_of_a_site_are_checked():
    assert checks_of(nginx_site(["443 ssl http2", "[::]:443 ssl http2", "80", "443 quic reuseport"])) == (
        [("acme.example|127.0.0.1|443", 1)], [])
    assert checks_of(nginx_site(["[::]:443 ssl"])) == ([("acme.example|[::1]|443", 1)], [])
    assert checks_of(nginx_site(["8443"], tls=True)) == ([("acme.example|127.0.0.1|8443", 1)], [])
    assert checks_of(nginx_site(["80"])) == ([], [])
    assert checks_of(apache_site("*:443")) == ([("shop.acme.example|127.0.0.1|443", 1)], [])
    assert checks_of(apache_site("*:443", tls=False)) == ([], [])
    assert checks_of(nginx_site(["unix:/run/nginx.sock ssl"]))[1] == [
        "nginx site acme.example: listen 'unix:/run/nginx.sock ssl' names no TCP address to connect to"]


def test_the_name_sent_is_a_configured_name_never_the_one_asked():
    site = nginx_site(["443 ssl"], names=("_", "~^www\\.(?<x>.+)$", "*.acme.example", ".acme.example", "acme.test"))
    assert checks_of(site) == ([("acme.example|127.0.0.1|443", 1)], [])
    assert checks_of(site, asked="ACME.TEST") == ([("acme.test|127.0.0.1|443", 1)], [])
    assert checks_of(site, asked="shop.acme.example") == ([("acme.example|127.0.0.1|443", 1)], [
        "shop.acme.example answers through a wildcard name of nginx site _ ~^www\\.(?<x>.+)$ *.acme.example "
        ".acme.example acme.test: checked with acme.example"])
    assert checks_of(nginx_site(["443 ssl"], names=("_",)))[1] == [
        "nginx site _ (/etc/nginx/sites-enabled/acme:1): no name to send as SNI, not checked"]


def test_sites_on_the_same_name_and_port_share_one_handshake_and_the_count_is_capped():
    assert checks_of(nginx_site(["443 ssl"]), nginx_site(["*:443 ssl"])) == ([("acme.example|127.0.0.1|443", 2)], [])
    many = [nginx_site(["443 ssl"], names=(f"s{n}.acme.example",)) for n in range(certificates.MAX_HANDSHAKES + 2)]
    found, notes = checks_of(*many)
    assert len(found) == certificates.MAX_HANDSHAKES
    assert notes == ["2 more handshakes not made: s100.acme.example on 127.0.0.1:443, s101.acme.example on "
                     "127.0.0.1:443; call it with site"]


def handshake_output(*bodies):
    out = f"{SERVER_CLOCK}\n@@ openssl OpenSSL 3.0.13 30 Jan 2024\n"
    for target, body in bodies:
        out += f"{MARKER} target {target}\n" + body.format(marker=MARKER)
    return out


def test_the_output_of_each_handshake_is_read():
    report = certificates.parse(handshake_output(("acme.example|127.0.0.1|443", HANDSHAKE)), MARKER)
    assert report.openssl == "OpenSSL 3.0.13 30 Jan 2024" and report.clock is not None
    shake = report.handshakes["acme.example|127.0.0.1|443"]
    assert shake.rc == 0 and shake.verify == "0 (ok)" and shake.names == ["acme.example", "www.acme.example"]
    assert shake.chain == [["CN = acme.example", "C = US, O = Let's Encrypt, CN = R3"],
                           ["C = US, O = Let's Encrypt, CN = R3",
                            "C = US, O = Internet Security Research Group, CN = ISRG Root X1"]]
    assert shake.expires() == datetime(2027, 3, 1, 12, 0, tzinfo=timezone.utc)


def test_a_line_before_the_first_handshake_or_after_an_unknown_marker_is_ignored():
    text = handshake_output(("acme.example|127.0.0.1|443", HANDSHAKE)).replace(
        f"{MARKER} target", f"subject=CN = early\n{MARKER} rc 0\n@@other target x|y|1\n{MARKER} target")
    report = certificates.parse(text, MARKER)
    assert list(report.handshakes) == ["acme.example|127.0.0.1|443"]
    assert report.handshakes["acme.example|127.0.0.1|443"].subject == "CN = acme.example"


@pytest.mark.parametrize("version, supported", [
    ("OpenSSL 3.0.13 30 Jan 2024", True), ("OpenSSL 1.1.1w  11 Sep 2023", True), ("OpenSSL 1.1.0l  10 Sep 2019", False),
    ("OpenSSL 1.0.2k-fips  26 Jan 2017", False), ("LibreSSL 3.3.6", False), ("", False),
])
def test_openssl_before_1_1_1_is_not_used(version, supported):
    assert certificates.supported(version) is supported


@pytest.mark.parametrize("value, expected", [
    ("Mar  1 12:00:00 2027 GMT", datetime(2027, 3, 1, 12, tzinfo=timezone.utc)),
    ("Dec 31 23:59:59 2026 GMT", datetime(2026, 12, 31, 23, 59, 59, tzinfo=timezone.utc)),
    ("Mär  1 12:00:00 2027 GMT", None), ("Mar  1 12:00:00 2027", None), ("Feb 30 12:00:00 2027 GMT", None),
])
def test_a_validity_date_is_read_without_the_locale(value, expected):
    assert certificates.cert_time(value) == expected


def test_the_names_a_certificate_covers():
    sans = ["acme.example", "*.acme.example"]
    assert certificates.name_covered("www.acme.example", sans) and certificates.name_covered("ACME.example.", sans)
    assert not certificates.name_covered("a.b.acme.example", sans) and not certificates.name_covered("acme.test", sans)
    assert certificates.name_covered("*.acme.example", sans) and not certificates.name_covered("*.acme.example", ["x"])
    site = nginx_site(["443 ssl"], names=("_", ".acme.example", "~^a", "www.*", "$host", "shop.acme.example"))
    assert certificates.site_names_to_cover(site) == ["acme.example", "*.acme.example", "shop.acme.example"]


def describe(*bodies, sites=None):
    sites = sites or [nginx_site(["443 ssl"], names=("acme.example", "www.acme.example"))]
    checks, notes = certificates.targets(sites)
    return certificates.describe(certificates.parse(handshake_output(*bodies), MARKER), checks, notes)


def test_a_certificate_that_verifies_is_described():
    out = describe(("acme.example|127.0.0.1|443", HANDSHAKE))
    assert out.startswith("OpenSSL 3.0.13 30 Jan 2024 on the host; server time 2026-12-05 10:00:00 (UTC+0100)\n\n"
                          "acme.example on 127.0.0.1:443, for nginx site acme.example www.acme.example "
                          "(/etc/nginx/sites-enabled/acme:1)\n  subject: CN = acme.example\n")
    assert "  expires: 2027-03-01 12:00:00 UTC, in 86 day(s)\n" in out
    assert "  names: acme.example, www.acme.example\n" in out and "does not cover" not in out
    assert ("  chain sent: 2 certificate(s)\n    0 CN = acme.example, issued by C = US, O = Let's Encrypt, CN = R3\n"
            in out)
    assert out.endswith("  verify: 0 (ok)\n")


def test_an_incomplete_chain_an_expiry_and_a_missing_name_are_said():
    body = (HANDSHAKE.replace("notAfter=Mar  1 12:00:00 2027 GMT", "notAfter=Dec 20 12:00:00 2026 GMT")
            .replace("    DNS:acme.example, DNS:www.acme.example", "    DNS:acme.example")
            .replace("Verify return code: 0 (ok)", "Verify return code: 21 (unable to verify the first certificate)"))
    body = body.replace(" 1 s:C = US, O = Let's Encrypt, CN = R3\n   i:C = US, O = Internet Security Research Group, "
                        "CN = ISRG Root X1\n", "")
    out = describe(("acme.example|127.0.0.1|443", body))
    assert "  expires: 2026-12-20 12:00:00 UTC, in 15 day(s); renewal is due within 30 days\n" in out
    assert "  site names it does not cover: www.acme.example\n" in out
    assert "  chain sent: 1 certificate(s)\n" in out
    assert "  verify: 21 (unable to verify the first certificate): the chain is incomplete: the server sends" in out


def test_an_expired_certificate_comes_first():
    expired = HANDSHAKE.replace("notAfter=Mar  1 12:00:00 2027 GMT", "notAfter=Nov  1 12:00:00 2026 GMT").replace(
        "Verify return code: 0 (ok)", "Verify return code: 10 (certificate has expired)")
    sites = [nginx_site(["443 ssl"], names=("acme.example",)), nginx_site(["443 ssl"], names=("www.acme.example",))]
    out = describe(("acme.example|127.0.0.1|443", HANDSHAKE), ("www.acme.example|127.0.0.1|443", expired),
                   sites=sites)
    assert out.index("www.acme.example on 127.0.0.1:443") < out.index("\nacme.example on 127.0.0.1:443")
    assert "  EXPIRED on 2026-11-01 12:00:00 UTC, 33 day(s) ago\n" in out
    assert "  verify: 10 (certificate has expired): a certificate of the chain has expired\n" in out


def test_a_failed_or_skipped_handshake_is_said_first():
    sites = [nginx_site(["443 ssl"], names=(name,)) for name in ("a.acme.example", "b.acme.example", "c.acme.example",
                                                                  "d.acme.example")]
    out = describe(("a.acme.example|127.0.0.1|443", HANDSHAKE),
                   ("b.acme.example|127.0.0.1|443", "{marker} rc 124\n"),
                   ("c.acme.example|127.0.0.1|443", "{marker} rc 1\n4067C0F7:error:8000006F:system library:"
                                                    "BIO_connect:Connection refused:../crypto/bio/bio_sock2.c:114\n"),
                   sites=sites)
    out_skipped = certificates.describe(certificates.parse(
        handshake_output() + f"{MARKER} skipped d.acme.example|127.0.0.1|443\n", MARKER),
        certificates.targets(sites[3:])[0], [])
    assert out.index("b.acme.example") < out.index("a.acme.example on")
    assert "  handshake failed: no answer within 5 s\n" in out
    assert "  handshake failed: 4067C0F7:error:8000006F:system library:BIO_connect:Connection refused" in out
    assert "  no answer from the host for this handshake\n" in out
    assert "  not checked: the time budget of 20 s was spent\n" in out_skipped
    assert "note: not checked: the handshakes before them took 20 s: d.acme.example on 127.0.0.1:443" in out_skipped


def test_a_certificate_without_subject_alternative_names_is_said():
    body = HANDSHAKE.replace("X509v3 Subject Alternative Name: \n    DNS:acme.example, DNS:www.acme.example\n", "")
    out = describe(("acme.example|127.0.0.1|443", body))
    assert ("  names: no subjectAltName; browsers reject a certificate that names its site in its CN only "
            "(acme.example)\n") in out
    assert "  site names it does not cover: www.acme.example\n" in out


def test_targets_are_written_as_the_script_reads_them():
    assert Target("acme.example", "[::1]", 443).line == "acme.example|[::1]|443"
