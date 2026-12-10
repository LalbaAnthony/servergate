"""ospackages.py without a host: the packages of the web stack, the kernel, the reboot flag and the services that
run code older than their packages."""
from datetime import datetime, timedelta, timezone

import pytest
from conftest import SERVER_CLOCK

from servergate import ospackages

NOW = datetime(2026, 12, 5, 9, tzinfo=timezone.utc)
DAY_AGO = int((NOW - timedelta(days=1)).timestamp())
TWO_DAYS_AGO = int((NOW - timedelta(days=2)).timestamp())
MONTH_AGO = int((NOW - timedelta(days=30)).timestamp())
DPKG = f"""\
{SERVER_CLOCK}
@@ kernel
6.1.0-18-amd64
@@ boot
config-6.1.0-18-amd64
vmlinuz-6.1.0-18-amd64
vmlinuz-6.1.0-21-amd64
vmlinuz-0-rescue-0123
initrd.img-6.1.0-21-amd64
@@ dpkg
ii |php8.3-fpm|8.3.14-1+deb12
ii |php8.3-cli|8.3.14-1+deb12
ii |php8.3-common|8.3.13-1+deb12
iU |php8.3-mysql|8.3.14-1+deb12
hi |php8.2-fpm|8.2.26-1+deb12
un |php8.1-fpm|
rc |apache2|2.4.62-1~deb12u1
ii |nginx|1.22.1-9
ii |nginx-common|1.22.1-9
ii |mariadb-server|1:10.11.6-0+deb12u1
ii |openssl|3.0.15-1~deb12u1
ii |libssl3|3.0.15-1~deb12u1
ii |linux-image-6.1.0-18-amd64|6.1.76-1
ii |linux-image-6.1.0-21-amd64|6.1.90-1
@@ installed
{TWO_DAYS_AGO} /var/lib/dpkg/info/php8.3-fpm.list
{MONTH_AGO} /var/lib/dpkg/info/php8.3-cli.list
{MONTH_AGO} /var/lib/dpkg/info/nginx.list
{DAY_AGO} /var/lib/dpkg/info/libssl3:amd64.list
@@ reboot
required {DAY_AGO}
linux-image-6.1.0-21-amd64
libssl3
@@ updates

5 updates can be applied immediately.
@@ processes
    PID    PPID  ELAPSED   RSS USER                             COMMAND
    901       1   864000  30000 root                             php-fpm: master process (/etc/php/8.3/fpm/php-fpm.conf)
    902     901    3600  40000 www-data                         php-fpm: pool www
   1000       1   864000 1048576 mysql                           /usr/sbin/mariadbd
   1100       1    3600   4096 root                             nginx: master process /usr/sbin/nginx -g daemon on;
   1101    1100    3600   4096 www-data                         nginx: worker process
"""


def test_dpkg_packages_by_family():
    found = ospackages.parse(DPKG)
    assert found.manager == "dpkg" and found.kernel == "6.1.0-18-amd64"
    assert found.kernels == ["6.1.0-18-amd64", "6.1.0-21-amd64"]
    assert [package.name for package in found.packages if package.family == "PHP"] == [
        "php8.3-fpm", "php8.3-cli", "php8.3-common", "php8.3-mysql", "php8.2-fpm"]
    assert next(package for package in found.packages if package.name == "php8.3-fpm").installed == TWO_DAYS_AGO
    assert next(package for package in found.packages if package.name == "libssl3").installed == DAY_AGO
    assert (found.reboot, found.reboot_packages) == (DAY_AGO, ["linux-image-6.1.0-21-amd64", "libssl3"])
    assert found.updates == ["5 updates can be applied immediately."]


def test_describe_dpkg():
    out = ospackages.describe(ospackages.parse(DPKG))
    assert ("kernel: 6.1.0-18-amd64 runs; installed: 6.1.0-18-amd64, 6.1.0-21-amd64: 6.1.0-21-amd64 is newer and "
            "starts at the next reboot\n") in out
    assert ("reboot required (/var/run/reboot-required, since 2026-12-04 10:00), for: linux-image-6.1.0-21-amd64, "
            "libssl3\n") in out
    assert ("  PHP 8.3: 8.3.14-1+deb12 (php8.3-fpm, php8.3-cli, php8.3-mysql); 8.3.13-1+deb12 (php8.3-common): its "
            "packages are at different versions, an upgrade left half done\n") in out
    assert "  PHP 8.2: 8.2.26-1+deb12 (php8.2-fpm)\n" in out
    assert "    php8.3-mysql: dpkg status iU: not fully installed or configured\n" in out
    assert "    held, so apt does not upgrade them: php8.2-fpm\n" in out
    assert "  nginx: 1.22.1-9 (nginx, nginx-common)\n" in out and "apache2" not in out
    assert ("  PHP-FPM 8.3 (master 901), up since 2026-11-25 10:00: php8.3-fpm, libssl3 upgraded after it started "
            "(the last at 2026-12-04 10:00): it runs the old code until it restarts\n") in out
    assert "  MariaDB or MySQL (/usr/sbin/mariadbd 1000), up since 2026-11-25 10:00: libssl3 upgraded" in out
    assert "nginx (nginx: 1100)" not in out
    assert "updates (update-notifier):\n  5 updates can be applied immediately." in out


def test_rpm_is_read_for_a_login_user_other_than_root_only():
    rpm = f"{SERVER_CLOCK}\n@@ kernel\n5.14.0-427.el9.x86_64\n@@ rpm\nphp-fpm|8.1.27-1.el9|{DAY_AGO}\n" \
          f"httpd|2.4.57-8.el9|{MONTH_AGO}\nkernel-core|5.14.0-427.el9|{MONTH_AGO}\n@@ reboot\n@@ updates\n@@ processes\n"
    found = ospackages.parse(rpm)
    assert found.manager == "rpm" and [package.installed for package in found.packages] == [DAY_AGO, MONTH_AGO,
                                                                                             MONTH_AGO]
    out = ospackages.describe(found)
    assert "  PHP 8.1: 8.1.27-1.el9 (php-fpm)\n" in out and "  Apache: 2.4.57-8.el9 (httpd)\n" in out
    assert "reboot required" not in out and "no kernel image in /boot" in out
    root = ospackages.describe(ospackages.parse(f"{SERVER_CLOCK}\n@@ kernel\nx\n@@ rpm-root\n@@ processes\n"))
    assert "the login user is root: rpm is not run" in root
    nothing = ospackages.describe(ospackages.parse(f"{SERVER_CLOCK}\n@@ kernel\nx\n@@ processes\n"))
    assert "neither dpkg-query nor rpm answers on this host" in nothing


@pytest.mark.parametrize("versions, newest", [
    (["6.1.0-18-amd64", "6.1.0-21-amd64", "6.1.0-9-amd64"], "6.1.0-21-amd64"),
    (["5.14.0-427.el9.x86_64", "5.14.0-362.el9.x86_64"], "5.14.0-427.el9.x86_64"),
])
def test_version_key_sorts_like_versions(versions, newest):
    assert max(versions, key=ospackages.version_key) == newest


def test_no_clock_no_report():
    assert ospackages.parse("dpkg-query: not found") is None
