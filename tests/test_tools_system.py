"""tools/system.py: system, whose output is redacted and clipped; packages; scheduled_tasks."""
from conftest import SERVER_CLOCK, SITE_CONFIGURATION
from test_ospackages import DPKG
from test_schedule import OUTPUT as SCHEDULE_OUTPUT

from servergate.tools.declared import CONFIGURATION
from servergate.tools.system import PACKAGES, SCHEDULE


def test_output_is_redacted_and_clipped(tools, host):
    host.scripts["crontab -l 2>&1"] = (0, "0 3 * * * backup --password=hunter2\n" + "x" * 70_000)
    out = tools.system("acme-prod", "crontab")
    assert "hunter2" not in out and "--password=[REDACTED]" in out
    assert len(out) < 61_000 and "[truncated" in out


def test_inodes(tools, host):
    host.scripts["df -i"] = (0, "Filesystem Inodes IUsed IFree IUse% Mounted on\n/dev/vda1 655360 655360 0 100% /\n")
    assert "100% /" in tools.system("acme-prod", "inodes")
    assert host.calls == ["df -i"]


def test_packages(tools, host):
    host.scripts[PACKAGES.render().text] = (0, DPKG)
    out = tools.packages("acme-prod")
    assert host.calls == [PACKAGES.render().text]
    assert out.startswith("server time 2026-12-05 10:00:00 (UTC+0100); packages read with dpkg-query\n")
    assert "PHP-FPM 8.3 (master 901)" in out


def test_packages_reads_rpm_for_a_login_user_other_than_root_only():
    text = PACKAGES.render().text
    assert "elif command -v rpm >/dev/null 2>&1; then if [ \"$(id -u)\" = 0 ]; then echo '@@ rpm-root'; else" in text
    assert "rpm -qa --qf '%{NAME}|%{VERSION}-%{RELEASE}|%{INSTALLTIME}\\n' 'php*'" in text
    assert "dpkg-query -W -f='${db:Status-Abbrev}|${Package}|${Version}\\n' 'php*'" in text


def test_packages_returns_what_it_cannot_parse(tools, host):
    host.scripts[PACKAGES.render().text] = (0, "date: not found\n")
    assert tools.packages("acme-prod") == "date: not found\n"


def test_scheduled_tasks(tools, host):
    host.scripts[SCHEDULE.render().text] = (0, SCHEDULE_OUTPUT)
    host.scripts[CONFIGURATION.render().text] = (0, SITE_CONFIGURATION)
    out = tools.scheduled_tasks("acme-prod")
    assert host.calls[0] == CONFIGURATION.render().text and SCHEDULE.render().text in host.calls
    assert "    site: nginx site acme.example www.acme.example (Laravel scheduler)\n" in out
    assert "--since='1440 min ago'" in SCHEDULE.render().text


def test_scheduled_tasks_without_the_web_configuration(tools, host):
    host.scripts[SCHEDULE.render().text] = (0, f"{SERVER_CLOCK}\n@@ user\nno crontab for deploy\n")
    host.scripts[CONFIGURATION.render().text] = (1, "cat: permission denied")
    out = tools.scheduled_tasks("acme-prod")
    assert "the nginx and Apache configuration could not be read: no task is joined to a website" in out
    assert "cron lines: none in /etc/crontab, /etc/cron.d and the crontab of the login user" in out
    assert "systemd timers: none found" in out
