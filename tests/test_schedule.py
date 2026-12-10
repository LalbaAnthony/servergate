"""schedule.py without a host: cron lines and files, run-parts directories, systemd timers, the site of each task and
its runs."""
from datetime import datetime, timezone

import pytest
from conftest import SERVER_CLOCK, SITE_CONFIGURATION

from servergate import schedule, webconfig

STAMP = int(datetime(2026, 12, 5, 0, 7, tzinfo=timezone.utc).timestamp())
WP_CRON = "curl -s https://acme.example/wp-cron.php?doing_wp_cron >/dev/null 2>&1"
OUTPUT = f"""\
{SERVER_CLOCK}
@@ login
deploy
@@ layout
debian
@@ crontab
/etc/crontab:2:SHELL=/bin/sh
/etc/crontab:4:17 *\t* * *\troot    cd / && run-parts --report /etc/cron.hourly
@@ crond
file 644|root|1|/etc/cron.d/acme
/etc/cron.d/acme:1:MAILTO=""
/etc/cron.d/acme:2:*/5 * * * * www-data {WP_CRON}
/etc/cron.d/acme:3:* * * * * acme cd /var/www/acme/current && php artisan schedule:run >> /dev/null 2>&1
file 664|root|0|/etc/cron.d/backup.sh
/etc/cron.d/backup.sh:1:@daily root /usr/local/bin/backup
file 644|deploy|1|/etc/cron.d/deploy
unreadable /etc/cron.d/secret
@@ user
no crontab for deploy
@@ periodic
/etc/cron.daily|x|logrotate
/etc/cron.daily|x|backup.sh
/etc/cron.daily|-|disabled
@@ timers
/lib/systemd/system/certbot.timer:1:[Unit]
/lib/systemd/system/certbot.timer:4:[Timer]
/lib/systemd/system/certbot.timer:5:OnCalendar=*-*-* 00,12:00:00
/lib/systemd/system/certbot.timer:6:RandomizedDelaySec=43200
/lib/systemd/system/certbot.timer:7:Persistent=true
/lib/systemd/system/certbot.service:1:[Unit]
/lib/systemd/system/certbot.service:4:[Service]
/lib/systemd/system/certbot.service:6:ExecStart=/usr/bin/certbot -q renew
/etc/systemd/system/acme-queue.timer:1:[Timer]
/etc/systemd/system/acme-queue.timer:2:OnUnitActiveSec=1min
/etc/systemd/system/acme-queue.service:1:[Service]
/etc/systemd/system/acme-queue.service:2:User=acme
/etc/systemd/system/acme-queue.service:3:WorkingDirectory=-/var/www/acme/current
/etc/systemd/system/acme-queue.service:4:ExecStart=/usr/bin/php artisan queue:work --stop-when-empty
masked /etc/systemd/system/apt-daily.timer
@@ enabled
certbot.timer
@@ stamps
{STAMP} /var/lib/systemd/timers/stamp-certbot.timer
@@ runs
2026-12-05T09:50:01+0100 acme-prod CRON[3000]: (www-data) CMD ({WP_CRON})
2026-12-05T09:55:01+0100 acme-prod CRON[3001]: (www-data) CMD ({WP_CRON})
2026-12-05T09:59:01+0100 acme-prod CRON[3002]: (root) CMD (/usr/local/bin/backu)
"""


def configuration() -> webconfig.Configuration:
    return webconfig.parse(SITE_CONFIGURATION)


@pytest.mark.parametrize("line, user, expected", [
    ("*/5 * * * * curl https://x/", "deploy", ("*/5 * * * *", "deploy", "curl https://x/")),
    ("@daily /usr/bin/backup", "deploy", ("@daily", "deploy", "/usr/bin/backup")),
    ("0 3 * * 1-5\troot\t/usr/bin/x --y", None, ("0 3 * * 1-5", "root", "/usr/bin/x --y")),
    ("0 0 1 jan,jul sun root /bin/true", None, ("0 0 1 jan,jul sun", "root", "/bin/true")),
])
def test_cron_task(line, user, expected):
    task = schedule.cron_task(line, "here", user)
    assert (task.schedule, task.user, task.command) == expected


@pytest.mark.parametrize("line", ["MAILTO=ops@acme.example", "PATH = /usr/bin", "", "0 3 * * * root", "garbage line"])
def test_what_is_no_cron_task(line):
    assert schedule.cron_task(line, "here", None) is None


def test_the_tasks_their_sites_and_their_runs():
    found = schedule.parse(OUTPUT, configuration())
    assert [task.title for task in found.tasks] == ["/etc/crontab:4", "/etc/cron.d/acme:2", "/etc/cron.d/acme:3",
                                                    "/etc/cron.d/backup.sh:1"]
    wp = next(task for task in found.tasks if "wp-cron" in task.command)
    assert (wp.title, wp.user, wp.kind) == ("/etc/cron.d/acme:2", "www-data", "WordPress cron (wp-cron.php)")
    assert wp.sites == ["nginx site acme.example www.acme.example", "nginx site acme.example .acme.example"]
    assert [moment.minute for moment in wp.runs] == [50, 55]
    laravel = next(task for task in found.tasks if "artisan" in task.command)
    assert laravel.kind == "Laravel scheduler" and laravel.sites == ["nginx site acme.example www.acme.example"]
    assert laravel.runs == []
    backup = next(task for task in found.tasks if "backup" in task.command)
    assert backup.schedule == "@daily" and backup.notes == ["in a file cron ignores (see below)"]
    assert backup.runs == []   # /usr/local/bin/backu: too short a prefix to be the same command


def test_a_run_logged_cut_short_counts_for_its_command():
    command = "cd /var/www/acme/current && php artisan schedule:run --verbose --no-interaction"
    task = schedule.Task("here", "* * * * *", "acme", command)
    moment = datetime(2026, 12, 5, 8, 59, tzinfo=timezone.utc)
    assert schedule.runs_of(task, {("acme", command[:60]): [moment], ("root", command[:60]): [moment],
                                   ("acme", command[:20]): [moment]}) == [moment]


def test_cron_files_cron_ignores_on_debian():
    found = schedule.parse(OUTPUT, None)
    assert found.files == [
        "/etc/cron.d/backup.sh: Debian's cron ignores it: its name holds a character other than letters, digits, _ "
        "and -",
        "/etc/cron.d/backup.sh: mode 664, writable by group or others: cron ignores it (INSECURE MODE)",
        "/etc/cron.d/backup.sh: its last line ends without a line break: cron ignores that line",
        "/etc/cron.d/deploy: owned by deploy, not root: cron ignores it (WRONG FILE OWNER)",
        "/etc/cron.d/secret: not readable by the login user"]
    assert found.periodic == {"/etc/cron.daily": [
        ("logrotate", ""), ("backup.sh", "Debian's run-parts skips a name with a character other than letters, "
                                         "digits, _ and -"), ("disabled", "not executable")]}
    rhel = schedule.parse(OUTPUT.replace("debian\n", ""), None)
    assert not any("Debian" in problem for problem in rhel.files) and rhel.periodic["/etc/cron.daily"][1][1] == ""


def test_timers_with_their_service_their_trigger_and_their_stamp():
    found = schedule.parse(OUTPUT, configuration())
    certbot, queue = found.timers
    assert certbot.title == "certbot.timer (/lib/systemd/system/certbot.timer)"
    assert certbot.schedule == "OnCalendar=*-*-* 00,12:00:00, RandomizedDelaySec=43200, Persistent=true"
    assert (certbot.user, certbot.command) == ("root", "/usr/bin/certbot -q renew")
    assert certbot.notes == ["starts certbot.service",
                             "last trigger: 2026-12-05 01:07:00 (its stamp, kept for a persistent timer)"]
    assert (queue.user, queue.root, queue.kind) == ("acme", "/var/www/acme/current", "Laravel queue worker")
    assert queue.sites == ["nginx site acme.example www.acme.example"]
    assert "in no .wants directory: probably not enabled, so it never starts" in queue.notes
    assert "apt-daily.timer is masked (a link to /dev/null): it never starts" in found.notes


def test_runs_when_the_journal_is_closed_or_empty():
    closed = OUTPUT.split("@@ runs\n")[0] + ("@@ runs\nHint: You are currently not seeing messages from other users "
                                             "and the system.\n")
    found = schedule.parse(closed, None)
    assert "groups adm or systemd-journal" in found.runs and all(task.runs is None for task in found.tasks)
    empty = schedule.parse(OUTPUT.split("@@ runs\n")[0] + "@@ runs\n", None)
    assert empty.runs.startswith("the journal of cron holds no CMD line in the last 24 hours")


def test_describe():
    out = schedule.describe(schedule.parse(OUTPUT, configuration()), configuration())
    assert out.startswith("server time 2026-12-05 10:00:00 (UTC+0100); runs read from the journal of cron.service")
    assert (f"  /etc/cron.d/acme:2  */5 * * * *  as www-data: {WP_CRON}\n"
            "    site: nginx site acme.example www.acme.example, nginx site acme.example .acme.example "
            "(WordPress cron (wp-cron.php))\n"
            "    runs: 2 in the last 24 hours, the last at 2026-12-05 09:55:01\n") in out
    assert "    runs: none logged in the last 24 hours\n" in out
    assert "  /etc/cron.daily: logrotate\n    skipped: backup.sh:" in out
    assert "systemd timers:\n  certbot.timer" in out
    assert "deploy has no crontab" in out and "(/var/spool/cron) are readable by root only" in out
    assert schedule.parse("no clock", None) is None
