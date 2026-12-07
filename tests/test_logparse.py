"""logparse.py without a host: times of each log format, error signatures, access log fields, the local grep."""
from datetime import datetime, timedelta, timezone

import pytest

from servergate import logparse

PLUS_ONE = timezone(timedelta(hours=1))


def clock(now=datetime(2026, 12, 5, 10, 0, tzinfo=PLUS_ONE)):
    return logparse.Clock(now, PLUS_ONE)


def test_read_clock():
    found, rest = logparse.read_clock(f"{int(datetime(2026, 12, 5, 9, tzinfo=timezone.utc).timestamp())} +0100\nx\n")
    assert found.show(found.now) == "2026-12-05 10:00:00" and found.offset() == "+0100" and rest == "x\n"
    assert logparse.read_clock("exit 1\nboom")[0] is None


@pytest.mark.parametrize("line, written", [
    ("2026/12/05 09:30:00 [error] 812#812: *1 boom", "2026-12-05 09:30:00"),
    ("[Sat Dec 05 09:30:00.123456 2026] [proxy_fcgi:error] [pid 1:tid 2] AH01071: boom", "2026-12-05 09:30:00"),
    ("[Sat Dec  5 09:30:00 2026] [error] [client 203.0.113.5] boom", "2026-12-05 09:30:00"),
    ("[05-Dec-2026 08:30:00 UTC] PHP Warning:  boom", "2026-12-05 09:30:00"),
    ("[05-Dec-2026 03:30:00 America/New_York] PHP Warning:  boom", "2026-12-05 09:30:00"),
    ("[05-Jul-2026 10:30:00 Europe/Paris] PHP Warning:  summer time", "2026-07-05 09:30:00"),
    ("[05-Dec-2026 09:30:00] WARNING: [pool www] server reached pm.max_children setting (5)", "2026-12-05 09:30:00"),
    ("[2026-12-05 09:30:00] production.ERROR: boom {\"exception\":\"x\"}", "2026-12-05 09:30:00"),
    ("2026-12-05T08:30:00.123456Z host php[12]: boom", "2026-12-05 09:30:00"),
    ("2026-12-05T09:30:00+01:00 host cron[12]: boom", "2026-12-05 09:30:00"),
    ("Dec  5 09:30:00 host sshd[12]: boom", "2026-12-05 09:30:00"),
    ('203.0.113.5 - - [05/Dec/2026:08:30:00 +0000] "GET / HTTP/1.1" 200 1 "-" "x"', "2026-12-05 09:30:00"),
    ('127.0.0.1 -  05/Dec/2026:09:30:00 +0100 "GET /index.php" 200', "2026-12-05 09:30:00"),
])
def test_times_of_each_format_in_server_time(line, written):
    server = clock()
    when, _ = logparse.stamp(line, server)
    assert server.show(when) == written


def test_lines_without_a_time_and_impossible_dates():
    assert logparse.stamp("#0 /var/www/acme/index.php(12): main()", clock()) is None
    assert logparse.stamp("[31-Feb-2026 10:00:00] x", clock()) is None
    assert logparse.stamp("Foo 12 10:00:00 x", clock()) is None


def test_syslog_has_no_year_and_takes_the_year_before_for_a_later_date():
    when, _ = logparse.stamp("Dec 31 23:00:00 host x: y", clock(datetime(2027, 1, 1, 1, 0, tzinfo=PLUS_ONE)))
    assert when.year == 2026


def test_a_zone_this_machine_does_not_know_is_read_as_the_server_offset_and_said():
    server = clock()
    when, _ = logparse.stamp("[05-Dec-2026 09:30:00 Mars/Olympus] PHP Notice: x", server)
    assert server.show(when) == "2026-12-05 09:30:00" and server.guessed == {"Mars/Olympus"}


def test_entries_keep_their_stack_trace_and_the_window_leaves_out_lines_without_a_time():
    found = logparse.entries(["orphan line", "[05-Dec-2026 09:00:00 UTC] PHP Fatal error:  Uncaught Exception: x",
                              "Stack trace:", "#0 {main}", "", "[05-Dec-2026 08:59:00 UTC] PHP Notice: y"], clock())
    assert [len(entry.lines()) for entry in found] == [1, 3, 1]
    window = logparse.since(found, datetime(2026, 12, 5, 9, 59, 30, tzinfo=PLUS_ONE))
    assert [entry.line[-1] for entry in window] == ["x"]


@pytest.mark.parametrize("line, level, signature", [
    ('2026/12/05 09:30:00 [error] 812#812: *5678 FastCGI sent in stderr: "PHP message: PHP Fatal error:  Allowed '
     'memory size of 268435456 bytes exhausted (tried to allocate 20480 bytes) in /var/www/acme/releases/42/a.php '
     'on line 12" while reading response header from upstream, client: 203.0.113.5, server: acme.example',
     "error", 'FastCGI sent in stderr: "PHP message: PHP Fatal error: Allowed memory size of N bytes exhausted (tried '
     'to allocate N bytes) in /var/www/acme/releases/N/a.php on line 12" while reading response header from upstream'),
    ("[Sat Dec 05 09:30:00.1 2026] [proxy_fcgi:error] [pid 1234:tid 5678] [client 203.0.113.5:5678] AH01071: Got "
     "error 'Primary script unknown'", "error", "AH01071: Got error 'Primary script unknown'"),
    ("[05-Dec-2026 09:30:00 UTC] PHP Warning:  Undefined array key \"id\" in /var/www/acme/x.php on line 7",
     "warning", 'PHP Warning: Undefined array key "id" in /var/www/acme/x.php on line 7'),
    ("[05-Dec-2026 09:30:00] WARNING: [pool www] child 12345 exited on signal 9 (SIGKILL) after 1234.567 seconds",
     "warning", "[pool www] child N exited on signal N (SIGKILL) after N seconds"),
    ('[2026-12-05 09:30:00] production.ERROR: Call to undefined method App\\User::x() {"exception":"[object] x"}',
     "error", "Call to undefined method App\\User::x()"),
    ("Dec  5 09:30:00 web1 php-fpm[812]: [WARNING] [pool www] seems busy", "", "php-fpm: [WARNING] [pool www] seems busy"),
])
def test_signatures_drop_what_changes_between_occurrences(line, level, signature):
    entry, = logparse.entries([line], clock())
    assert logparse.signature(entry) == (level, signature)


def test_a_slow_log_entry_is_grouped_by_script_and_top_frame():
    found = logparse.entries(["[05-Dec-2026 09:30:00]  [pool www] pid 4321",
                              "script_filename = /var/www/acme/releases/42/index.php",
                              "[0x00007f1e2c013f40] curl_exec() /var/www/acme/wp-includes/Requests/Transport/cURL.php:163",
                              "[0x00007f1e2c013e00] request() /var/www/acme/wp-includes/class-requests.php:455",
                              "", "[05-Dec-2026 09:31:00]  [pool www] pid 4322",
                              "script_filename = /var/www/acme/releases/43/index.php",
                              "[0x00007f1e2c013aa0] curl_exec() /var/www/acme/wp-includes/Requests/Transport/cURL.php:163"],
                             clock())
    groups = logparse.error_groups(found)
    assert [(group.level, group.count) for group in groups] == [("slow", 2)]
    assert groups[0].signature == ("slow request: /var/www/acme/releases/N/index.php, at curl_exec() "
                                   "/var/www/acme/wp-includes/Requests/Transport/cURL.php:163")


@pytest.mark.parametrize("line, client, method, path, status, seconds", [
    ('203.0.113.5 - - [05/Dec/2026:09:30:00 +0100] "GET /shop/?p=2 HTTP/2.0" 200 512 "-" "Mozilla/5.0" 0.120',
     "203.0.113.5", "GET", "/shop/", 200, 0.12),
    ('acme.example:443 203.0.113.5 - - [05/Dec/2026:09:30:00 +0100] "POST /wp-admin/admin-ajax.php HTTP/1.1" 502 0 '
     '"https://acme.example/" "curl/8.0"', "203.0.113.5", "POST", "/wp-admin/admin-ajax.php", 502, None),
    ('2001:db8::1 - - [05/Dec/2026:09:30:00 +0100] "GET / HTTP/1.1" 301 0 "-" "x" rt=1.5 urt="1.498"',
     "2001:db8::1", "GET", "/", 301, 1.5),
    ('127.0.0.1 -  05/Dec/2026:09:30:00 +0100 "GET /index.php" 200', "127.0.0.1", "GET", "/index.php", 200, None),
    ('203.0.113.5 - - [05/Dec/2026:09:30:00 +0100] "\\x16\\x03\\x01" 400 157 "-" "-"', "203.0.113.5", "-",
     "\\x16\\x03\\x01", 400, None),
])
def test_access_lines(line, client, method, path, status, seconds):
    found = logparse.hit(line)
    assert (found.client, found.method, found.path, found.status, found.seconds) == (client, method, path, status, seconds)


def test_access_summary_without_any_access_line():
    out = logparse.describe_access([], ["2026/12/05 09:30:00 [error] x"], clock())
    assert out[0].startswith("no line of this window reads as an access log line") and "kind=\"errors\"" in out[-1]


@pytest.mark.parametrize("context, kept", [(0, [3, 6]), (1, [2, 3, 4, 5, 6, 7]), (2, [1, 2, 3, 4, 5, 6, 7, 8])])
def test_matching_merges_touching_groups(context, kept):
    lines = [f"line {n}" for n in range(10)]
    lines[3] += " hit"
    lines[6] += " HIT"
    assert logparse.matching(lines, "hit", context) == kept


def test_matching_separates_groups_that_do_not_touch():
    lines = [f"line {n}" for n in range(12)]
    assert logparse.matching(lines, "line 1", 1) == [0, 1, 2, -1, 9, 10, 11]


EIGHT_THIRTY_UTC = int(datetime(2026, 12, 5, 8, 30, tzinfo=timezone.utc).timestamp())


@pytest.mark.parametrize("line", [
    f'{{"level":50,"time":{EIGHT_THIRTY_UTC}000,"pid":812,"msg":"boom"}}',
    f'{{"level":50,"time":{EIGHT_THIRTY_UTC}.25,"msg":"boom"}}',
    '{"name":"acme-api","hostname":"web1","pid":812,"level":50,"msg":"boom","time":"2026-12-05T08:30:00.000Z","v":0}',
    '{"level":"error","message":"boom","timestamp":"2026-12-05T09:30:00.000+01:00"}',
    '{"@timestamp":"2026-12-05T08:30:00Z","level":"error","message":"boom"}',
])
def test_json_lines_of_node_loggers_are_read_in_server_time(line):
    server = clock()
    when, body = logparse.stamp(line, server)
    assert server.show(when) == "2026-12-05 09:30:00" and body == 0


def test_a_json_line_without_a_time_this_tool_reads_has_none():
    assert logparse.stamp('{"level":"error","message":"boom","time":"yesterday"}', clock()) is None
    assert logparse.stamp('{"level":"error","message":"boom"}', clock()) is None


@pytest.mark.parametrize("line, level, signature", [
    (f'{{"level":50,"time":{EIGHT_THIRTY_UTC}000,"pid":812,"msg":"request 4521 failed: \\"ECONNREFUSED\\""}}',
     "error", 'request N failed: "ECONNREFUSED"'),
    (f'{{"level":60,"time":{EIGHT_THIRTY_UTC}000,"msg":"out of memory"}}', "fatal", "out of memory"),
    (f'{{"level":45,"time":{EIGHT_THIRTY_UTC}000,"msg":"custom"}}', "warn", "custom"),
    ('{"level":"ERROR","message":"Cannot read properties of undefined (reading \'id\')",'
     '"timestamp":"2026-12-05T08:30:00Z"}', "error", "Cannot read properties of undefined (reading 'id')"),
])
def test_json_signatures_are_level_and_message(line, level, signature):
    entry, = logparse.entries([line], clock())
    assert logparse.signature(entry) == (level, signature)


def test_a_node_stack_trace_stays_with_its_untimed_message():
    found = logparse.entries(["Error: connect ECONNREFUSED 127.0.0.1:5432",
                              "    at TCPConnectWrap.afterConnect [as oncomplete] (node:net:1555:16)",
                              "    at process.processTicksAndRejections (node:internal/process/task_queues:95:5)",
                              "Server listening on 3000"], clock())
    assert [len(entry.lines()) for entry in found] == [3, 1]
    assert all(entry.time is None for entry in found)
