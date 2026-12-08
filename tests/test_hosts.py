"""Which hosts can be reached, and how the ssh command line is built."""
import json
import shlex
import subprocess

import pytest

from servergate import ssh
from servergate.inventory import HostInfo, Inventory, ssh_config_aliases
from servergate.output import MAX_OUTPUT, Failed, clip
from servergate.script import Script
from servergate.ssh import PREAMBLE
from servergate.tools.declared import READ_FILES


def test_no_host_is_reachable_until_one_is_configured(make_tools, host):
    tools = make_tools(host_patterns=())
    assert tools.list_hosts() == []
    assert tools.system("acme-prod", "os").startswith("REFUSED: no host is allowed")
    assert host.argv == []          # not even `ssh -G`


def test_patterns_select_only_aliases_of_ssh_config(make_tools):
    assert make_tools(host_patterns=("acme-p*",)).list_hosts() == ["acme-preprod", "acme-prod"]
    assert make_tools(host_patterns=("acme-prod", "ghost-prod")).list_hosts() == ["acme-prod"]


def test_host_outside_the_allowlist_never_reaches_ssh(tools, host):
    assert tools.system("other-prod", "os").startswith("REFUSED: host 'other-prod' is not allowed")
    assert host.calls == []


@pytest.mark.parametrize("bad", ["-oProxyCommand=touch /tmp/pwn", "acme-prod; id", "acme-prod -v", "", "a" * 80,
                                 "deploy@203.0.113.10", "203.0.113.10"])
def test_hostile_host_values_never_reach_ssh(tools, host, bad):
    assert tools.system(bad, "os").startswith("REFUSED")
    assert host.argv == []


def test_root_login_is_refused_and_hidden_by_default(tools, host):
    assert "acme-root" not in tools.list_hosts()
    assert "logs in as root" in tools.system("acme-root", "os")
    assert host.calls == []


def test_root_login_can_be_allowed_explicitly(make_tools, host):
    tools = make_tools(allow_root=True)
    assert "acme-root" in tools.list_hosts()
    host.scripts["cat /etc/os-release; uname -r"] = (0, "Debian\n")
    assert tools.system("acme-root", "os") == "Debian\n"


def test_unknown_login_user_is_refused(tools, host):
    del host.users["acme-prod"]     # `ssh -G` fails for this alias
    assert "cannot determine the login user" in tools.system("acme-prod", "os")
    assert host.calls == []


def test_ssh_command_line_is_fixed(tools, host):
    host.scripts["df -h"] = (0, "Filesystem\n")
    tools.system("acme-prod", "disk")
    argv = host.argv[-1]
    assert argv[:7] == ["ssh", "-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", "--"]
    assert argv[7] == "acme-prod"
    assert argv[8] == "sh -c '" + PREAMBLE + "df -h'"
    assert len(argv) == 9


def test_askpass_switches_off_batch_mode(tools, host, monkeypatch):
    monkeypatch.setenv("SSH_ASKPASS", "/usr/local/bin/askpass")
    tools.system("acme-prod", "disk")
    assert "BatchMode=no" in host.argv[-1]
    assert host.env[-1]["SSH_ASKPASS_REQUIRE"] == "force"
    assert host.env[-1]["SSH_VAULT_ENTRY"] == "acme-prod"


def test_failures_are_reported_with_their_exit_code(tools, host):
    assert tools.system("acme-prod", "memory") == "exit 127\ncommand not found"


def test_read_raises_a_failure_and_returns_any_output_as_data(tools, host):
    """SSH.read: what a tool parses is never mistaken for a failure, whatever its first line says."""
    script = Script("cat -- {path}")
    host.scripts["cat -- /var/log/app.log"] = (0, "exit 1\ntoken=abc123\n" + "x" * 100)
    assert tools.ssh.read("acme-prod", script.render(path="/var/log/app.log"), limit=30) == clip(
        "exit 1\ntoken=[REDACTED]\n" + "x" * 100, 30)
    host.scripts["cat -- /var/log/app.log"] = (2, "cat: Permission denied, token=abc123")
    with pytest.raises(Failed) as raised:
        tools.ssh.read("acme-prod", script.render(path="/var/log/app.log"))
    assert str(raised.value) == tools.ssh.text("acme-prod", script.render(path="/var/log/app.log")) == (
        "exit 2\ncat: Permission denied, token=[REDACTED]")


def test_read_keeps_more_than_a_reply_and_redacts_documents_one_by_one(tools, host):
    script = Script("cat -- {path}")
    host.scripts["cat -- /var/log/app.log"] = (0, "x" * (MAX_OUTPUT + 10))
    assert tools.ssh.read("acme-prod", script.render(path="/var/log/app.log")) == "x" * (MAX_OUTPUT + 10)
    marker = "@@0123456789abcdef"
    host.files["/srv/a/package.json"] = '{"name": "a", "config": {"args": "--password=\\"x\\""}}'
    header, body = tools.ssh.read("acme-prod", READ_FILES.render(paths="/srv/a/package.json", marker=marker),
                                  documents=marker).splitlines()
    assert header.startswith(marker) and json.loads(body) == {"name": "a", "config": {"args": "--password=[REDACTED]"}}


def test_every_call_and_refusal_is_audited(tools, host):
    host.scripts["df -h"] = (0, "ok")
    tools.system("acme-prod", "disk")
    tools.system("other-prod", "disk")
    records = [json.loads(line) for line in tools.config.audit_path.read_text().splitlines()]
    assert [(r["host"], r["rc"], r.get("refused", False)) for r in records] == [
        ("acme-prod", 0, False), ("other-prod", 255, True)]


def test_aliases_are_read_from_ssh_config_with_includes(tmp_path):
    ssh_dir = tmp_path / ".ssh"
    (ssh_dir / "config.d").mkdir(parents=True)
    (ssh_dir / "config").write_text(
        "Include config.d/*.conf\nHost *\n  ServerAliveInterval 30\nHost acme-prod acme-preprod\n"
        "  HostName 203.0.113.10\n  HostKeyAlias ignored-word\n")
    (ssh_dir / "config.d" / "beta.conf").write_text("Host beta-prod\n  HostName 203.0.113.20\nHost *.internal !x\n")
    (ssh_dir / "config.d" / "notes.txt").write_text("Host not-included\n")
    assert ssh_config_aliases(tmp_path) == ["acme-preprod", "acme-prod", "beta-prod"]


def test_missing_ssh_config_means_no_alias(tmp_path):
    assert ssh_config_aliases(tmp_path) == []


def test_inventory_describes_an_alias_once_without_connecting(home):
    calls = []

    def run(argv, **kwargs):
        calls.append(argv)
        if argv[-1] == "ghost":
            return subprocess.CompletedProcess(argv, 255, stdout="", stderr="no such host")
        return subprocess.CompletedProcess(argv, 0, stdout="user root\nhostname 203.0.113.10\n", stderr="")

    inventory = Inventory(home, run=run)
    assert inventory.aliases() == []
    info = inventory.describe("acme-root")
    assert info == HostInfo("acme-root", "root", "203.0.113.10") and info.is_root and info.where == "root@203.0.113.10"
    inventory.describe("acme-root")
    assert calls == [["ssh", "-G", "--", "acme-root"]]
    ghost = inventory.describe("ghost")
    assert not ghost.resolved and not ghost.is_root and ghost.where == "?@?"


def test_resolve_all_resolves_every_path_in_one_connection(tools, host):
    host.links["/srv/acme-api"] = "/srv/releases/7"
    host.missing.add("/srv/absent")
    resolved = tools.ssh.resolve_all("acme-prod", ["/srv/acme-api", "/srv/absent", "/srv/acme-api", "/srv/x/../y",
                                                   "/srv/new\nline", ""])
    assert resolved == {"/srv/acme-api": "/srv/releases/7", "/srv/x/../y": "/srv/y"}
    assert len(host.calls) == 1 and "new" not in host.calls[0]
    assert shlex.split(host.calls[0])[2] == "/srv/acme-api\n/srv/absent\n/srv/x/../y"
    assert tools.ssh.resolve_all("acme-prod", ["/srv/new\nline"]) == {} and len(host.calls) == 1


def test_resolve_all_sends_paths_with_quotes_and_spaces_as_one_value(tools, host):
    odd = ["/srv/it's here", "/srv/a b", "/srv/$(id)"]
    assert tools.ssh.resolve_all("acme-prod", odd) == {path: path for path in odd}
    assert shlex.quote("\n".join(odd)) in host.calls[0]


def test_resolve_all_keeps_only_unambiguous_answers(tools, host, monkeypatch):
    monkeypatch.setattr(ssh, "new_marker", lambda: "@@0123456789abcdef")
    script = ssh.RESOLVE_ALL.render(paths="/a\n/b\n/c\n/d\n/e", marker="@@0123456789abcdef").text
    host.scripts[script] = (0, "@@0123456789abcdef /a\n/srv/a\n@@0123456789abcdef /b\n/srv/b\n/srv/b2\n"
                               "@@0123456789abcdef /c\nrelative\n@@0123456789abcdef /d\n/srv/d\n"
                               "@@0123456789abcdef /d\n/srv/d\n@@0123456789abcdef /e\n/srv/e\n@@0123456789abcdef /f\n"
                               "/srv/f\n")
    assert tools.ssh.resolve_all("acme-prod", ["/a", "/b", "/c", "/d", "/e"]) == {"/a": "/srv/a", "/e": "/srv/e"}
    host.scripts[script] = (1, "@@0123456789abcdef /a\n/srv/a\n")
    assert tools.ssh.resolve_all("acme-prod", ["/a", "/b", "/c", "/d", "/e"]) == {}


def test_documents_are_redacted_one_by_one(tools, host):
    marker = "@@0123456789abcdef"
    host.files["/srv/a/package.json"] = '{"name": "a", "config": {"args": "--password=\\"x\\""}}'
    out = tools.ssh.text("acme-prod", READ_FILES.render(paths="/srv/a/package.json", marker=marker),
                         documents=marker)
    header, body = out.splitlines()
    assert header.startswith(marker) and header.endswith(" /srv/a/package.json")
    assert json.loads(body) == {"name": "a", "config": {"args": "--password=[REDACTED]"}}
    host.scripts[READ_FILES.render(paths="/x", marker=marker).text] = (2, "token=abc123")
    assert tools.ssh.text("acme-prod", READ_FILES.render(paths="/x", marker=marker), documents=marker) == \
        "exit 2\ntoken=[REDACTED]"
