"""`servergate install`: merges, never clobbers, and is idempotent."""
import json
import re

import pytest

from servergate import SPEC
from servergate.cli import main
from servergate.commands.install import InstallError, Options, install, validate
from servergate.tools import registered


def read(path):
    return json.loads(path.read_text())


def test_fresh_repository(tmp_path, host):
    install(tmp_path, Options(hosts=["acme-prod"]))
    assert read(tmp_path / ".mcp.json") == {"mcpServers": {"servergate": {
        "command": "uvx", "args": ["--from", SPEC, "servergate", "serve"], "env": {"SERVERGATE_HOSTS": "acme-prod"}}}}
    assert read(tmp_path / ".claude" / "settings.json") == {"permissions": {"allow": ["mcp__servergate__*"]}}
    text = (tmp_path / "CLAUDE.md").read_text()
    assert text.startswith("<!-- servergate:start -->") and "`acme-prod`" in text and text.endswith("<!-- servergate:end -->\n")


def test_the_claude_md_section_names_only_registered_tools(tmp_path, host):
    install(tmp_path, Options(hosts=["acme-prod"], wp_docroots=["/var/www/acme/"], pm2_status=True))
    text = (tmp_path / "CLAUDE.md").read_text()
    named = set(re.findall(r"`([a-z0-9_]+)`", text)) - {"servergate", "ssh", "scp", "sftp", "rsync", "fpm", "apache"}
    assert named <= {spec.name for spec in registered()}, named
    assert {"host_overview", "sites", "php_effective", "logs", "log_summary", "read_config_or_log",
            "node_apps", "journal", "pm2_status"} <= named


def test_the_claude_md_section_mentions_pm2_status_only_when_enabled(tmp_path, host):
    install(tmp_path, Options(hosts=["acme-prod"]))
    assert "`pm2_status`" not in (tmp_path / "CLAUDE.md").read_text()
    install(tmp_path, Options(hosts=["acme-prod"], pm2_status=True))
    assert "- `pm2_status` gives the live state" in (tmp_path / "CLAUDE.md").read_text()


def test_existing_files_are_merged_not_replaced(tmp_path, host):
    (tmp_path / ".mcp.json").write_text(json.dumps({"mcpServers": {"other": {"command": "x"}}, "extra": 1}))
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.json").write_text(json.dumps(
        {"model": "sonnet", "permissions": {"allow": ["Bash(npm run *)"], "deny": ["Read(./.env)"]}}))
    (tmp_path / "CLAUDE.md").write_text("# Acme\n\nProject notes.\n")

    install(tmp_path, Options(hosts=["acme-prod"], deny_ssh=True))

    mcp = read(tmp_path / ".mcp.json")
    assert mcp["extra"] == 1 and mcp["mcpServers"]["other"] == {"command": "x"} and "servergate" in mcp["mcpServers"]
    settings = read(tmp_path / ".claude" / "settings.json")
    assert settings["model"] == "sonnet"
    assert settings["permissions"]["allow"] == ["Bash(npm run *)", "mcp__servergate__*"]
    assert settings["permissions"]["deny"] == ["Read(./.env)", "Bash(ssh *)", "Bash(scp *)", "Bash(sftp *)",
                                               "Bash(rsync *)"]
    assert (tmp_path / "CLAUDE.md").read_text().startswith("# Acme\n\nProject notes.\n\n<!-- servergate:start -->")


def test_running_twice_changes_nothing_and_a_new_run_replaces_the_block(tmp_path, host):
    (tmp_path / "CLAUDE.md").write_text("# Acme\n")
    install(tmp_path, Options(hosts=["acme-prod"]))
    snapshot = {p: p.read_text() for p in (tmp_path / ".mcp.json", tmp_path / ".claude" / "settings.json",
                                           tmp_path / "CLAUDE.md")}
    install(tmp_path, Options(hosts=["acme-prod"]))
    assert {p: p.read_text() for p in snapshot} == snapshot

    install(tmp_path, Options(hosts=["acme-preprod"]))
    text = (tmp_path / "CLAUDE.md").read_text()
    assert text.count("<!-- servergate:start -->") == 1 and "`acme-preprod`" in text and "`acme-prod`" not in text
    assert read(tmp_path / ".mcp.json")["mcpServers"]["servergate"]["env"] == {"SERVERGATE_HOSTS": "acme-preprod"}


def test_options_become_environment(tmp_path, host):
    install(tmp_path, Options(hosts=["acme-*"], extra_roots=["/var/www/acme/logs"], wp_docroots=["/var/www/acme/"],
                              allow_root=True, pm2_status=True, permissions=False))
    entry = read(tmp_path / ".mcp.json")["mcpServers"]["servergate"]
    assert entry["env"] == {"SERVERGATE_HOSTS": "acme-*", "SERVERGATE_EXTRA_ROOTS": "/var/www/acme/logs/",
                            "SERVERGATE_WP_DOCROOTS": "/var/www/acme/", "SERVERGATE_ALLOW_ROOT": "1",
                            "SERVERGATE_PM2_STATUS": "1"}
    assert not (tmp_path / ".claude" / "settings.json").exists()
    assert "`/var/www/acme/`" in (tmp_path / "CLAUDE.md").read_text()


def test_source_runs_the_server_through_uvx(tmp_path, host):
    install(tmp_path, Options(hosts=["acme-prod"], source="git+ssh://git@gitlab.example.com/tools/servergate.git@v0.1.0"))
    entry = read(tmp_path / ".mcp.json")["mcpServers"]["servergate"]
    assert entry["command"] == "uvx"
    assert entry["args"] == ["--from", "git+ssh://git@gitlab.example.com/tools/servergate.git@v0.1.0", "servergate", "serve"]


def test_invalid_json_stops_before_any_write(tmp_path, host):
    (tmp_path / ".mcp.json").write_text("{ not json")
    with pytest.raises(InstallError):
        install(tmp_path, Options(hosts=["acme-prod"]))
    assert (tmp_path / ".mcp.json").read_text() == "{ not json"
    assert not (tmp_path / "CLAUDE.md").exists() and not (tmp_path / ".claude").exists()


def test_validation(host):
    assert validate(Options(hosts=["acme-prod"])) == ["host acme-prod: deploy@203.0.113.10"]
    with pytest.raises(InstallError, match="not a Host alias"):
        validate(Options(hosts=["ghost-prod"]))
    with pytest.raises(InstallError, match="logs in as root"):
        validate(Options(hosts=["acme-root"]))
    assert validate(Options(hosts=["acme-root"], allow_root=True)) == ["host acme-root: root@203.0.113.10"]
    with pytest.raises(InstallError, match="required"):
        validate(Options(hosts=[]))
    with pytest.raises(InstallError, match="not a valid alias"):
        validate(Options(hosts=["acme prod; id"]))
    notes = validate(Options(hosts=["acme-*", "nothing-*"]))
    assert any("acme-root" in n and "left out" in n for n in notes)
    assert any("matches no alias" in n for n in notes)


def test_command_line(tmp_path, host, capsys):
    assert main(["install", "--hosts", "acme-prod,acme-preprod", "--read-root", "/srv/app/log",
                 "--dir", str(tmp_path)]) == 0
    env = read(tmp_path / ".mcp.json")["mcpServers"]["servergate"]["env"]
    assert env == {"SERVERGATE_HOSTS": "acme-prod,acme-preprod", "SERVERGATE_EXTRA_ROOTS": "/srv/app/log/"}
    assert "servergate doctor --host" in capsys.readouterr().out

    assert main(["install", "--hosts", "acme-root", "--dir", str(tmp_path)]) == 1
    assert "logs in as root" in capsys.readouterr().err
    assert main(["install", "--hosts", "acme-prod", "--read-root", "relative/dir", "--dir", str(tmp_path)]) == 1


def test_pm2_status_is_enabled_from_the_command_line(tmp_path, host):
    assert main(["install", "--hosts", "acme-prod", "--pm2-status", "--dir", str(tmp_path)]) == 0
    env = read(tmp_path / ".mcp.json")["mcpServers"]["servergate"]["env"]
    assert env == {"SERVERGATE_HOSTS": "acme-prod", "SERVERGATE_PM2_STATUS": "1"}
