"""The command line: every command is wired, and the ones without their own test file behave."""
import pytest

from servergate.cli import COMMANDS, main


def test_every_command_module_is_wired(capsys):
    with pytest.raises(SystemExit):
        main(["--help"])
    listed = capsys.readouterr().out
    for module in COMMANDS:
        assert module.__name__.rsplit(".", 1)[1] in listed


def test_no_command_prints_the_help():
    assert main([]) == 2


def test_serve_refuses_an_invalid_configuration_before_starting(monkeypatch, capsys):
    monkeypatch.setenv("SERVERGATE_EXTRA_ROOTS", "relative/dir")
    assert main(["serve"]) == 2
    assert "SERVERGATE_EXTRA_ROOTS" in capsys.readouterr().err


def test_hosts_lists_the_aliases_with_their_login(host, capsys):
    assert main(["hosts"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert [line.split()[0] for line in lines] == ["acme-preprod", "acme-prod", "acme-root", "other-prod"]
    assert "deploy@203.0.113.10" in lines[1] and lines[2].endswith("(root login)")


def test_hosts_without_ssh_config(capsys):
    assert main(["hosts"]) == 0
    assert "no Host alias" in capsys.readouterr().err
