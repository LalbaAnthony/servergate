"""Where servergate comes from: one repository constant, the release spec derived from it, and every place
that writes or prints it."""
import json
import re
import subprocess
from pathlib import Path

import pytest

from servergate import REPOSITORY, SPEC, __version__, command
from servergate.cli import main
from servergate.commands import doctor
from servergate.commands.install import Options, install

ROOT = Path(__file__).resolve().parents[1]
DOCS = [ROOT / "README.md", ROOT / "CLAUDE.md", *sorted((ROOT / "docs").glob("*.md"))]
REPOSITORY_URL = re.compile(r"git\+[a-z]+://[^\s`\"'@]+\.git(?![\w.-])")


def test_the_spec_is_the_release_tag_of_this_version():
    assert SPEC == f"{REPOSITORY}@v{__version__}"
    assert command("doctor --host acme-prod") == f"uvx --from {SPEC} servergate doctor --host acme-prod"


def test_a_spec_with_spaces_is_quoted_in_printed_commands():
    assert command("hosts", "/home/dev/my checkout") == "uvx --from '/home/dev/my checkout' servergate hosts"


def test_install_pins_the_release_unless_a_source_is_given(tmp_path, host):
    install(tmp_path, Options(hosts=["acme-prod"]))
    entry = json.loads((tmp_path / ".mcp.json").read_text())["mcpServers"]["servergate"]
    assert [entry["command"], *entry["args"]] == ["uvx", "--from", SPEC, "servergate", "serve"]

    install(tmp_path, Options(hosts=["acme-prod"], source="/home/dev/servergate"))
    entry = json.loads((tmp_path / ".mcp.json").read_text())["mcpServers"]["servergate"]
    assert entry["args"] == ["--from", "/home/dev/servergate", "servergate", "serve"]


@pytest.mark.parametrize("source, spec", [(None, SPEC), ("/home/dev/servergate", "/home/dev/servergate")])
def test_install_prints_the_doctor_command_for_the_spec_it_wrote(tmp_path, host, capsys, source, spec):
    argv = ["install", "--hosts", "acme-prod", "--dir", str(tmp_path)] + (["--source", source] if source else [])
    assert main(argv) == 0
    assert command("doctor --host <alias>", spec) in capsys.readouterr().out


def test_refusals_print_the_uvx_install_command(make_tools, host):
    assert command("install --hosts <alias>") in make_tools(host_patterns=()).system("acme-prod", "os")
    assert command("install --hosts <alias> --allow-root") in make_tools().system("acme-root", "os")


def test_doctor_without_configuration_prints_the_uvx_install_command(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(doctor.subprocess, "run",
                        lambda argv, **kwargs: subprocess.CompletedProcess(argv, 0, stdout="", stderr="OpenSSH_9.6"))
    assert doctor.run(tmp_path, None) == 1
    assert f"run here: {command('install --hosts <alias>')}" in capsys.readouterr().out


def test_documentation_names_the_repository_of_the_code():
    """Changing REPOSITORY makes this fail until every document names the new one."""
    found = {(path.relative_to(ROOT).as_posix(), url)
             for path in DOCS for url in REPOSITORY_URL.findall(path.read_text(encoding="utf-8"))}
    assert found, "the documentation should name the repository"
    assert {url for _, url in found} == {REPOSITORY}, sorted(found)
