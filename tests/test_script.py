"""`Script.render` is the only way a value enters a remote script, and `SSH.run` takes nothing else."""
import pytest

from servergate.config import Config
from servergate.script import Rendered, Script
from servergate.ssh import SSH


def test_str_values_are_quoted_and_ints_are_written_as_numbers():
    script = Script("tail -n {lines} -- {path}")
    assert script.placeholders == {"lines", "path"}
    assert script.render(lines=20, path="/var/log/a b.log").text == "tail -n 20 -- '/var/log/a b.log'"
    assert script.render(lines=1, path="x'; rm -rf /; '").text == "tail -n 1 -- 'x'\"'\"'; rm -rf /; '\"'\"''"


def test_a_script_without_placeholder_renders_as_is():
    assert Script("df -h").render() == Rendered("df -h")
    assert Script("echo {{literal}}").render().text == "echo {literal}"


@pytest.mark.parametrize("values", [{}, {"path": "/x"}, {"path": "/x", "lines": 1, "extra": "y"}])
def test_every_placeholder_and_only_them_must_be_given(values):
    with pytest.raises(ValueError):
        Script("tail -n {lines} -- {path}").render(**values)


@pytest.mark.parametrize("value", [True, 1.5, None, ["a"], b"/x"])
def test_only_str_and_int_values_are_accepted(value):
    with pytest.raises(TypeError):
        Script("ls -- {path}").render(path=value)


@pytest.mark.parametrize("template", ["ls {path!r}", "ls {path:>10}", "ls {0}", "ls {a.b}", "ls {", "ls }"])
def test_placeholders_are_bare_names(template):
    with pytest.raises(ValueError):
        Script(template)


def test_ssh_refuses_a_script_that_was_not_rendered(tmp_path):
    ssh = SSH(Config(host_patterns=("acme-*",), audit_path=tmp_path / "audit.jsonl"))
    with pytest.raises(TypeError):
        ssh.text("acme-prod", "df -h")
    assert not (tmp_path / "audit.jsonl").exists()
