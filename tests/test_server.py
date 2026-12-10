"""The MCP server built from the registry: the tools it lists, their parameters and schemas, its instructions, a
script for every choice, and the reply of a tool whose parsed read fails."""
import asyncio
import inspect
import re
import typing

import pytest
from conftest import FAILED_REPLY, FAILURE

from servergate.config import Config
from servergate.server import INSTRUCTIONS, create_server
from servergate.tools import registered
from servergate.tools.declared import CONFIGURATION
from servergate.tools.capacity import CONNECTIONS, OOM_KILLS, PHP_FPM_CAPACITY
from servergate.tools.node import DISCOVERY, JOURNAL_UNITS, RUNTIME
from servergate.tools.system import PACKAGES, SCHEDULE


def tool_names(config: Config) -> list[str]:
    return sorted(tool.name for tool in asyncio.run(create_server(config).list_tools()))


def test_server_exposes_the_tools_and_wordpress_and_pm2_status_only_when_configured():
    base = ["composer_packages", "connections", "drift", "host_overview", "journal", "list_dir", "list_hosts",
            "log_summary", "logs", "node_apps", "node_lockfiles", "node_runtime", "oom_kills", "packages", "permissions",
            "php_cli", "php_effective", "php_fpm_capacity", "php_ini", "read_config_or_log", "scheduled_tasks", "sites",
            "system", "tls_certificates", "uploads_php", "web_server_config", "wordpress_inventory"]
    assert tool_names(Config()) == base
    assert tool_names(Config(wp_docroots=("/var/www/acme/",))) == sorted(base + ["wordpress"])
    assert tool_names(Config(pm2_status=True)) == sorted(base + ["pm2_status"])


def test_server_instructions_name_registered_tools_only():
    words = set(re.findall(r"\b[a-z0-9]+(?:_[a-z0-9]+)+\b", INSTRUCTIONS)) - {"since_minutes", "from_line"}
    assert words <= {spec.name for spec in registered()}, words
    named = set(re.findall(r"\b[a-z_]+\b", INSTRUCTIONS))
    assert {"list_hosts", "host_overview", "sites", "node_apps", "node_runtime", "php_effective", "logs",
            "log_summary", "read_config_or_log", "journal"} <= named


def test_tool_module_has_no_free_command_parameter():
    """No tool takes a parameter that could carry a command."""
    for spec in registered():
        parameters = list(inspect.signature(spec.function).parameters)
        assert parameters[0] == "ctx", spec.name
        assert set(parameters[1:]) <= {"host", "what", "grep", "sapi", "server", "path", "tail_lines", "docroot",
                                       "site", "directive", "context", "from_line", "since_minutes", "kind",
                                       "lines", "unit", "root"}, spec.name


def test_the_schema_hides_the_context_and_keeps_the_choices():
    listed = asyncio.run(create_server(Config(wp_docroots=("/x/",), pm2_status=True)).list_tools())
    schemas = {tool.name: getattr(tool, "input_schema", None) or tool.inputSchema for tool in listed}  # SDK 2.x, 1.x
    assert schemas.keys() == {spec.name for spec in registered()}
    for name, schema in schemas.items():
        assert "ctx" not in schema.get("properties", {}), name
    assert schemas["system"]["properties"]["what"]["enum"] == [
        "os", "disk", "inodes", "memory", "crontab", "listening_ports", "processes"]
    assert schemas["system"]["required"] == ["host", "what"]
    assert schemas["read_config_or_log"]["properties"]["tail_lines"]["type"] == "integer"
    assert next(tool for tool in listed if tool.name == "host_overview").description.startswith("Start here.")


@pytest.mark.parametrize("spec", registered(), ids=lambda spec: spec.name)
def test_every_choice_of_every_tool_has_a_script(make_tools, host, spec):
    """A Literal value without its entry in the tool's script table would fail at call time, not here."""
    tools = make_tools(wp_docroots=("/var/www/acme/",))
    hints = typing.get_type_hints(spec.function)
    parameters = list(inspect.signature(spec.function).parameters)[1:]
    sample = {"host": "acme-prod", "path": "/var/log/app.log", "docroot": "/var/www/acme", "site": "acme.example",
              "unit": "acme-api.service", "root": "/var/www/acme/current/public"}
    choices = {name: typing.get_args(hints[name]) for name in parameters
               if typing.get_origin(hints[name]) is typing.Literal}
    base = {name: sample[name] for name in parameters if name in sample}
    for name, values in choices.items() or [(None, (None,))]:
        for value in values:
            arguments = {**base, **{other: options[0] for other, options in choices.items()}}
            if name:
                arguments[name] = value
            assert isinstance(getattr(tools, spec.name)(**arguments), (str, list)), (spec.name, arguments)


@pytest.mark.parametrize("tool, arguments, failing", [
    ("sites", {}, CONFIGURATION.render().text),
    ("php_effective", {"site": "acme.example"}, CONFIGURATION.render().text),
    ("tls_certificates", {}, CONFIGURATION.render().text),
    ("logs", {}, CONFIGURATION.render().text),
    ("node_apps", {}, DISCOVERY.render().text),
    ("wordpress_inventory", {}, CONFIGURATION.render().text),
    ("uploads_php", {}, CONFIGURATION.render().text),
    ("composer_packages", {}, CONFIGURATION.render().text),
    ("permissions", {}, CONFIGURATION.render().text),
    ("node_lockfiles", {}, DISCOVERY.render().text),
    ("node_runtime", {}, RUNTIME.render().text),
    ("journal", {"unit": "acme-api.service"}, JOURNAL_UNITS.render().text),
    ("oom_kills", {}, OOM_KILLS.render(minutes=1440).text),
    ("php_fpm_capacity", {}, PHP_FPM_CAPACITY.render().text),
    ("connections", {}, CONNECTIONS.render().text),
    ("packages", {}, PACKAGES.render().text),
    ("scheduled_tasks", {}, SCHEDULE.render().text),
    ("pm2_status", {}, "pm2 jlist"),
    ("log_summary", {"path": "/var/log/app.log", "kind": "errors"}, "tail -n 5000 -- /var/log/app.log"),
    ("read_config_or_log", {"path": "/var/log/app.log", "since_minutes": 5}, "tail -n 20000 -- /var/log/app.log"),
    ("read_config_or_log", {"path": "/var/log/app.log", "from_line": 3}, "tail -n +3 -- /var/log/app.log"),
])
def test_a_tool_returns_the_failed_read_of_what_it_parses(tools, host, tool, arguments, failing):
    host.failing[failing] = FAILURE
    assert getattr(tools, tool)("acme-prod", **arguments) == FAILED_REPLY
