"""Rules of the package layout that keep the security invariants checkable (docs/security.md)."""
import ast
import subprocess
from pathlib import Path

import pytest

import servergate

PACKAGE = Path(servergate.__file__).parent


def modules() -> dict[str, ast.Module]:
    return {path.relative_to(PACKAGE).as_posix(): ast.parse(path.read_text(encoding="utf-8"))
            for path in sorted(PACKAGE.rglob("*.py"))}


def calls(tree: ast.AST, name: str) -> list[ast.Call]:
    return [node for node in ast.walk(tree) if isinstance(node, ast.Call)
            and ((isinstance(node.func, ast.Name) and node.func.id == name)
                 or (isinstance(node.func, ast.Attribute) and node.func.attr == name))]


def test_every_script_is_a_module_level_constant():
    """A Script built inside a function would escape the write tripwire, which collects module constants."""
    for path, tree in modules().items():
        for function in ast.walk(tree):
            if isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                assert not calls(function, "Script"), f"{path}:{function.lineno}: Script built inside a function"


def test_only_script_render_builds_a_rendered_script():
    for path, tree in modules().items():
        if path != "script.py":
            assert not calls(tree, "Rendered"), f"{path}: Rendered built outside script.py"


def test_processes_are_started_in_known_places_only():
    """ssh.py runs scripts, inventory.py runs `ssh -G`, doctor starts the server it checks. The tests rely on
    `subprocess.run` being looked up on the module at call time, so no name is imported from it."""
    for path, tree in modules().items():
        imports = {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
        assert not [node for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) and node.module == "subprocess"], \
            f"{path}: `from subprocess import ...`"
        if "subprocess" in imports:
            assert path in {"ssh.py", "inventory.py", "commands/doctor.py"}, f"{path} starts processes"


def test_the_offline_guard_stops_a_real_ssh():
    with pytest.raises(AssertionError, match="real 'ssh'"):
        subprocess.run(["ssh", "-G", "--", "acme-prod"])


def test_a_failure_is_never_read_from_the_text():
    """A tool that parses an output reads it with SSH.read, which raises Failed: no test of the text for `exit`, which
    a line of a file can start with too."""
    for path, tree in modules().items():
        tested = [node.lineno for node in calls(tree, "startswith") for arg in node.args
                  if isinstance(arg, ast.Constant) and isinstance(arg.value, str) and arg.value.startswith("exit")]
        assert not tested, f"{path}:{tested}: a failure read from the text; read the output with SSH.read"


def declares_tools(tree: ast.Module) -> bool:
    return any(isinstance(node, ast.FunctionDef) and any(
        (isinstance(decorator, ast.Name) and decorator.id == "tool")
        or (isinstance(decorator, ast.Call) and isinstance(decorator.func, ast.Name) and decorator.func.id == "tool")
        for decorator in node.decorator_list) for node in ast.walk(tree))


def imported_tools_modules(tree: ast.Module) -> set[str]:
    """The modules of servergate.tools that `tree` imports, as paths: tools/node.py."""
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "servergate.tools":
            found |= {f"tools/{alias.name}.py" for alias in node.names}
        elif isinstance(node, ast.ImportFrom) and (node.module or "").startswith("servergate.tools."):
            found.add("tools/" + node.module.split(".")[2] + ".py")
        elif isinstance(node, ast.Import):
            found |= {"tools/" + alias.name.split(".")[2] + ".py" for alias in node.names
                      if alias.name.startswith("servergate.tools.")}
    return found


def test_tool_modules_never_import_one_another():
    """What several tools read lives in a module without tools (tools/declared.py, tools/reading.py): a tool module
    imports those, never another tool module, and a module without tools never imports a tool module."""
    trees = modules()
    tool_modules = {path for path, tree in trees.items() if path.startswith("tools/") and declares_tools(tree)}
    assert {"tools/sites.py", "tools/node.py", "tools/files.py", "tools/logs.py"} <= tool_modules
    for path, tree in trees.items():
        if path.startswith("tools/") and path != "tools/__init__.py":
            imported = imported_tools_modules(tree) & tool_modules
            assert not imported, f"{path} imports the tool modules {sorted(imported)}"


def test_raw_remote_output_stays_inside_ssh():
    """Outside ssh.py, a host is reached through SSH.text (filtered output) or SSH.resolve (a path) only."""
    for path, tree in modules().items():
        if path != "ssh.py":
            raw = [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Attribute) and node.attr == "_run"]
            assert not raw, f"{path}:{raw}: SSH._run used outside ssh.py"
