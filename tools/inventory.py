"""Report module ownership and static dependencies without importing project code."""

import ast
from importlib.util import resolve_name
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
PURE = {"core.policy", "core.models", "core.approvals", "llm.types", "core.capabilities"}
# The policy layer may import the project's data types, never adapters or I/O.
PURE_IMPORTS = {"__future__", "dataclasses", "datetime", "enum", "typing", "math", "collections"}


def inspect_file(path, package):
    tree = ast.parse(path.read_bytes(), filename=path.name)
    imports = set()
    refs = set()
    flags = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imports.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            name = "." * node.level + (node.module or "")
            if node.level:
                name = resolve_name(name, package)
            imports.add(name)
            refs.update(name + "." + x.name for x in node.names)
        elif isinstance(node, ast.Call):
            if isinstance(node.func, (ast.Name, ast.Attribute)):
                name = ast.unparse(node.func)
                if name.endswith(("read_text", "write_text", "open", "read_bytes", "write_bytes", "unlink")):
                    flags.add("files")
                if name.startswith(("socket.", "httpx.", "urllib.request.")):
                    flags.add("network")
                if name.startswith(("os.getenv", "os.environ")):
                    flags.add("environment")
                if name.startswith("subprocess."):
                    flags.add("process")
    definitions = [node for node in tree.body if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))]
    roots = {name.split(".")[0] for name in imports}
    branches = (ast.If, ast.While, ast.For, ast.AsyncFor, ast.IfExp, ast.ExceptHandler, ast.BoolOp)
    return {
        "lines": tree.body[-1].end_lineno if tree.body else 0,
        "max_function_lines": max((node.end_lineno - node.lineno + 1 for node in ast.walk(tree)
                                   if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))), default=0),
        "max_function_branches": max((sum(isinstance(child, branches) for child in ast.walk(node))
                                      for node in ast.walk(tree)
                                      if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))), default=0),
        "branch_nodes": sum(isinstance(node, branches) for node in ast.walk(tree)),
        "path": str(path.relative_to(ROOT)),
        "summary": (ast.get_docstring(tree) or "").split("\n")[0][:140],
        "api": [node.name for node in definitions if not node.name.startswith("_")],
        "imports": sorted(imports),
        "external": sorted(roots - sys.stdlib_module_names - {"", "bounty_hunter", "scripts"}),
        "io_indicators": sorted(flags),
        "test_definitions": sum(isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                                and n.name.startswith("test_") for n in ast.walk(tree)),
    }, imports | refs


def inventory():
    entries = {}
    references = {}
    for folder, kind in (("src/bounty_hunter", "package"), ("tests", "test"), ("scripts", "legacy"),
                         ("tools", "development"), ("sandbox_backend", "compatibility"),
                         ("adapters", "adapter"), ("ops", "integration"), ("experiments", "experiment"),
                         (".", "legacy")):
        for path in sorted((ROOT / folder).glob("*.py" if folder == "." else "**/*.py")):
            if path.is_symlink() or ROOT not in path.resolve().parents:
                continue
            rel = path.relative_to(ROOT / "src" if kind == "package" else ROOT).with_suffix("")
            name = ".".join(rel.parts).removesuffix(".__init__")
            package = name if path.stem == "__init__" else name.rpartition(".")[0]
            row, references[name] = inspect_file(path, package)
            entries[name] = dict(row, kind=kind)
    for name, refs in references.items():
        refs.update("scripts." + dep for dep in list(refs) if "scripts." + dep in entries)
    for name, row in entries.items():
        row["tests_importing"] = sorted(t for t, refs in references.items()
                                        if entries[t]["kind"] == "test" and name in refs)
        internal = (references[name] & entries.keys()) - {name}
        # Resolve 'from package import module' to the child, not an artificial parent cycle.
        row["internal"] = sorted(dep for dep in internal
                                 if not any(other.startswith(dep + ".") for other in internal))
        row["external"] = [r for r in row["external"] if r not in entries and "scripts." + r not in entries]
    return entries


def cycles(entries):
    """Static back edges, including function-local imports. Review them as potential cycles."""
    active = []
    visited = set()

    def walk(name):
        if name in active:
            yield active[active.index(name):] + [name]
        elif name not in visited:
            visited.add(name)
            active.append(name)
            for dep in entries[name]["internal"]:
                yield from walk(dep)
            active.pop()

    for name in entries:
        yield from walk(name)


MAINTENANCE_MODULES = {
    "bounty_hunter", "bounty_hunter.maintenance", "bounty_hunter.terminal",
    "bounty_hunter.dashboard", "bounty_hunter.dashboard_view",
    *("bounty_hunter.core." + key for key in (
        "diagnostics", "policy", "config", "settings", "config_io", "history", "desktop_history", "spend",
        "statements", "routines", "capabilities",
        "schema", "recovery", "provenance", "plans", "reports", "checkpoint_chain", "checkpoints", "credentials",
    )),
    # Pricing helpers are pure/offline for the spend summary path; network model
    # discovery lives behind explicit calls and is never invoked by maintenance.
    "bounty_hunter.llm.pricing",
}


def maintenance_violations(entries):
    pending = ["bounty_hunter.maintenance"]
    seen = set()
    while pending:
        name = pending.pop()
        if name in seen:
            continue
        seen.add(name)
        if name not in MAINTENANCE_MODULES or name not in entries:
            yield f"unreviewed maintenance dependency {name}"
            continue
        node = entries[name]
        pending.extend(node["internal"])
        allowed = (
            {"yaml"}
            if name in ("bounty_hunter.core.config_io", "bounty_hunter.llm.pricing")
            else set()
        )
        if set(node["external"]) - allowed:
            yield f"{name} adds an external dependency"
        if name.endswith(".config_io"):
            lines, branches = 80, 30
        elif name == "bounty_hunter.llm.pricing":
            lines, branches = 100, 35
        else:
            lines, branches = 50, 25
        if node["max_function_lines"] > lines or node["max_function_branches"] > branches:
            yield f"{name} exceeds the maintenance complexity budget"


def violations(entries):
    yield from maintenance_violations(entries)
    for module in sorted(PURE):
        key = "bounty_hunter." + module
        if key not in entries:
            yield f"missing {key}"
            continue
        for name in entries[key]["imports"]:
            if name.split(".")[0] not in PURE_IMPORTS and name not in {"bounty_hunter.core.models", "bounty_hunter.core.policy"}:
                yield f"{key} imports {name}"


if __name__ == "__main__":
    modules = inventory()
    print(json.dumps({"modules": modules, "cycles": list(cycles(modules)), "boundary_violations": list(violations(modules))}, indent=2))
