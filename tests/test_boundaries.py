"""Import, capability and configuration contracts independent of any provider."""

import json
from pathlib import Path
import subprocess
import sys

import pytest

from bounty_hunter.core.capabilities import ProviderCapabilities, capability_counts
from bounty_hunter.core.config import load_workspace_config, validate_configs
from tools.inventory import cycles, inventory, violations


def test_inventory_boundaries():
    modules = inventory()
    assert not list(violations(modules))
    assert not list(cycles(modules))
    assert "tests.test_approval_policy" in modules["bounty_hunter.core.approvals"]["tests_importing"]
    module = modules["bounty_hunter.maintenance"]
    module["internal"].append("bounty_hunter.harnesses.hermes")
    assert any("unreviewed maintenance dependency" in item for item in violations(modules))
    module["internal"].pop()
    module["max_function_branches"] += 100
    assert any("complexity budget" in item for item in violations(modules))
    module["max_function_branches"] -= 100
    modules["bounty_hunter.core.models"]["imports"].append("sqlite3")
    assert list(violations(modules)) == ["bounty_hunter.core.models imports sqlite3"]


def test_contract_imports_are_independent(tmp_path):
    root = Path(__file__).resolve().parents[1]
    code = """
import sys
sys.path.insert(0,sys.argv[1])
from bounty_hunter.core import ApprovalRecord
from bounty_hunter.llm import ProviderConfig
from bounty_hunter.core.approvals import permits_consumption
from bounty_hunter.core.capabilities import ProviderCapabilities
assert not {'sqlite3', 'urllib.request', 'httpx', 'yaml', 'bounty_hunter.llm.providers',
            'bounty_hunter.core.notifications', 'bounty_hunter.cli'} & sys.modules.keys()
"""
    subprocess.run([sys.executable, "-I", "-S", "-c", code, str(root / "src")], cwd=tmp_path, check=True)


def test_provider_example_requires_opt_in(tmp_path):
    (tmp_path / "config").mkdir()
    (tmp_path / "config/routing.example.yaml").write_text("providers:\n  example:\n    local: true\n")
    assert not load_workspace_config(tmp_path, repo_root=tmp_path).routing
    examples = load_workspace_config(tmp_path, repo_root=tmp_path, allow_example_fallback=True)
    assert examples.routing["providers"]["example"]["local"] is True
    assert ProviderCapabilities.parse({}).cancellation is None


@pytest.mark.parametrize("declaration", [
    {"version": True}, {"version": 2}, {"usage_reporting": 1}, {"streaming": "false"},
    {"context_limit": -1}, {"unknown": False}, {"data_residency": "local"}, {"authentication": "raw"},
])
def test_invalid_declaration_rejected(declaration):
    with pytest.raises(ValueError):
        ProviderCapabilities.parse({"local": False, "capabilities": declaration})


def test_aggregate_only():
    declarations = {"providers": {"private": {"local": True, "capabilities": {"usage_reporting": True}},
                                   "example": {"local": False}, "third": {}}}
    assert capability_counts(declarations) == {
        "local": 1, "remote": 1, "unspecified": 1, "usage_reporting": 1, "declared": 3,
    }


@pytest.mark.parametrize("age", ["NaN", "Infinity", 25, True, 0, -1])
def test_no_nonfinite_or_invalid_time_ceiling(tmp_path, age):
    (tmp_path / "config").mkdir()
    (tmp_path / "config/pipeline.json").write_text(json.dumps({"pipeline": {"max_approval_age_hours": age}}))
    assert any(item.level == "fail" for item in validate_configs(tmp_path))


@pytest.mark.parametrize("body", [
    {"jobs": []}, {"jobs": {"test": 0}}, {"jobs": {"test": {"prompt_files": "private"}}},
    {"pipeline": {"max_scope_age_hours": 10 ** 400}},
])
def test_malformed_jobs_and_unrepresentable_limits_fail(tmp_path, body):
    (tmp_path / "config").mkdir()
    (tmp_path / "config/pipeline.json").write_text(json.dumps(body))
    diagnostics = validate_configs(tmp_path)
    assert any(d.file == "pipeline" and d.level == "fail" for d in diagnostics)
    assert "private" not in str(diagnostics)


def test_maintenance_validates_provider_once(tmp_path, monkeypatch):
    from bounty_hunter.maintenance import status

    calls = []
    parse = ProviderCapabilities.parse

    def track(cfg):
        calls.append(1)
        return parse(cfg)

    monkeypatch.setattr(ProviderCapabilities, "parse", staticmethod(track))
    config = tmp_path / "config"
    config.mkdir()
    routing = {"providers": {"private": {"local": True, "capabilities": {"usage_reporting": True}}}}
    (config / "routing.json").write_text(json.dumps(routing))
    report = status(tmp_path)
    assert report["healthy"]
    assert report["configuration"]["providers"]["usage_reporting"] == 1
    assert "private" not in json.dumps(report)
    assert len(calls) == 1


def test_validate_loaded_reports_references_in_order(tmp_path):
    from bounty_hunter.core.config import LoadedConfig, validate_loaded

    cfg = LoadedConfig(tmp_path, tmp_path, routing={
        "providers": {"local": {"local": True}},
        "roles": {"role": {"provider": "first", "candidates": [{"provider": "second"}],
                           "fallbacks": [{"provider": "third"}], "escalate_to": "missing"}},
    })
    failures = [d.message for d in validate_loaded(cfg) if d.level == "fail"]
    assert len(failures) == 4
    for error, identifier in zip(failures, ("first", "second", "third", "missing"), strict=True):
        assert identifier in error


def test_maintenance_has_no_agent_or_network_imports(tmp_path):
    root = Path(__file__).resolve().parents[1]
    code = """
import sys
sys.path.insert(0,sys.argv[1])
from pathlib import Path
from bounty_hunter.maintenance import status
assert status(Path.cwd())["healthy"]
for name in ("hermes", "bounty_hunter.harnesses", "bounty_hunter.core.store",
             "bounty_hunter.llm", "bounty_hunter.cli", "httpx", "urllib.request", "subprocess"):
    assert name not in sys.modules, name
"""
    subprocess.run([sys.executable, "-I", "-S", "-c", code, str(root / "src")], cwd=tmp_path, check=True)
