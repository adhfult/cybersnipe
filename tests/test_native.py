"""Native packaging contracts. Final GUI binaries also have a desktop self-test."""

import hashlib
from importlib.util import find_spec
import io
import json
import os
import stat
import subprocess
import sys
from zipfile import ZipFile

import pytest

from tools.build_native import TARGETS, checked, member, runtime_file
from tools.build_admin import sources
from tools.export_bundle import ROOT, release_files


def test_runtime_pins_and_corrupt_cache(tmp_path):
    pins = json.loads((ROOT / "standalone/native/runtimes.json").read_bytes())
    assert pins.keys() == set(TARGETS) | {"go"}
    for key in TARGETS:
        for item in (pins[key], pins[key]["licenses"]):
            assert item["url"].startswith("https://github.com/astral-sh/python-build-standalone/releases/download/")
            assert len(bytes.fromhex(item["sha256"])) == 32
    blob = tmp_path / "archive"
    blob.write_bytes(b"fixture")
    item = {"sha256": hashlib.sha256(blob.read_bytes()).hexdigest()}
    assert checked(tmp_path, blob.name, item, False) == blob
    blob.write_bytes(b"changed")
    with pytest.raises(ValueError, match="Invalid archive"):
        checked(tmp_path, blob.name, item, False)


@pytest.mark.parametrize("name", [
    "python/../outside", "/python/file", "python/C:/file", "python/./file", "python/a\\b", "elsewhere/file",
])
def test_runtime_path_rejection(name):
    with pytest.raises(ValueError):
        runtime_file(name)


def test_bundle_keeps_gui_and_omits_package_installers():
    assert runtime_file("python/pythonw.exe")
    assert runtime_file("python/bin/python3.13")
    assert runtime_file("python/DLLs/_tkinter.pyd")
    for name in ("python/Lib/site-packages/pip/main.py", "python/Lib/ensurepip/x", "python/python.exe"):
        assert not runtime_file(name)
    archive = io.BytesIO()
    with ZipFile(archive, "w") as bundle:
        member(bundle, "CyberSnipe.app/Contents/MacOS/CyberSnipe", b"program", 0o755)
    with ZipFile(archive) as bundle:
        entry, = bundle.infolist()
        assert entry.external_attr >> 16 == 0o100755


@pytest.mark.skipif(find_spec("tkinter") is None, reason="host has no Tk module")
def test_desktop_demo_data_boundary(tmp_path):
    files = dict(release_files(ROOT))
    for name, data in sources(files).items():
        if name.startswith("src/"):
            dest = tmp_path / name[4:]
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
    (tmp_path / "desktop.py").write_bytes(files["standalone/native/desktop.py"])
    script = """
from pathlib import Path
import json, sys
sys.path.insert(0, str(Path.cwd()))
import desktop
root = Path('private-demo').resolve()
root.mkdir()
first = desktop.measure(root)
assert first['healthy'] and first['controls']['dispatch'] == 'Disabled'
out = Path('session.json')
desktop.export(out, [first])
assert json.loads(out.read_bytes())['runs'] == [first]
assert 'private-demo' not in out.read_text()
try:
    desktop.export(out, [])
except FileExistsError:
    pass
else:
    raise AssertionError('overwrote an existing export')
(root/'config').mkdir()
(root/'config/pipeline.json').write_text('{"pipeline":{"dispatch_enabled":true}}')
try:
    desktop.measure(root)
except ValueError:
    pass
else:
    raise AssertionError('accepted a changed workspace')
from types import SimpleNamespace
from unittest.mock import Mock
app = desktop.Desktop.__new__(desktop.Desktop)
app.workspace = root
app.view = "cases"
app.cases = SimpleNamespace(unsaved={'draft'})
app.runs = []
app.draw = Mock()
server = app.server = Mock()
app.refresh()
server.shutdown.assert_not_called()
app.view = "health"
app.refresh()
server.shutdown.assert_called_once()
server.server_close.assert_called_once()
assert app.health_failed and app.view == "cases" and app.cases.unsaved == {'draft'}
app.draw.assert_called_once()
"""
    subprocess.run([sys.executable, "-I", "-S", "-B", "-c", script], cwd=tmp_path, check=True)


@pytest.fixture
def casebook(tmp_path):
    from standalone.native.casebook import Casebook
    from bounty_hunter.local_cases import SAMPLES
    book = Casebook(tmp_path / "session")
    try:
        for sample in SAMPLES:
            book.save(sample)
        yield book
    finally:
        book.db.close()


def test_pending_comparison_preserves_completed_reviews(casebook):
    book = casebook
    retention, backup, access = book.ids
    assert book.run_pending() == ["In review", "Needs evidence", "Matched"]
    assert book.evidence(retention)[0] == "You expected “30” for “retention_days” and recorded “45”."
    assert book.evidence(backup)[1] == "You expected “verified” for “restore”. No value was recorded."
    assert "finding" not in book.db.get_case(access).metadata
    for key in (backup, access):
        with pytest.raises(ValueError):
            book.review(key, True, "Cannot bypass evidence.")
    with pytest.raises(ValueError):
        book.review(retention, True, "   ")
    book.review(retention, True, "Checked sample records.")
    assert book.run_pending() == []
    assert "Checked sample records." in book.report(retention)
    assert book.db.get_case(retention).metadata["review"]["independent"] is False
    with pytest.raises(ValueError):
        book.run(retention)


def test_case_descriptions_keep_actual_values_distinct_from_missing_fields(casebook):
    key = casebook.save(dict(title="Example", scope="Sample", expected="Alerts = On\nlabel = a = b",
                             observed="alerts = Off\nlabel = a = b\nother = 0", impact="Example only"))
    assert casebook.evidence(key) == []
    assert casebook.run(key) == "In review"
    lines = casebook.evidence(key)
    assert lines == [
        "You expected “On” for “alerts” and recorded “Off”.",
        "Both values for “label” are “a = b”.",
        "You recorded “0” for “other” without an expected value.",
    ]
    casebook.review(key, True, "Checked the supplied example.")
    assert all(line in casebook.report(key) for line in lines)


def test_edited_and_reopened_cases_require_fresh_review(casebook, tmp_path):
    from bounty_hunter.local_cases import SAMPLES, private_write, read_case
    book = casebook
    key = book.ids[0]
    assert book.run(key) == "In review"
    book.review(key, False, "Please clarify the impact.")
    with pytest.raises(ValueError):
        book.report(key)
    book.save(dict(SAMPLES[0], impact=""), case_id=key)
    assert book.db.get_case(key).metadata["notes"] == "Please clarify the impact."
    assert book.run(key) == "Needs impact"
    book.save(SAMPLES[0], case_id=key)
    assert book.run(key) == "In review"
    book.review(key, True, "Updated.")
    path = tmp_path / "snapshot.json"
    private_write(path, book.snapshot(key))
    with pytest.raises(FileExistsError):
        private_write(path, "replaced")
    fields, notes = read_case(path)
    assert (fields, notes) == (SAMPLES[0], "Updated.")
    other = book.save(fields, notes=notes)
    assert key != other
    book.save(dict(fields, observed=fields["expected"]), case_id=key)
    for item in (key, other):
        assert book.evidence(item) == []
        assert set(book.db.get_case(item).metadata) == {"fields", "notes", "tags", "history"}
        with pytest.raises(ValueError):
            book.report(item)
    assert book.run_pending() == ["Matched", "Needs evidence", "Matched", "In review"]


def test_case_import_rejects_untrusted_state_and_invalid_controls(casebook, tmp_path):
    from bounty_hunter.local_cases import read_case
    path = tmp_path / "case.json"
    raw = casebook.snapshot(casebook.ids[0])
    item = json.loads(raw)
    for bad in (raw.replace('"notes":', '"notes":"old","notes":'),
                json.dumps(dict(item, review={"verdict": "pass"})),
                json.dumps(dict(item, case=dict(item["case"], observed="a = 1\nA = 2"))),
                json.dumps(dict(item, case=dict(item["case"], title="one\ntwo"))),
                json.dumps(dict(item, case=dict(item["case"], expected=""))),
                " " * (128 * 1024) + raw):
        path.write_text(bad, encoding="utf-8")
        with pytest.raises(ValueError):
            read_case(path)


def test_case_and_checklist_update_is_atomic(casebook, monkeypatch):
    key = casebook.ids[0]

    def fail(*args):
        raise OSError("write interrupted")

    monkeypatch.setattr(casebook.db, "save_checklist", fail)
    with pytest.raises(OSError):
        casebook.run(key)
    assert casebook.db.get_case(key).status == "Ready"
    assert "finding" not in casebook.db.get_case(key).metadata
    assert casebook.evidence(key) == []


def test_packaged_case_layer_works_in_isolation(tmp_path):
    from tools.build_native import case_sources
    bundle = case_sources(dict(release_files(ROOT)))
    for name, data in bundle.items():
        dest = tmp_path / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
    script = """
import sys
from pathlib import Path
from importlib.util import find_spec
sys.path.insert(0, str(Path.cwd()))
from casebook import Casebook
from bounty_hunter.local_cases import SAMPLES
assert find_spec("bounty_hunter.cli") is None
assert find_spec("bounty_hunter.adapters") is None
book = Casebook(Path("private").resolve())
key = book.save(SAMPLES[0])
assert book.db.get_case(key).synthetic
assert book.run(key) == "In review"
book.review(key, True, "Sample decision")
assert "Sample decision" in book.report(key)
book.db.close()
"""
    subprocess.run([sys.executable, "-I", "-S", "-B", "-c", script], cwd=tmp_path, check=True)


def _workspace_ui():
    from standalone.native import workspace_ui
    return workspace_ui


def _autonomy_view():
    from standalone.native import autonomy_view
    return autonomy_view


def test_workspace_ui_init_copies_examples_and_never_overwrites(tmp_path):
    workspace_ui = _workspace_ui()
    ws = tmp_path / "workspace"
    first = workspace_ui.initialize_workspace(ws)
    assert first["ok"] is True
    for rel in ("config/routing.yaml", "config/pipeline.yaml", "config/platforms.yaml",
                "config/harnesses.yaml", "config/sandboxes.yaml", ".env.example"):
        assert (ws / rel).is_file(), rel
    assert (ws / "prompts").is_dir()
    assert stat.S_IMODE(os.stat(ws / ".env.example").st_mode) == 0o600
    marker = "# keep this existing configuration\n"
    routing = ws / "config/routing.yaml"
    original = routing.read_text(encoding="utf-8")
    routing.write_text(marker + original, encoding="utf-8")
    second = workspace_ui.initialize_workspace(ws)
    assert second["ok"] is True
    assert "config/routing.yaml" in second["skipped"]
    assert routing.read_text(encoding="utf-8").startswith(marker)
    link = tmp_path / "linked-workspace"
    link.symlink_to(ws, target_is_directory=True)
    refused = workspace_ui.initialize_workspace(link)
    assert refused["ok"] is False
    assert "error" in refused
    # Config symlinks are refused on read and write, and the target is untouched.
    outside = tmp_path / "outside.yaml"
    outside.write_text("providers: {}\nroles: {}\n", encoding="utf-8")
    routing.unlink()
    routing.symlink_to(outside)
    with pytest.raises(ValueError):
        workspace_ui.read_routing(ws)
    with pytest.raises(ValueError):
        workspace_ui.write_routing(ws, {"providers": {}, "roles": {}})
    assert outside.read_text(encoding="utf-8") == "providers: {}\nroles: {}\n"


def test_cli_imports_without_posix_resource_module(tmp_path):
    script = """
import builtins
import sys
from pathlib import Path
root = Path(sys.argv[1])
sys.path[:0] = [str(root / "vendor"), str(root / "src")]
real_import = builtins.__import__
def blocked(name, *args, **kwargs):
    if name == "resource":
        raise ModuleNotFoundError("No module named 'resource'", name="resource")
    return real_import(name, *args, **kwargs)
builtins.__import__ = blocked
import bounty_hunter.browser.engine as engine
assert engine.resource is None
import bounty_hunter.cli
"""
    subprocess.run([sys.executable, "-I", "-S", "-B", "-c", script, str(ROOT)],
                   cwd=tmp_path, check=True)


def test_workspace_ui_env_secret_mode_and_not_in_yaml(tmp_path, monkeypatch):
    workspace_ui = _workspace_ui()
    for env_name in (
        "DEEPSEEK_API_KEY",
        "OPENROUTER_API_KEY",
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
    ):
        monkeypatch.delenv(env_name, raising=False)
    ws = tmp_path / "workspace"
    assert workspace_ui.initialize_workspace(ws)["ok"] is True
    state = workspace_ui.build_provider_editor_state(ws)
    providers = {item["name"]: item for item in state["providers"]}
    assert "local_llama_server" not in providers
    assert providers["deepseek"]["configured"] is False
    assert providers["deepseek"]["referenced"] is True
    assert providers["openrouter"]["configured"] is False
    assert providers["openrouter"]["referenced"] is True
    assert "DEEPSEEK_API_KEY" in state["missing_env"]
    assert "OPENROUTER_API_KEY" in state["missing_env"]
    secret_value = "unit-test-value"
    updated = workspace_ui.save_provider_settings(
        ws,
        {"deepseek": {"base_url": "https://api.deepseek.com/v1", "api_key_env": "DEEPSEEK_API_KEY"}},
        {"planner": {"provider": "deepseek", "model": "deepseek-reasoner"}},
        {"DEEPSEEK_API_KEY": secret_value},
    )
    env = workspace_ui.read_env_keys(ws)
    assert env["DEEPSEEK_API_KEY"] == secret_value
    assert stat.S_IMODE(os.stat(ws / ".env").st_mode) == 0o600
    routing_text = (ws / "config/routing.yaml").read_text(encoding="utf-8")
    assert secret_value not in routing_text
    assert "api_key_env: DEEPSEEK_API_KEY" in routing_text
    assert secret_value not in json.dumps(updated)
    updated_providers = {item["name"]: item for item in updated["providers"]}
    assert updated_providers["deepseek"]["configured"] is True
    assert updated_providers["deepseek"]["referenced"] is True
    # Update in place while preserving comments and unrelated keys.
    env_path = ws / ".env"
    with env_path.open("a", encoding="utf-8") as stream:
        stream.write("# keep this comment\nOTHER_SETTING=keep\n")
    workspace_ui.set_env_value(ws, "DEEPSEEK_API_KEY", "updated-value")
    text = env_path.read_text(encoding="utf-8")
    assert "# keep this comment" in text
    assert "OTHER_SETTING=keep" in text
    assert workspace_ui.read_env_keys(ws)["DEEPSEEK_API_KEY"] == "updated-value"
    assert stat.S_IMODE(os.stat(env_path).st_mode) == 0o600
    with pytest.raises(ValueError):
        workspace_ui.set_env_value(ws, "bad name", "x")
    with pytest.raises(ValueError):
        workspace_ui.set_env_value(ws, "GOOD_NAME", "line1\nline2")
    with pytest.raises(ValueError):
        workspace_ui.set_env_value(ws, "GOOD_NAME", "bad\x00value")
    other = tmp_path / "other-env"
    other.write_text("KEEP=1\n", encoding="utf-8")
    env_path.unlink()
    env_path.symlink_to(other)
    with pytest.raises(ValueError):
        workspace_ui.set_env_value(ws, "GOOD_NAME", "x")
    with pytest.raises(ValueError):
        workspace_ui.read_env_keys(ws)
    assert other.read_text(encoding="utf-8") == "KEEP=1\n"


def test_workspace_ui_saves_new_provider_presets_with_secrets_only_in_env(tmp_path, monkeypatch):
    workspace_ui = _workspace_ui()
    ws = tmp_path / "workspace"
    assert workspace_ui.initialize_workspace(ws)["ok"] is True
    presets = {preset["id"]: preset for preset in workspace_ui.provider_presets()}
    selected = ("openai", "opencode", "opencode_go", "routerplus", "openai_compat")
    secrets = {
        "OPENAI_API_KEY": "fake-oa",
        "OPENCODE_API_KEY": "fake-oc",
        "ROUTERPLUS_API_KEY": "fake-rp",
        "OPENAI_COMPAT_API_KEY": "fake-compat",
    }
    for env_name in secrets:
        monkeypatch.delenv(env_name, raising=False)
    custom_base_url = "https://custom.example.test/v1"
    providers_patch = {}
    expected = {}
    for preset_id in selected:
        preset = presets[preset_id]
        base_url = custom_base_url if preset_id == "openai_compat" else preset["base_url"]
        patch = {
            "type": preset["type"],
            "base_url": base_url,
            "family": preset["family"],
            "api_key_env": preset["api_key_env"],
            "local": preset["local"],
        }
        providers_patch[preset["name"]] = patch
        expected[preset["name"]] = {**patch, "api_key_env": preset["api_key_env"]}

    state = workspace_ui.save_provider_settings(ws, providers_patch, {}, secrets)

    env_path = ws / ".env"
    assert env_path.is_file()
    assert stat.S_IMODE(os.stat(env_path).st_mode) == 0o600
    stored = workspace_ui.read_env_keys(ws)
    for env_name, secret_value in secrets.items():
        assert stored[env_name] == secret_value
    # Secret values never appear in YAML, UI state, or any other workspace file.
    routing = workspace_ui.read_routing(ws)
    routing_text = (ws / "config" / "routing.yaml").read_text(encoding="utf-8")
    state_json = json.dumps(state)
    for secret_value in secrets.values():
        assert secret_value not in routing_text
        assert secret_value not in state_json
        for path in ws.rglob("*"):
            if path.is_file() and path != env_path:
                assert secret_value.encode("utf-8") not in path.read_bytes(), path
    state_providers = {item["name"]: item for item in state["providers"]}
    for name, expected_entry in expected.items():
        saved = routing["providers"][name]
        assert saved["type"] == "openai_compat"
        assert saved["base_url"] == expected_entry["base_url"]
        assert saved["api_key_env"] == expected_entry["api_key_env"]
        assert saved["family"] == expected_entry["family"]
        assert saved["local"] is False
        assert f"base_url: {expected_entry['base_url']}" in routing_text
        assert f"api_key_env: {expected_entry['api_key_env']}" in routing_text
        assert state_providers[name]["configured"] is True
        assert state_providers[name]["base_url"] == expected_entry["base_url"]
        assert state_providers[name]["api_key_env"] == expected_entry["api_key_env"]


def test_workspace_ui_provider_and_role_save_preserves_sections(tmp_path):
    workspace_ui = _workspace_ui()
    ws = tmp_path / "workspace"
    assert workspace_ui.initialize_workspace(ws)["ok"] is True
    before = workspace_ui.read_routing(ws)
    state = workspace_ui.save_provider_settings(
        ws,
        {"custom_provider": {"type": "openai_compat", "base_url": "https://example.test/v1",
                             "family": "custom", "api_key_env": "CUSTOM_API_KEY", "local": False}},
        {"second_opinion": {"provider": "deepseek", "model": "deepseek-reasoner"},
         "planner": {"provider": "deepseek", "model": "deepseek-reasoner"}},
        {},
    )
    after = workspace_ui.read_routing(ws)
    assert after["circuit_breaker"] == before["circuit_breaker"]
    assert after["cost_caps"] == before["cost_caps"]
    assert after["roles"]["second_opinion"]["candidates"] == before["roles"]["second_opinion"]["candidates"]
    assert after["roles"]["second_opinion"]["provider"] == "deepseek"
    assert after["roles"]["second_opinion"]["model"] == "deepseek-reasoner"
    assert after["roles"]["planner"]["provider"] == "deepseek"
    assert after["providers"]["custom_provider"]["base_url"] == "https://example.test/v1"
    assert "deepseek" in after["providers"]
    assert "openrouter" in after["providers"]
    assert "local_llama_server" not in after["providers"]
    assert any(item["name"] == "custom_provider" for item in state["providers"])
    assert {preset["id"] for preset in workspace_ui.provider_presets()} >= {
        "openai",
        "opencode",
        "opencode_go",
        "routerplus",
        "openai_compat",
    }
    # Blank provider/model for second_opinion leaves the candidate structure intact.
    workspace_ui.save_provider_settings(ws, {}, {"second_opinion": {"provider": "", "model": ""}}, {})
    again = workspace_ui.read_routing(ws)
    assert again["roles"]["second_opinion"]["candidates"] == before["roles"]["second_opinion"]["candidates"]
    with pytest.raises(ValueError):
        workspace_ui.save_provider_settings(ws, {"bad": {"api_key": "value"}}, {}, {})
    with pytest.raises(ValueError):
        workspace_ui.write_routing(ws, {"providers": {"bad": {"api_key": "value"}}, "roles": {}})


def test_workspace_ui_provider_editor_referenced_flags_and_missing_env(tmp_path, monkeypatch):
    workspace_ui = _workspace_ui()
    for env_name in (
        "DEEPSEEK_API_KEY",
        "OPENROUTER_API_KEY",
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
        "UNUSED_CLOUD_API_KEY",
    ):
        monkeypatch.delenv(env_name, raising=False)
    ws = tmp_path / "workspace"
    assert workspace_ui.initialize_workspace(ws)["ok"] is True
    workspace_ui.set_env_value(ws, "OPENROUTER_API_KEY", "fake-openrouter")
    workspace_ui.set_env_value(ws, "ANTHROPIC_API_KEY", "fake-anthropic")
    workspace_ui.set_env_value(ws, "GEMINI_API_KEY", "fake-gemini")
    workspace_ui.save_provider_settings(
        ws,
        {
            "unused_cloud": {
                "type": "openai_compat",
                "base_url": "https://unused.example.test/v1",
                "family": "custom",
                "api_key_env": "UNUSED_CLOUD_API_KEY",
                "local": False,
            },
            "local_llama_server": {
                "type": "openai_compat",
                "base_url": "http://127.0.0.1:8080/v1",
                "family": "llama_cpp",
                "api_key_env": "",
                "local": True,
            },
        },
        {},
        {},
    )

    state = workspace_ui.build_provider_editor_state(ws)
    providers = {item["name"]: item for item in state["providers"]}
    assert providers["deepseek"]["referenced"] is True
    assert providers["deepseek"]["configured"] is False
    assert providers["openrouter"]["referenced"] is True
    assert providers["openrouter"]["configured"] is True
    assert providers["unused_cloud"]["referenced"] is False
    assert providers["unused_cloud"]["configured"] is False
    assert providers["local_llama_server"]["referenced"] is False
    assert providers["local_llama_server"]["local"] is True
    assert providers["local_llama_server"]["configured"] is True
    # Missing keys only matter for providers actually referenced by roles.
    assert "DEEPSEEK_API_KEY" in state["missing_env"]
    assert "UNUSED_CLOUD_API_KEY" not in state["missing_env"]


def test_workspace_ui_fallback_status_ignores_unreferenced_missing_key_providers(tmp_path, monkeypatch):
    workspace_ui = _workspace_ui()
    ws = tmp_path / "workspace"
    assert workspace_ui.initialize_workspace(ws)["ok"] is True
    from bounty_hunter.core import diagnostics

    monkeypatch.setattr(
        diagnostics,
        "status",
        lambda root, include_controls=False: {
            "healthy": True,
            "configuration": {"failures": 0, "warnings": 0, "controls": {}, "dispatch": {}},
        },
    )
    editor_state = {
        "providers": [
            {
                "name": "deepseek",
                "local": False,
                "configured": True,
                "referenced": True,
                "api_key_env": "DEEPSEEK_API_KEY",
            },
            {
                "name": "unused_cloud",
                "local": False,
                "configured": False,
                "referenced": False,
                "api_key_env": "UNUSED_CLOUD_API_KEY",
            },
        ],
        "roles": {"scout": {"provider": "deepseek", "model": "deepseek-chat"}},
        "missing_env": [],
        "failures": 0,
    }
    monkeypatch.setattr(workspace_ui, "build_provider_editor_state", lambda root: editor_state)
    fallback = workspace_ui._fallback_status(ws)
    assert fallback["ready"] is True
    assert fallback["missing_env"] == []

    # Providers without an explicit referenced flag default to referenced.
    referenced_default_state = {
        "providers": [
            {
                "name": "deepseek",
                "local": False,
                "configured": False,
                "api_key_env": "DEEPSEEK_API_KEY",
            }
        ],
        "roles": {"scout": {"provider": "deepseek", "model": "deepseek-chat"}},
        "missing_env": ["DEEPSEEK_API_KEY"],
        "failures": 0,
    }
    monkeypatch.setattr(
        workspace_ui, "build_provider_editor_state", lambda root: referenced_default_state
    )
    fallback_missing = workspace_ui._fallback_status(ws)
    assert fallback_missing["ready"] is False


def test_autonomy_readiness_ignores_unreferenced_missing_keys(tmp_path):
    autonomy_view = _autonomy_view()
    base_status = {
        "initialized": True,
        "ready": False,
        "config": {"failures": 0, "warnings": 0},
        "providers": [
            {
                "name": "deepseek",
                "local": False,
                "configured": True,
                "referenced": True,
                "api_key_env": "DEEPSEEK_API_KEY",
            },
            {
                "name": "unused_cloud",
                "local": False,
                "configured": False,
                "referenced": False,
                "api_key_env": "UNUSED_CLOUD_API_KEY",
            },
        ],
        "roles": {"scout": {"provider": "deepseek", "model": "deepseek-chat"}},
        "missing_env": [],
    }
    result = autonomy_view.readiness(base_status)
    assert result["ready"] is False
    assert not any("Configure API keys" in blocker for blocker in result["blockers"])
    assert "UNUSED_CLOUD_API_KEY" not in json.dumps(result)

    missing_referenced = {
        **base_status,
        "providers": [
            {
                "name": "deepseek",
                "local": False,
                "configured": False,
                "referenced": True,
                "api_key_env": "DEEPSEEK_API_KEY",
            },
            {
                "name": "unused_cloud",
                "local": False,
                "configured": False,
                "referenced": False,
                "api_key_env": "UNUSED_CLOUD_API_KEY",
            },
        ],
    }
    result_missing = autonomy_view.readiness(missing_referenced)
    assert result_missing["ready"] is False
    assert any("DEEPSEEK_API_KEY" in blocker for blocker in result_missing["blockers"])
    assert "UNUSED_CLOUD_API_KEY" not in json.dumps(result_missing)


def test_workspace_ui_rules_safe_defaults_and_dispatch_marker(tmp_path):
    workspace_ui = _workspace_ui()
    ws = tmp_path / "workspace"
    assert workspace_ui.initialize_workspace(ws)["ok"] is True
    pipeline = workspace_ui.read_pipeline(ws)
    assert pipeline["pipeline"]["dispatch_enabled"] is False
    assert pipeline["pipeline"]["cron_paused"] is True
    assert pipeline["pipeline"]["allow_active_testing_default"] is False
    original_platforms = workspace_ui.read_platforms(ws)
    result = workspace_ui.save_rules(
        ws,
        dispatch_enabled=True,
        cron_paused=False,
        max_scope_age_hours=12,
        max_concurrent_workers=2,
        discovery_lanes={"js_mining": True, "ast_sweep": False},
        max_leads_per_cycle=3,
        enabled_platforms=["hackerone", "bugcrowd"],
    )
    assert result["dispatch_enabled"] is True
    saved = workspace_ui.read_pipeline(ws)
    assert saved["pipeline"]["dispatch_enabled"] is True
    assert saved["pipeline"]["cron_paused"] is False
    assert saved["pipeline"]["allow_active_testing_default"] is False
    assert saved["pipeline"]["max_scope_age_hours"] == 12
    assert saved["concurrency"]["max_concurrent_workers"] == 2
    assert saved["concurrency"]["max_chromium_concurrent"] == 1
    assert saved["discovery"]["max_leads_per_cycle"] == 3
    assert saved["discovery"]["lanes"]["js_mining"] is True
    assert saved["discovery"]["lanes"]["ast_sweep"] is False
    for section in ("jobs", "notifications", "budget_tiers", "watchdog", "storage"):
        assert section in saved, section
    marker = ws / "state/scout_dispatch.enabled"
    assert marker.read_text(encoding="utf-8").strip() == "enabled"
    assert stat.S_IMODE(os.stat(marker).st_mode) == 0o600
    platforms = workspace_ui.read_platforms(ws)
    assert platforms["payability"] == original_platforms["payability"]
    assert platforms["mirrors"] == original_platforms["mirrors"]
    assert platforms["platforms"]["hackerone"]["enabled"] is True
    assert platforms["platforms"]["bugcrowd"]["enabled"] is True
    assert platforms["platforms"]["intigriti"]["enabled"] is False
    assert platforms["platforms"]["hackerone"]["api_token_env"] == "H1_API_TOKEN"
    workspace_ui.save_rules(ws, dispatch_enabled=False)
    assert workspace_ui.read_pipeline(ws)["pipeline"]["dispatch_enabled"] is False
    assert not marker.exists()
    with pytest.raises(ValueError):
        workspace_ui.write_pipeline(ws, {"pipeline": {"dispatch_enabled": True}})
    with pytest.raises(ValueError):
        workspace_ui.save_rules(ws, max_scope_age_hours=48)


def test_workspace_ui_preference_persistence(tmp_path, monkeypatch):
    workspace_ui = _workspace_ui()
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("BOUNTY_WORKSPACE", raising=False)
    assert workspace_ui.default_workspace() == (home / "bounty-workspace").resolve()
    custom = tmp_path / "custom"
    monkeypatch.setenv("BOUNTY_WORKSPACE", str(custom))
    assert workspace_ui.default_workspace() == custom.resolve()
    assert workspace_ui.load_workspace_preference() is None
    ws = tmp_path / "chosen"
    ws.mkdir()
    workspace_ui.save_workspace_preference(ws)
    pref_dir = home / ".cybersnipe"
    pref = pref_dir / "workspace.json"
    assert stat.S_IMODE(os.stat(pref_dir).st_mode) == 0o700
    assert stat.S_IMODE(os.stat(pref).st_mode) == 0o600
    assert workspace_ui.load_workspace_preference() == ws.resolve()
    pref.write_text("{not json", encoding="utf-8")
    os.chmod(pref, 0o600)
    assert workspace_ui.load_workspace_preference() is None
    target = tmp_path / "target.json"
    target.write_text(json.dumps({"workspace": str(ws)}), encoding="utf-8")
    os.chmod(target, 0o600)
    pref.unlink()
    pref.symlink_to(target)
    assert workspace_ui.load_workspace_preference() is None
    with pytest.raises(ValueError):
        workspace_ui.save_workspace_preference(ws)


def test_workspace_ui_status_safe_fallback_and_no_secret_leak(tmp_path, monkeypatch):
    workspace_ui = _workspace_ui()
    missing = workspace_ui.workspace_status(tmp_path / "missing")
    assert isinstance(missing, dict)
    assert missing.get("ready") is False
    assert "error" in missing
    ws = tmp_path / "workspace"
    assert workspace_ui.initialize_workspace(ws)["ok"] is True
    secret_value = "status-hidden-value"
    workspace_ui.set_env_value(ws, "DEEPSEEK_API_KEY", secret_value)
    monkeypatch.setitem(sys.modules, "bounty_hunter.campaign", None)
    fallback = workspace_ui.workspace_status(ws)
    assert fallback["fallback"] is True
    assert "error" not in fallback
    assert secret_value not in json.dumps(fallback, default=str)
    assert "config" in fallback and "controls" in fallback


def test_setup_guide_is_short_and_covers_workspace_privacy(tmp_path):
    stub = tmp_path / "workspace_care"
    (stub / "core").mkdir(parents=True)
    (stub / "__init__.py").write_text('__version__ = "0.0.1"\n', encoding="utf-8")
    (stub / "core/__init__.py").write_text("", encoding="utf-8")
    (stub / "core/diagnostics.py").write_text("", encoding="utf-8")
    (stub / "core/history.py").write_text("", encoding="utf-8")
    (tmp_path / "desktop.py").write_bytes((ROOT / "standalone/native/desktop.py").read_bytes())
    script = """
from pathlib import Path
import sys
sys.path.insert(0, str(Path.cwd()))
import desktop
guide = desktop.guide_text()
assert [tab for tab, _, _ in desktop.GUIDE] == ["Basics", "Privacy", "Tools"]
assert all(1 <= len(sections) <= 3 for _, _, sections in desktop.GUIDE)
assert len(guide.split()) <= 165
assert "--workspace" not in guide
for term in ("Choose a private folder", "Create workspace", "Choose folder", "API keys",
             ".env", "public submission", "independent review", "Maintenance page",
             "Save your changes", "Escape"):
    assert term in guide, term
"""
    subprocess.run([sys.executable, "-I", "-S", "-B", "-c", script], cwd=tmp_path, check=True)


def test_app_files_includes_native_ui_and_case_sources_excludes_cli_and_adapters():
    from tools.build_native import app_files, case_sources
    files = {}
    for path in (ROOT / "src/bounty_hunter").rglob("*"):
        if path.is_file() and "__pycache__" not in path.parts and path.suffix != ".pyc":
            files[str(path.relative_to(ROOT)).replace(os.sep, "/")] = path.read_bytes()
    for name in ("pyproject.toml", "standalone/pyproject.toml", "LICENSE",
                 "vendor/yaml/LICENSE.md", "standalone/native/desktop.py",
                 "standalone/native/case_view.py", "standalone/native/casebook.py",
                 "standalone/native/case_dialogs.py", "standalone/native/surface.py",
                 "standalone/native/workspace_ui.py", "standalone/native/autonomy_view.py"):
        files[name] = (ROOT / name).read_bytes()
    app = app_files(files)
    for name in ("desktop.py", "case_view.py", "casebook.py", "case_dialogs.py", "surface.py",
                 "workspace_ui.py", "autonomy_view.py"):
        assert name in app
    cases = case_sources(files)
    assert {"case_view.py", "casebook.py", "surface.py"} <= cases.keys()
    assert "workspace_ui.py" not in cases and "desktop.py" not in cases
    assert not any(name.endswith("bounty_hunter/cli.py") or "/adapters/" in name
                   or name.endswith("/campaign.py") for name in cases)


@pytest.mark.skipif(find_spec("tkinter") is None, reason="host has no Tk module")
def test_desktop_shell_identity_and_reduced_motion(monkeypatch):
    import ctypes
    from types import SimpleNamespace
    from unittest.mock import Mock
    from standalone.native import surface

    set_id = Mock(return_value=0)
    shell = SimpleNamespace(SetCurrentProcessExplicitAppUserModelID=set_id)
    monkeypatch.setattr(ctypes, "windll", SimpleNamespace(shell32=shell), raising=False)
    monkeypatch.setattr(surface, "sys", SimpleNamespace(platform="win32"))
    assert surface.identify()
    set_id.assert_called_once_with("io.github.adhfult.cybersnipe.beta")
    assert set_id.argtypes == [ctypes.c_wchar_p]
    set_id.return_value = -1
    assert not surface.identify()
    monkeypatch.setenv("CYBERSNIPE_REDUCED_MOTION", "1")
    assert not surface.motion_enabled()


@pytest.mark.skipif(find_spec("tkinter") is None, reason="host has no Tk module")
def test_landscape_resizes_and_cancels_motion_on_navigation():
    from types import SimpleNamespace
    import tkinter as tk
    from standalone.native import surface

    try:
        root = tk.Tk()
    except tk.TclError as exc:
        pytest.skip(f"Tk display unavailable: {exc}")
    try:
        ui = SimpleNamespace(scene=tk.PhotoImage(width=900, height=150), family="TkDefaultFont",
                             motion=False, entering_page=True)
        root.configure(bg="#10121e")
        banner = surface.landscape(ui, root, "Title", "Caption")
        banner.pack(fill="x")
        for width in (748, 1200, 960):
            root.geometry(f"{width}x200")
            root.update()
            image = next(item for item in banner.find_all() if banner.type(item) == "image")
            assert banner.coords(image)[0] == banner.winfo_width()
            assert banner.itemcget(image, "anchor") == "se"
        banner.destroy()
        jobs = root.tk.call("after", "info")
        ui.motion = True
        animated = surface.landscape(ui, root, "Title", "Caption")
        assert root.tk.call("after", "info") != jobs
        animated.destroy()
        assert root.tk.call("after", "info") == jobs
        ui.entering_page = False
        surface.landscape(ui, root, "Title", "Caption")
        assert root.tk.call("after", "info") == jobs
    finally:
        root.destroy()
