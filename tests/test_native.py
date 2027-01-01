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

from tools.build_native import TARGETS, checked, member, payload, runtime_extras, runtime_file
from tools.build_admin import sources
from tools.export_bundle import ROOT, release_files


@pytest.mark.parametrize("target", ["win64", "winarm"])
def test_windows_launcher_cannot_omit_icon_or_metadata(tmp_path, monkeypatch, target):
    from tools import build_native

    monkeypatch.setattr(build_native.shutil, "which", lambda name: None)
    with pytest.raises(RuntimeError, match="go-winres"):
        build_native.build_target(tmp_path / target, target, {}, None, None, {}, None, "0.1", tmp_path, tmp_path)
    assert not (tmp_path / target).exists()


def test_desktop_resources_keep_runtime_attribution():
    from tools.build_native import _desktop_resources

    info = {"OriginalFilename": "pythonw.exe", "FileVersion": "3.13",
            "LegalCopyright": "PSF", "FileDescription": "Python", "ProductName": "Python"}
    resources = {"RT_MANIFEST": {"#1": {"0409": "app.manifest"}},
                 "RT_GROUP_ICON": {"#1": {"0409": "python.ico"}},
                 "RT_VERSION": {"#1": {"0409": {"info": {"0000": info}}}}}
    _desktop_resources(resources)
    assert info["FileDescription"] == info["ProductName"] == "CyberSnipe"
    assert info["OriginalFilename"] == "pythonw.exe" and info["FileVersion"] == "3.13"
    assert info["LegalCopyright"] == "PSF" and "CPython" in info["Comments"]
    assert resources["RT_GROUP_ICON"]["#1"]["0409"] == "desktop.ico"
    assert resources["RT_MANIFEST"]["#1"]["0409"] == "app.manifest"
    with pytest.raises(ValueError, match="unexpected"):
        _desktop_resources({**resources, "unknown": {}})


def test_runtime_pins_and_corrupt_cache(tmp_path):
    pins = json.loads((ROOT / "standalone/native/runtimes.json").read_bytes())
    assert pins.keys() == set(TARGETS) | {"go"}
    for key in TARGETS:
        for item in (pins[key], pins[key]["licenses"]):
            assert item["url"].startswith("https://github.com/astral-sh/python-build-standalone/releases/download/")
            assert len(bytes.fromhex(item["sha256"])) == 32
    lightpanda = {
        "linux": "https://github.com/lightpanda-io/browser/releases/download/1.0.11/lightpanda-x86_64-linux-musl",
        "mac": "https://github.com/lightpanda-io/browser/releases/download/1.0.11/lightpanda-x86_64-macos",
        "macarm": "https://github.com/lightpanda-io/browser/releases/download/1.0.11/lightpanda-aarch64-macos",
    }
    for key, url in lightpanda.items():
        pin = pins[key]["lightpanda"]
        assert pin["version"] == "1.0.11"
        assert pin["url"] == url
        assert len(bytes.fromhex(pin["sha256"])) == 32
        assert pin["license"]["url"] == "https://raw.githubusercontent.com/lightpanda-io/browser/1.0.11/LICENSE"
        assert len(bytes.fromhex(pin["license"]["sha256"])) == 32
    for key in ("win64", "winarm"):
        assert "lightpanda" not in pins[key]
        pin = pins[key]["chromium_headless_shell"]
        assert pin["version"] == "159.0.8154.112"
        assert pin["url"] == (
            "https://storage.googleapis.com/chrome-for-testing-public/159.0.8154.112/"
            "win64/chrome-headless-shell-win64.zip"
        )
        assert pin["sha256"] == "7ad3b156ffc0c19e6cb6ecb2767c00b4d97496425d1792688e1a98bed58e8ccd"
        assert pin["license_member"] == "chrome-headless-shell-win64/LICENSE.headless_shell"
        assert pin["license_sha256"] == "2fb12745d3545346db8cc66adad16ddcbe122a23faa52d8199e6f5b03b813916"
    for key in ("linux", "mac", "macarm"):
        assert "chromium_headless_shell" not in pins[key]
    blob = tmp_path / "archive"
    blob.write_bytes(b"fixture")
    item = {"sha256": hashlib.sha256(blob.read_bytes()).hexdigest()}
    assert checked(tmp_path, blob.name, item, False) == blob
    blob.write_bytes(b"changed")
    with pytest.raises(ValueError, match="Invalid archive"):
        checked(tmp_path, blob.name, item, False)
    blob.unlink()
    with pytest.raises(ValueError, match="Invalid archive"):
        checked(tmp_path, blob.name, item, False)


@pytest.mark.parametrize("target", ["linux", "mac", "macarm"])
def test_runtime_extras_bundles_lightpanda_and_license(tmp_path, target):
    binary = b"lightpanda-" + target.encode()
    license_text = b"AGPL-3.0\n"
    (tmp_path / f"lightpanda-{target}").write_bytes(binary)
    (tmp_path / "lightpanda-LICENSE").write_bytes(license_text)
    entry = {"lightpanda": {
        "version": "1.0.11",
        "url": "https://example.test/binary",
        "sha256": hashlib.sha256(binary).hexdigest(),
        "license": {
            "url": "https://example.test/license",
            "sha256": hashlib.sha256(license_text).hexdigest(),
        },
    }}
    assert runtime_extras(tmp_path, target, entry, False) == {
        "bin/lightpanda": (binary, 0o755),
        "notices/Lightpanda.txt": (license_text, 0o600),
    }


def _write_chromium_zip(tmp_path, entries):
    path = tmp_path / "chromium-headless-shell-win64.zip"
    with ZipFile(path, "w") as archive:
        for name, data in entries.items():
            archive.writestr(name, data)
    return path


def _chromium_entry(zip_path, license_text, **overrides):
    pin = {
        "version": "159.0.8154.112",
        "url": "https://example.test/chromium-headless-shell-win64.zip",
        "sha256": hashlib.sha256(zip_path.read_bytes()).hexdigest(),
        "license_member": "chrome-headless-shell-win64/LICENSE.headless_shell",
        "license_sha256": hashlib.sha256(license_text).hexdigest(),
    }
    pin.update(overrides)
    return {"chromium_headless_shell": pin}


@pytest.mark.parametrize("target", ["win64", "winarm"])
def test_runtime_extras_bundles_chromium_headless_shell_and_license(tmp_path, target):
    license_text = b"BSD-3-Clause\n"
    entries = {
        "chrome-headless-shell-win64/chrome-headless-shell.exe": b"exe",
        "chrome-headless-shell-win64/chrome_elf.dll": b"dll",
        "chrome-headless-shell-win64/locales/en-US.pak": b"locale",
        "chrome-headless-shell-win64/LICENSE.headless_shell": license_text,
    }
    zip_path = _write_chromium_zip(tmp_path, entries)
    entry = _chromium_entry(zip_path, license_text)
    assert runtime_extras(tmp_path, target, entry, False) == {
        "browser/chrome-headless-shell/chrome-headless-shell.exe": (b"exe", 0o755),
        "browser/chrome-headless-shell/chrome_elf.dll": (b"dll", 0o600),
        "browser/chrome-headless-shell/locales/en-US.pak": (b"locale", 0o600),
        "browser/chrome-headless-shell/LICENSE.headless_shell": (license_text, 0o600),
        "notices/ChromiumHeadlessShell.txt": (license_text, 0o600),
    }


@pytest.mark.parametrize("target", ["win64", "winarm"])
def test_runtime_extras_rejects_missing_corrupt_and_unpinned_chromium(tmp_path, target):
    with pytest.raises(ValueError):
        runtime_extras(tmp_path, target, {}, False)
    license_text = b"BSD-3-Clause\n"
    entries = {
        "chrome-headless-shell-win64/chrome-headless-shell.exe": b"exe",
        "chrome-headless-shell-win64/LICENSE.headless_shell": license_text,
    }
    zip_path = _write_chromium_zip(tmp_path, entries)
    entry = _chromium_entry(zip_path, license_text)
    zip_path.unlink()
    with pytest.raises(ValueError):
        runtime_extras(tmp_path, target, entry, False)
    zip_path.write_bytes(b"not a zip")
    corrupt_entry = _chromium_entry(zip_path, license_text)
    with pytest.raises(ValueError):
        runtime_extras(tmp_path, target, corrupt_entry, False)
    zip_path.unlink()
    zip_path = _write_chromium_zip(tmp_path, entries)
    wrong_license = _chromium_entry(zip_path, license_text, license_sha256="0" * 64)
    with pytest.raises(ValueError):
        runtime_extras(tmp_path, target, wrong_license, False)
    missing_license = _chromium_entry(
        zip_path, license_text, license_member="chrome-headless-shell-win64/LICENSE.other"
    )
    with pytest.raises(ValueError):
        runtime_extras(tmp_path, target, missing_license, False)


@pytest.mark.parametrize("bad", [
    "../escape", "chrome-headless-shell-win64/../escape",
    "/chrome-headless-shell-win64/file", "chrome-headless-shell-win64\\file",
    "chrome-headless-shell-win64/C:/file", "wrong-top/file",
    "chrome-headless-shell-win64/./file", "chrome-headless-shell-win64",
])
def test_runtime_extras_rejects_unsafe_chromium_member(tmp_path, bad):
    license_text = b"BSD-3-Clause\n"
    entries = {
        "chrome-headless-shell-win64/LICENSE.headless_shell": license_text,
        bad: b"bad",
    }
    zip_path = _write_chromium_zip(tmp_path, entries)
    entry = _chromium_entry(zip_path, license_text)
    with pytest.raises(ValueError):
        runtime_extras(tmp_path, "win64", entry, False)


def test_runtime_extras_rejects_missing_corrupt_and_unpinned(tmp_path):
    binary = b"lightpanda"
    license_text = b"AGPL-3.0\n"
    entry = {"lightpanda": {
        "version": "1.0.11",
        "url": "https://example.test/binary",
        "sha256": hashlib.sha256(binary).hexdigest(),
        "license": {
            "url": "https://example.test/license",
            "sha256": hashlib.sha256(license_text).hexdigest(),
        },
    }}
    with pytest.raises(ValueError):
        runtime_extras(tmp_path, "linux", entry, False)
    (tmp_path / "lightpanda-linux").write_bytes(binary)
    with pytest.raises(ValueError):
        runtime_extras(tmp_path, "linux", entry, False)
    (tmp_path / "lightpanda-LICENSE").write_bytes(b"wrong")
    with pytest.raises(ValueError):
        runtime_extras(tmp_path, "linux", entry, False)
    (tmp_path / "lightpanda-LICENSE").write_bytes(license_text)
    (tmp_path / "lightpanda-linux").write_bytes(b"corrupt")
    with pytest.raises(ValueError):
        runtime_extras(tmp_path, "linux", entry, False)
    with pytest.raises(ValueError):
        runtime_extras(tmp_path, "linux", {}, False)


def test_payload_includes_bundled_extras_with_modes(tmp_path, monkeypatch):
    import tarfile
    from tools import build_native

    runtime = tmp_path / "runtime.tar.gz"
    with tarfile.open(runtime, "w:gz") as archive:
        for name, data in (("python/bin/python3.13", b"python"),
                           ("python/lib/tk9.0/tk.tcl", b"tk")):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    monkeypatch.setattr(build_native, "runtime_licenses", lambda _: b"licenses\n")
    out = tmp_path / "payload.zip"
    digest = payload(out, runtime, tmp_path / "notices.tar.zst", {"desktop.py": b"# desktop"},
                     {"bin/lightpanda": (b"binary", 0o755),
                      "notices/Lightpanda.txt": (b"AGPL-3.0\n", 0o600),
                      "browser/chrome-headless-shell/chrome-headless-shell.exe": (b"chrome", 0o755),
                      "notices/ChromiumHeadlessShell.txt": (b"BSD-3-Clause\n", 0o600)})
    assert digest == hashlib.sha256(out.read_bytes()).hexdigest()
    with ZipFile(out) as bundle:
        assert bundle.read("desktop.py") == b"# desktop"
        browser = bundle.getinfo("bin/lightpanda")
        assert browser.external_attr >> 16 == 0o100755
        assert bundle.read("bin/lightpanda") == b"binary"
        notice = bundle.getinfo("notices/Lightpanda.txt")
        assert notice.external_attr >> 16 == 0o100600
        assert bundle.read("notices/Lightpanda.txt") == b"AGPL-3.0\n"
        chromium = bundle.getinfo("browser/chrome-headless-shell/chrome-headless-shell.exe")
        assert chromium.external_attr >> 16 == 0o100755
        assert bundle.read("browser/chrome-headless-shell/chrome-headless-shell.exe") == b"chrome"
        chromium_notice = bundle.getinfo("notices/ChromiumHeadlessShell.txt")
        assert chromium_notice.external_attr >> 16 == 0o100600
        assert bundle.read("notices/ChromiumHeadlessShell.txt") == b"BSD-3-Clause\n"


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
    (tmp_path / "bounty_hunter").mkdir(exist_ok=True)
    (tmp_path / "bounty_hunter/local_cases.py").write_bytes(files["src/bounty_hunter/local_cases.py"])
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


def test_desktop_initialization_starts_without_providers(tmp_path):
    ui = _workspace_ui()
    ws = tmp_path / "clean"
    assert ui.initialize_desktop_workspace(ws)["ok"]
    routing = ui.read_routing(ws)
    assert routing["providers"] == {}
    assert routing["roles"] and all(
        {"provider", "model", "candidates"}.isdisjoint(role)
        for role in routing["roles"].values())
    assert routing["roles"]["second_opinion"]["min_distinct_families"] >= 2
    template = (ws / ".env.example").read_text()
    assert "DEEPSEEK_API_KEY" not in template and "OPENROUTER_API_KEY" not in template
    assert not (ws / ".env").exists()
    assert ui.read_pipeline(ws)["pipeline"]["dispatch_enabled"] is False
    assert not ui.uses_example_routing(ws)
    state = ui.build_provider_editor_state(ws)
    assert not state["providers"]
    assert state["failures"] == 0 and state["warnings"] == 0 and state["missing_env"] == []
    assert not _autonomy_view().readiness(state)["ready"]
    status = ui.workspace_status(ws)
    assert status["config"]["failures"] == 0 and status["config"]["warnings"] == 0
    assert status["missing_env"] == []
    readiness = _autonomy_view().readiness(status)
    assert not readiness["ready"]
    assert any("Add at least one model provider" in line for line in readiness["blockers"])
    assert any("Assign model roles" in line for line in readiness["blockers"])
    assert not any("second_opinion" in line for line in readiness["blockers"])
    assert not any("Fix 1 configuration failure(s)" in line for line in readiness["blockers"])


def test_desktop_readiness_allows_optional_second_opinion_and_keyless_provider(tmp_path, monkeypatch):
    ui = _workspace_ui()
    autonomy = _autonomy_view()
    monkeypatch.delenv("INTERNAL_KEY", raising=False)
    ws = tmp_path / "keyless"
    assert ui.initialize_desktop_workspace(ws)["ok"]
    state = ui.save_provider_settings(
        ws,
        {
            "internal": {
                "type": "openai_compat",
                "base_url": "https://internal.example.test/v1",
                "family": "internal",
                "api_key_env": "",
                "local": False,
            }
        },
        {"scout": {"provider": "internal", "model": "local-model"}},
        {},
    )
    assert state["failures"] == 0, state["diagnostics"]
    assert state["warnings"] == 0, state["diagnostics"]
    assert state["missing_env"] == []
    providers = {item["name"]: item for item in state["providers"]}
    assert providers["internal"]["configured"] is True
    assert providers["internal"]["referenced"] is True
    status = ui.workspace_status(ws)
    assert status["ready"] is True
    assert autonomy.readiness(status)["blockers"] == []
    assert ui.default_api_key_env("custom-provider.v2") == "CUSTOM_PROVIDER_V2_API_KEY"


def test_desktop_workspace_reaches_readiness_with_two_model_families(tmp_path, monkeypatch):
    ui = _workspace_ui()
    autonomy = _autonomy_view()
    for env_name in (
        "DEEPSEEK_API_KEY",
        "OPENROUTER_API_KEY",
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
        "H1_API_TOKEN",
        "BUGCROWD_API_TOKEN",
        "INTIGRITI_PAT",
        "YESWEHACK_PAT",
    ):
        monkeypatch.delenv(env_name, raising=False)
    ws = tmp_path / "desktop"
    assert ui.initialize_desktop_workspace(ws)["ok"]

    state = ui.save_provider_settings(
        ws,
        {
            "deepseek": {
                "type": "openai_compat",
                "base_url": "https://api.deepseek.com/v1",
                "family": "deepseek",
                "api_key_env": "DEEPSEEK_API_KEY",
                "local": False,
            },
            "openrouter": {
                "type": "openai_compat",
                "base_url": "https://openrouter.ai/api/v1",
                "family": "openrouter",
                "api_key_env": "OPENROUTER_API_KEY",
                "local": False,
            },
        },
        {
            "scout": {"provider": "deepseek", "model": "deepseek-chat"},
            "second_opinion": {"provider": "deepseek", "model": "deepseek-reasoner"},
        },
        {"DEEPSEEK_API_KEY": "fake-deepseek", "OPENROUTER_API_KEY": "fake-openrouter"},
    )
    routing = ui.read_routing(ws)
    assert routing["roles"]["second_opinion"]["candidates"] == [
        {"provider": "deepseek", "model": "deepseek-reasoner"},
    ]
    # A single model family still fails closed.
    assert state["failures"] >= 1
    assert not autonomy.readiness(ui.workspace_status(ws))["ready"]

    # Assign a second family through the same candidates structure the Setup page saves.
    state = ui.save_provider_settings(
        ws,
        {},
        {
            "second_opinion": {
                "provider": "deepseek",
                "model": "deepseek-reasoner",
                "candidates": [
                    {"provider": "deepseek", "model": "deepseek-reasoner"},
                    {"provider": "openrouter", "model": "qwen/qwen3-coder"},
                ],
            }
        },
        {},
    )
    routing = ui.read_routing(ws)
    assert routing["roles"]["second_opinion"]["candidates"] == [
        {"provider": "deepseek", "model": "deepseek-reasoner"},
        {"provider": "openrouter", "model": "qwen/qwen3-coder"},
    ]
    assert state["failures"] == 0, state["diagnostics"]
    assert state["missing_env"] == []
    status = ui.workspace_status(ws)
    assert status["config"]["failures"] == 0, status.get("diagnostics")
    assert status["missing_env"] == []
    assert status["ready"] is True
    readiness = autonomy.readiness(status)
    assert readiness["ready"] is True
    assert readiness["blockers"] == []


def test_clear_only_untouched_example_and_preserve_private_settings(tmp_path):
    ui = _workspace_ui()
    ws = tmp_path / "old"
    assert ui.initialize_workspace(ws)["ok"] and ui.uses_example_routing(ws)
    path = ws / "config/routing.yaml"
    original = path.read_bytes()
    before = ui.read_routing(ws)
    private = ws / ".env"
    private.write_bytes(b"# keep this file unchanged")
    assert ui.initialize_desktop_workspace(ws)["ok"]
    assert path.read_bytes() == original
    ui.clear_example_routing(ws)
    after = ui.read_routing(ws)
    assert not after["providers"] and after["cost_caps"] == before["cost_caps"]
    assert after["circuit_breaker"] == before["circuit_breaker"]
    assert private.read_bytes() == b"# keep this file unchanged"
    custom = b"# user edit\n" + original
    path.write_bytes(custom)
    assert not ui.uses_example_routing(ws)
    with pytest.raises(ValueError, match="changed"):
        ui.clear_example_routing(ws)
    assert path.read_bytes() == custom


def test_workspace_ui_init_copies_examples_and_never_overwrites(tmp_path):
    workspace_ui = _workspace_ui()
    ws = tmp_path / "workspace"
    first = workspace_ui.initialize_workspace(ws)
    assert first["ok"] is True
    for rel in ("config/routing.yaml", "config/pipeline.yaml", "config/platforms.yaml",
                "config/harnesses.yaml", "config/sandboxes.yaml", ".env.example",
                "config/prompts/families/deepseek.md",
                "config/prompts/families/llama_cpp.md",
                "config/prompts/jobs/day0_sniper.md",
                "config/prompts/jobs/fix_bypass_miner.md",
                "config/prompts/jobs/scout_hourly.md"):
        assert (ws / rel).is_file(), rel
    assert (ws / "prompts").is_dir()
    assert stat.S_IMODE(os.stat(ws / ".env.example").st_mode) == 0o600
    marker = "# keep this existing configuration\n"
    routing = ws / "config/routing.yaml"
    original = routing.read_text(encoding="utf-8")
    routing.write_text(marker + original, encoding="utf-8")
    prompt = ws / "config" / "prompts" / "jobs" / "scout_hourly.md"
    prompt_original = prompt.read_text(encoding="utf-8")
    prompt.write_text(prompt_original + "\n<!-- local prompt edit -->\n", encoding="utf-8")
    second = workspace_ui.initialize_workspace(ws)
    assert second["ok"] is True
    assert "config/routing.yaml" in second["skipped"]
    assert "config/prompts/jobs/scout_hourly.md" in second["skipped"]
    assert routing.read_text(encoding="utf-8").startswith(marker)
    assert prompt.read_text(encoding="utf-8").endswith("<!-- local prompt edit -->\n")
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
    workspace_ui.save_provider_settings(
        ws,
        {
            "deepseek": {
                "type": "openai_compat",
                "base_url": "https://api.deepseek.com/v1",
                "family": "deepseek",
                "api_key_env": "DEEPSEEK_API_KEY",
                "local": False,
            },
            "openrouter": {
                "type": "openai_compat",
                "base_url": "https://openrouter.ai/api/v1",
                "family": "openrouter",
                "api_key_env": "OPENROUTER_API_KEY",
                "local": False,
            },
        },
        {
            "planner": {"provider": "deepseek", "model": "deepseek-reasoner"},
            "researcher": {"provider": "openrouter", "model": "qwen/qwen3-coder"},
        },
        {},
    )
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
    workspace_ui.save_provider_settings(
        ws,
        {
            "deepseek": {"type": "openai_compat", "base_url": "https://api.deepseek.com/v1",
                         "family": "deepseek", "api_key_env": "DEEPSEEK_API_KEY", "local": False},
            "openrouter": {"type": "openai_compat", "base_url": "https://openrouter.ai/api/v1",
                           "family": "openrouter", "api_key_env": "OPENROUTER_API_KEY", "local": False},
        },
        {"second_opinion": {"candidates": [
            {"provider": "deepseek", "model": "deepseek-reasoner"},
            {"provider": "openrouter", "model": "qwen/qwen3-coder"},
        ]}},
        {},
    )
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
    assert after["roles"]["second_opinion"]["candidates"] == [
        {"provider": "deepseek", "model": "deepseek-reasoner"},
        {"provider": "openrouter", "model": "qwen/qwen3-coder"},
    ]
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
    # Blank provider/model for second_opinion leaves the merged candidate structure intact.
    workspace_ui.save_provider_settings(ws, {}, {"second_opinion": {"provider": "", "model": ""}}, {})
    again = workspace_ui.read_routing(ws)
    assert again["roles"]["second_opinion"]["candidates"] == after["roles"]["second_opinion"]["candidates"]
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
            "deepseek": {
                "type": "openai_compat",
                "base_url": "https://api.deepseek.com/v1",
                "family": "deepseek",
                "api_key_env": "DEEPSEEK_API_KEY",
                "local": False,
            },
            "openrouter": {
                "type": "openai_compat",
                "base_url": "https://openrouter.ai/api/v1",
                "family": "openrouter",
                "api_key_env": "OPENROUTER_API_KEY",
                "local": False,
            },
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
        {
            "planner": {"provider": "deepseek", "model": "deepseek-reasoner"},
            "researcher": {"provider": "openrouter", "model": "qwen/qwen3-coder"},
        },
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
    # Platform tokens are optional while free sources cover the platform.
    for env_name in ("H1_API_TOKEN", "BUGCROWD_API_TOKEN", "INTIGRITI_PAT", "YESWEHACK_PAT"):
        assert env_name not in state["missing_env"]


def test_workspace_ui_platform_missing_env_respects_free_sources_and_enabled(tmp_path, monkeypatch):
    workspace_ui = _workspace_ui()
    for env_name in ("H1_API_TOKEN", "BUGCROWD_API_TOKEN", "INTIGRITI_PAT", "YESWEHACK_PAT"):
        monkeypatch.delenv(env_name, raising=False)
    ws = tmp_path / "workspace"
    assert workspace_ui.initialize_workspace(ws)["ok"] is True
    for env_name in (
        "DEEPSEEK_API_KEY",
        "OPENROUTER_API_KEY",
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
    ):
        workspace_ui.set_env_value(ws, env_name, "fake-value")
    # All shipped platforms are enabled and have free_sources: tokens are optional.
    state = workspace_ui.build_provider_editor_state(ws)
    assert state["missing_env"] == []

    platforms = workspace_ui.read_platforms(ws)
    platforms["platforms"]["hackerone"]["free_sources"] = []
    platforms["platforms"]["bugcrowd"]["enabled"] = False
    platforms["platforms"]["bugcrowd"]["free_sources"] = []
    workspace_ui.write_platforms(ws, {"platforms": platforms["platforms"]})
    state = workspace_ui.build_provider_editor_state(ws)
    assert "H1_API_TOKEN" in state["missing_env"]
    assert "BUGCROWD_API_TOKEN" not in state["missing_env"]

    workspace_ui.set_env_value(ws, "H1_API_TOKEN", "fake-h1")
    state = workspace_ui.build_provider_editor_state(ws)
    assert state["missing_env"] == []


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
    assert not any("credentials" in blocker for blocker in result["blockers"])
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
    missing_referenced["missing_env"] = ["UNUSED_CLOUD_API_KEY", "DEEPSEEK_API_KEY"]
    result_missing = autonomy_view.readiness(missing_referenced)
    assert "DEEPSEEK_API_KEY" not in " ".join(result_missing["notes"])
    assert any("Health" in note for note in result_missing["notes"])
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
                 "standalone/native/desktop_controls.py", "standalone/native/performance.py",
                 "standalone/native/workspace_ui.py", "standalone/native/autonomy_view.py",
                 "skills/idor-bola/SKILL.md"):
        files[name] = (ROOT / name).read_bytes()
    app = app_files(files)
    for name in ("desktop.py", "case_view.py", "casebook.py", "case_dialogs.py", "surface.py",
                 "desktop_controls.py", "performance.py", "workspace_ui.py", "autonomy_view.py",
                 "skills/idor-bola/SKILL.md"):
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
def test_mac_motion_respects_appkit_and_explicit_reduction(monkeypatch):
    import ctypes
    from types import SimpleNamespace
    from unittest.mock import Mock, call
    from standalone.native import surface

    objc = Mock()
    objc.objc_getClass.return_value = 101
    objc.sel_registerName.side_effect = {b"accessibilityDisplayShouldReduceMotion": 102,
                                         b"sharedWorkspace": 103}.__getitem__
    objc.class_respondsToSelector.return_value = True
    objc.objc_msgSend.side_effect = [104, True, 104, False]
    monkeypatch.setattr(ctypes, "CDLL", lambda _: objc)
    monkeypatch.setattr(surface, "sys", SimpleNamespace(platform="darwin"))
    monkeypatch.delenv("CYBERSNIPE_REDUCED_MOTION", raising=False)
    assert not surface.motion_enabled()
    assert objc.objc_msgSend.call_args_list == [call(101, 103), call(104, 102)]
    assert surface.motion_enabled()
    objc.class_respondsToSelector.return_value = False
    assert surface.motion_enabled()
    monkeypatch.setenv("CYBERSNIPE_REDUCED_MOTION", "1")
    assert not surface.motion_enabled()
    assert objc.objc_msgSend.call_count == 4


@pytest.mark.skipif(find_spec("tkinter") is None, reason="host has no Tk module")
def test_windows_icon_is_applied_to_actual_window_on_map(monkeypatch):
    from types import SimpleNamespace
    from unittest.mock import Mock, call
    from standalone.native import surface

    monkeypatch.setattr(surface, "sys", SimpleNamespace(platform="win32"))
    root, icon = Mock(), Mock()
    icon.subsample.side_effect = {4: "small", 2: "large"}.__getitem__
    surface.window_icon(root, icon)
    name, mapped = root.bind.call_args.args
    assert name == "<Map>"
    mapped(SimpleNamespace(widget=Mock()))
    root.iconphoto.assert_called_once_with(True, icon)
    mapped(SimpleNamespace(widget=root))
    assert root.iconphoto.call_args_list == [call(True, icon), call(False, "small", "large", icon)]
    root.unbind.assert_called_once_with("<Map>", root.bind.return_value)


def test_snapshot_reader_is_single_flight_and_rejects_stale_results(tmp_path, monkeypatch):
    from types import SimpleNamespace
    import threading
    from unittest.mock import Mock
    from standalone.native.desktop import Desktop

    callbacks = []
    def after(delay, callback):
        callbacks.append(callback)
        return len(callbacks)

    app = Desktop.__new__(Desktop)
    app.root = SimpleNamespace(after=after, grab_current=lambda: None)
    app.scroll = SimpleNamespace(job=None)
    app.workspace, app.page_name = tmp_path, "health"
    app._poll_id, app.destroyed, app._revision = None, False, 0
    app._last_status_sig = None
    app.draw = Mock()
    started, release, done = threading.Event(), threading.Event(), threading.Event()
    workers = []

    def delayed(workspace):
        workers.append(threading.get_ident())
        started.set()
        release.wait(3)
        done.set()
        return {"workspace": str(workspace), "ready": False, "source": "old"}

    monkeypatch.setattr(Desktop, "_read_status", staticmethod(delayed))
    app._request_snapshot()
    assert started.wait(2)
    try:
        app._request_snapshot()
        assert len(workers) == 1 and workers[0] != threading.get_ident()
        assert len(callbacks) == 1
        callbacks.pop()()
        assert len(callbacks) == 1
        monkeypatch.setattr(app, "_read_status", lambda _: {"source": "new"})
        app._fetch_status()
    finally:
        release.set()
    assert done.wait(2)
    import time
    deadline = time.monotonic() + 2
    while callbacks and time.monotonic() < deadline:
        callbacks.pop()()
        time.sleep(.002)
    assert app._poll_id is None and app.status == {"source": "new"}
    app.draw.assert_not_called()


@pytest.mark.parametrize("use_fallback", [False, True])
def test_desktop_provider_templates_are_unique_and_custom_is_blank(use_fallback):
    from standalone.native.desktop import _provider_presets

    presets = _provider_presets(None if use_fallback else _workspace_ui())
    assert presets[0]["label"] == "Custom" and not presets[0].get("name")
    labels = [preset["label"].removesuffix(" (name only)") for preset in presets]
    for name in ("OpenCode", "OpenKodo", "Nexus Pro", "RouterPlus"):
        assert labels.count(name) == 1
    for name, identifier in (("OpenKodo", "openkodo"), ("Nexus Pro", "nexus_pro")):
        item = presets[labels.index(name)]
        assert item["name"] == identifier and item["label"] == name + " (name only)"
        assert set(item) == {"name", "label", "description"}


def test_provider_model_display_preserves_identifiers():
    from standalone.native.desktop import model_label

    example = "deepseek/deepseek-v4.1-f-lash"
    assert model_label("deepseek", "deepseek-v4.1-f-lash") == example
    assert model_label("DeepSeek", example) == example
    assert model_label("gateway", example) == "gateway/" + example
    assert model_label("", example) == example
    assert model_label("gateway", "") == ""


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


@pytest.mark.skipif(find_spec("tkinter") is None, reason="host has no Tk module")
def test_flight_wings_change_direction_and_stay_in_bounds():
    import math
    from standalone.native.surface import _pose

    for cover, left, right, height in ((True, 101, 259, 404), (False, 490, 766, 104)):
        def pose(phase):
            return _pose(phase, cover, left, right, height)

        # Measure the wing relative to its shoulder, independent of the flight path.
        up, down = pose(0)[-2], pose(math.pi / 16)[-2]
        assert up[0][1] < up[2][1] and down[0][1] > down[2][1]
        assert pose(math.pi / 2)[0][1][0] > pose(3 * math.pi / 2)[0][1][0]
        for step in range(240):
            for part in pose(step * math.tau / 240):
                for x, y in part:
                    assert (0 if cover else left - 40) < x < (360 if cover else right + 40)
                    assert 0 < y < height


@pytest.mark.skipif(find_spec("tkinter") is None, reason="host has no Tk module")
def test_flight_lands_at_the_original_pose_with_no_pending_timer():
    from types import SimpleNamespace
    import tkinter as tk
    from standalone.native import surface

    try:
        root = tk.Tk()
    except tk.TclError as exc:
        pytest.skip(f"Tk display unavailable: {exc}")
    try:
        ui = SimpleNamespace(motion=True)
        sky = tk.Canvas(root, width=360, height=404, highlightthickness=0)
        sky.pack()
        flight = surface._Flight(ui, sky, cover=True)
        root.update()
        ui.flight_time = 0
        flight.paint()
        start = [sky.coords(item) for item in flight.parts]
        ui.flight_time = surface._CIRCUIT - .001
        root.after(140, root.quit)
        root.mainloop()
        assert ui.flight_time == surface._CIRCUIT and flight.job is None
        for item, points in zip(flight.parts, start):
            assert sky.coords(item) == pytest.approx(points)
        sky.configure(width=350)
        sky.event_generate("<Motion>", x=3, y=3)
        root.update()
        assert flight.job is None and ui.flight_time == surface._CIRCUIT
        sky.focus_force()
        root.update()
        sky.event_generate("<Return>")
        assert flight.job and ui.flight_time == 0
    finally:
        root.destroy()


@pytest.mark.skipif(find_spec("tkinter") is None, reason="host has no Tk module")
def test_flight_reuses_parts_and_stops_when_hidden_or_paused():
    from types import SimpleNamespace
    import tkinter as tk
    from standalone.native import surface

    try:
        root = tk.Tk()
    except tk.TclError as exc:
        pytest.skip(f"Tk display unavailable: {exc}")
    errors = []
    root.report_callback_exception = lambda *args: errors.append(args)
    try:
        ui = SimpleNamespace(motion=True)
        viewport = tk.Canvas(root, width=820, height=200, scrollregion=(0, 0, 820, 900))
        viewport.pack()
        body = tk.Frame(viewport, width=820, height=900)
        viewport.create_window(0, 0, window=body, anchor="nw")
        sky = tk.Canvas(body, highlightthickness=0)
        sky.place(x=0, y=0, width=820, height=104)
        flight = surface._Flight(ui, sky, text_edge=450)
        root.update()
        parts = sky.find_withtag("bird")
        start = sky.coords(parts[0])
        assert flight.job is not None
        root.after(120, root.quit)
        root.mainloop()
        assert sky.find_withtag("bird") == parts and sky.coords(parts[0]) != start
        assert sky.bbox("bird")[0] > 450
        sky.event_generate("<Button-1>")
        assert ui.flight_paused and flight.job is None
        sky.focus_force()
        root.update()
        sky.event_generate("<space>")
        assert not ui.flight_paused and flight.job
        viewport.yview_moveto(.5)
        root.update()
        assert flight.job is None
        viewport.yview_moveto(0)
        root.update()
        assert flight.job
        sky.place_forget()
        root.update()
        assert flight.job is None
        sky.place(x=0, y=0, width=820, height=104)
        root.update()
        assert flight.job
        sky.destroy()
        assert flight.job is None
        assert not errors
    finally:
        root.destroy()


@pytest.mark.skipif(find_spec("tkinter") is None, reason="host has no Tk module")
def test_form_draft_tracks_only_edited_fields_and_clears_one_section():
    import tkinter as tk
    from standalone.native.surface import FormDraft

    interp = tk.Tcl()
    draft = FormDraft()
    first = ("first", "example", "text")
    second = ("second", "example", "checkbox")
    title = tk.StringVar(interp, "old")
    flag = tk.BooleanVar(interp, False)
    draft.attach(first, title, lambda: None)
    draft.attach(second, flag, lambda: None)
    title.set("")
    flag.set(True)
    assert draft.edits == {first: "", second: True}
    draft.saved("first")
    draft.detach()
    title.set("stale widget")
    assert draft.edits == {second: True}
    title = tk.StringVar(interp, "fresh")
    flag = tk.BooleanVar(interp, False)
    draft.attach(first, title, lambda: None)
    draft.attach(second, flag, lambda: None)
    assert title.get() == "fresh" and flag.get() is True
    flag.set(False)
    assert not draft.edits
    draft.detach()


@pytest.mark.skipif(find_spec("tkinter") is None, reason="host has no Tk module")
def test_desktop_settings_survive_redraw_and_diagnostics_exclude_private_data(tmp_path, monkeypatch):
    import tkinter as tk
    from types import SimpleNamespace
    from unittest.mock import Mock

    try:
        root = tk.Tk()
    except tk.TclError as exc:
        pytest.skip(f"Tk display unavailable: {exc}")
    monkeypatch.syspath_prepend(str(ROOT / "standalone/native"))
    import desktop
    from tkinter import filedialog, messagebox

    marker = "PRIVATE-FIXTURE-DO-NOT-EXPORT"
    workspace = tmp_path / marker
    fake = SimpleNamespace(
        workspace_initialized=lambda _: True,
        workspace_status=lambda _: {"config": {"warnings": 2, "failures": 0, "diagnostics": [marker]},
                                    "error": marker, "log_tail": [marker]},
        build_provider_editor_state=lambda _, *, for_form: {"providers": [{"name": "sample"}],
                                               "roles": {"test": {"provider": "sample", "model": "one"}}},
        read_pipeline=lambda _: {}, read_platforms=lambda _: {})
    monkeypatch.setitem(sys.modules, "workspace_ui", fake)
    monkeypatch.setattr(desktop.Desktop, "_schedule_refresh", lambda self: None)
    monkeypatch.setattr(messagebox, "askyesno", Mock(return_value=False))
    monkeypatch.setattr(messagebox, "showerror", Mock())
    monkeypatch.setattr(messagebox, "showinfo", Mock())
    monkeypatch.setenv("CYBERSNIPE_REDUCED_MOTION", "1")
    errors = []
    root.report_callback_exception = lambda *args: errors.append(args)

    def find(parent, title):
        for child in parent.winfo_children():
            if isinstance(child, tk.Label) and child.cget("text") == title:
                return child
            found = find(child, title)
            if found is not None:
                return found

    try:
        app = desktop.Desktop(root, workspace, mode="live")
        root.update()
        header = app._header
        logo_button = find(header, "Setup guide")
        app._show_page("setup")
        root.update()
        assert app._header is header and logo_button.winfo_exists()
        assert app._tabs["setup"].base == app.accent
        assert app._tabs["autonomy"].base != app.accent
        previous = find(root, "Add provider").photo
        app.draw()
        root.update()
        assert find(root, "Add provider").photo is previous
        assert app._header is header
        with monkeypatch.context() as patch:
            fetch = Mock()
            patch.setattr(app, "_fetch_status", fetch)
            app._auto_refresh()
            fetch.assert_not_called()
        from tkinter import ttk
        app._add_provider_dialog()
        root.update()
        dialog = next(w for w in root.winfo_children() if isinstance(w, tk.Toplevel))
        combos = [w for w in dialog.winfo_children() if isinstance(w, ttk.Combobox)]
        fields = [w for w in dialog.winfo_children() if isinstance(w, tk.Entry) and w not in combos]
        assert combos[0].get() == "Custom"
        assert fields and not any(field.get() for field in fields + combos[1:])
        assert "Anthropic (name only)" in combos[0]["values"]
        fields[-1].insert(0, marker)
        combos[0].set("Anthropic (name only)")
        combos[0].event_generate("<<ComboboxSelected>>")
        root.update()
        assert fields[0].get() == "anthropic" and not fields[-1].get()
        combos[0].set("Custom")
        combos[0].event_generate("<<ComboboxSelected>>")
        root.update()
        assert not any(field.get() for field in fields + combos[1:])
        dialog.destroy()
        import webbrowser
        browse = Mock(return_value=True)
        monkeypatch.setattr(webbrowser, "open_new_tab", browse)
        for name, url in desktop.PLATFORM_HELP.items():
            find(root, name).action()
            browse.assert_called_with(url)
        assert browse.call_count == 4
        model = app._setup_role_widgets["test"]["model"]
        assert find(root, "sample/one")
        model.delete(0, "end")
        model.insert(0, "sample/two")
        assert find(root, "sample/two")
        assert model.get() == "sample/two"
        secret = app._setup_provider_widgets["sample"]["api_key"]
        secret.insert(0, marker)
        field = next(w for w in app._setup_rule_widgets.values() if isinstance(w, tk.Entry))
        field.insert("end", "9")
        edited = field.get()
        for action in (app.switch, app.refresh, lambda: app._show_page("health"), lambda: app._show_page("setup")):
            action()
            root.update()
            assert not errors
            if app.page_name == "setup":
                secret = app._setup_provider_widgets["sample"]["api_key"]
                assert secret.get() == marker and secret.cget("show") == "*"
                assert find(root, "sample/two")
                assert next(w for w in app._setup_rule_widgets.values() if isinstance(w, tk.Entry)).get() == edited
        assert not app._can_leave_workspace()
        app._set_workspace(tmp_path / "other", save_preference=False)
        assert app.workspace == workspace and app._draft.edits
        app.close()
        assert not app.destroyed
        app.about(diagnostics=True)
        root.update()
        dialog = next(w for w in root.winfo_children() if isinstance(w, tk.Toplevel))
        target = tmp_path / "diagnostic.json"
        monkeypatch.setattr(filedialog, "asksaveasfilename", lambda **kw: str(target))
        find(dialog, "Save diagnostics").action()
        text = target.read_text()
        assert marker not in text and str(tmp_path) not in text
        report = json.loads(text)
        assert report["configuration_warnings"] == 2
        assert report["configuration_failures"] == 0
        assert set(report) == {"format", "version", "desktop_build", "os", "runtime_bits", "python",
                               "tk", "theme", "configuration_failures", "configuration_warnings"}
        assert desktop.support_report({"config": {"failures": marker}}, False)["configuration_failures"] is None
        app.about()
        root.update()
        dialog = next(w for w in root.winfo_children() if isinstance(w, tk.Toplevel))
        find(dialog, "Feedback").action()
        root.update()
        import case_dialogs
        payload = json.loads(case_dialogs.feedback_text("Desktop", "Step", "Expected", "Actual"))
        assert set(payload) == {"format", "area", "steps", "expected", "actual"}
        case_dialogs._save_report(SimpleNamespace(win=dialog, ui=app), "feedback", "example")
        assert target.read_text() == text and dialog.winfo_exists()
        messagebox.showerror.assert_called_once()
        dialog.destroy()
        fake.read_pipeline = Mock(side_effect=ValueError(marker))
        app.refresh()
        assert not app._setup_rule_widgets and app._draft.edits
        fake.read_pipeline = lambda _: {}
        app.refresh()
        assert app._setup_provider_widgets["sample"]["api_key"].get() == marker
        messagebox.askyesno.return_value = True
        app._discard_setup()
        assert not app._draft.edits
        assert not app._setup_provider_widgets["sample"]["api_key"].get()
        assert not errors
    finally:
        root.destroy()


def test_interrupted_exports_leave_no_partial_file(tmp_path, monkeypatch):
    from bounty_hunter.local_cases import private_write
    from standalone.native.workspace_ui import _atomic_write_private

    target = tmp_path / "export.json"
    original = tmp_path / "settings"
    original.write_bytes(b"original")

    def interrupted(_fd):
        raise OSError("simulated disk failure")

    monkeypatch.setattr(os, "fsync", interrupted)
    with pytest.raises(OSError):
        private_write(target, "partial")
    with pytest.raises(OSError):
        _atomic_write_private(original, b"changed")
    assert original.read_bytes() == b"original"
    assert list(tmp_path.iterdir()) == [original]


def test_setup_form_skips_validation_and_does_not_read_platforms_twice(tmp_path, monkeypatch):
    ui = _workspace_ui()
    ws = tmp_path / "demo"
    assert ui.initialize_desktop_workspace(ws)["ok"]

    def unexpected(*args):
        pytest.fail("the provider form requested an extra configuration pass")

    monkeypatch.setattr(ui, "_diagnostics_for", unexpected)
    monkeypatch.setattr(ui, "read_platforms", unexpected)
    form = ui.build_provider_editor_state(ws, for_form=True)
    assert form["ok"] and form["providers"] == [] and form["missing_env"] == []
    assert not (ws / ".env").exists()


def test_integration_summary_preserves_data_and_custom_failures():
    from standalone.native.desktop import split_diagnostics

    rows = [{"level": "warn", "file": "pipeline",
             "message": f"job 'sample{i}': prompt file not found: 'jobs/sample{i}.md'"} for i in range(3)]
    keys = [{"level": "warn", "file": "routing",
             "message": f"provider '{key}' expects env var {key.upper()}_API_KEY (currently unset)"}
            for key in ("openrouter", "deepseek")]
    rows.extend(keys)
    snapshot = json.dumps(rows)
    visible, notes = split_diagnostics(rows, {"sample_routing": True})
    assert not visible and len(notes) == 2
    assert "3 job files" in notes[0] and "Clear sample providers" in notes[1]
    assert json.dumps(rows) == snapshot
    unsafe = {"level": "warn", "file": "pipeline", "message": "job 'x': prompt path refuses symlink"}
    failure = {"level": "fail", "file": "config", "message": "failed to parse configuration"}
    visible, notes = split_diagnostics(rows + [unsafe, failure], {})
    assert visible == [*keys, unsafe, failure] and len(notes) == 1


def test_desktop_empty_model_summary_does_not_enable_work(tmp_path):
    from standalone.native.desktop import split_diagnostics

    ui = _workspace_ui()
    ws = tmp_path / "new"
    assert ui.initialize_desktop_workspace(ws)["ok"]
    editor = ui.build_provider_editor_state(ws)
    visible, notes = split_diagnostics(editor["diagnostics"], editor)
    assert any("No provider selected" in note for note in notes)
    assert not any(d.get("file") == "routing" for d in visible)
    assert not _autonomy_view().readiness(editor)["ready"]
    assert editor["failures"] == 0 and editor["warnings"] == 0
    assert not ui.read_routing(ws)["providers"]


def test_health_redraw_tracks_diagnostic_changes_but_ignores_activity_log():
    from standalone.native.desktop import Desktop

    app = Desktop.__new__(Desktop)
    app.page_name = "health"
    app.status = {"diagnostics": [{"message": "one"}], "campaign": {"running": False}}
    first = app._status_signature()
    app.status.update(log_tail=["activity"], recent_tasks=[{"title": "changed"}])
    assert app._status_signature() == first
    app.status["diagnostics"][0]["message"] = "two"
    second = app._status_signature()
    assert second != first
    app.status["campaign"]["running"] = True
    assert app._status_signature() != second


def test_quick_tab_changes_coalesce_and_cancel_stale_reads():
    from types import SimpleNamespace
    from unittest.mock import Mock
    from standalone.native.desktop import Desktop

    app = Desktop.__new__(Desktop)
    pending = {}
    def after(delay, callback):
        pending[callback] = callback
        return callback

    app.root = SimpleNamespace(after=after, after_cancel=pending.pop)
    app._request_snapshot = Mock()
    app._revision = 1
    app._navigation_id = None
    for page in ("autonomy", "findings", "health"):
        app.page_name = page
        app._revision += 1
        app._queue_snapshot()
    assert len(pending) == 1
    pending.popitem()[1]()
    app._request_snapshot.assert_called_once()
    app._queue_snapshot()
    app._revision += 1
    app.page_name = "cases"
    pending.popitem()[1]()
    app._request_snapshot.assert_called_once()


@pytest.mark.skipif(find_spec("tkinter") is None, reason="host has no Tk module")
def test_surface_spring_keeps_velocity_and_tracks_elapsed_time():
    from standalone.native.surface import spring

    position, velocity = spring(0, 0, 1, .04)
    assert 0 < position < 1 and velocity > 0
    assert spring(position, velocity, 1, .04) == pytest.approx(spring(0, 0, 1, .08))
    # Retarget while moving. The control initially coasts, then reverses.
    x, v = spring(position, velocity, 0, .001)
    assert x > position and 0 < v < velocity
    x, v = spring(x, v, 0, .3)
    assert 0 < x < .001 and -.03 < v < 0


@pytest.mark.skipif(find_spec("tkinter") is None, reason="host has no Tk module")
def test_desktop_rail_keyboard_scroll_and_compact_layout(tmp_path, monkeypatch):
    import tkinter as tk
    from types import SimpleNamespace

    try:
        root = tk.Tk()
    except tk.TclError as exc:
        pytest.skip(f"Tk display unavailable: {exc}")
    monkeypatch.syspath_prepend(str(ROOT / "standalone/native"))
    import desktop
    monkeypatch.setitem(sys.modules, "workspace_ui", SimpleNamespace(
        _pref_dir=lambda: tmp_path / "preferences",
        workspace_initialized=lambda _: True,
        build_provider_editor_state=lambda _, **kwargs: {"providers": [], "roles": {}},
        read_pipeline=lambda _: {}, read_platforms=lambda _: {}))
    monkeypatch.setattr(desktop.Desktop, "_schedule_refresh", lambda self: None)
    monkeypatch.setattr(desktop.Desktop, "_queue_snapshot", lambda self, **kwargs: None)
    monkeypatch.setenv("CYBERSNIPE_REDUCED_MOTION", "1")
    errors = []
    root.report_callback_exception = lambda *args: errors.append(args)
    try:
        ui = desktop.Desktop(root, tmp_path, mode="live")
        root.geometry("960x630")
        root.update()
        rail, toolbar = ui._header, ui._toolbar
        assert rail.compact and "cases" not in vars(ui) and "scene" not in vars(ui)
        first = ui._tabs["autonomy"]
        first.focus_force()
        root.update()
        first.event_generate("<Down>")
        root.update()
        assert root.focus_get() == ui._tabs["findings"] and ui.page_name == "autonomy"
        root.focus_get().event_generate("<Down>")
        root.update()
        root.focus_get().event_generate("<Return>")
        root.update()
        assert ui.page_name == "setup" and rail.current is ui._tabs["setup"]
        assert rail.position == rail.current.index and rail.job is None
        canvas = ui.scroll.canvas
        canvas.yview_scroll(138, "units")
        root.update()
        assert canvas.canvasy(0) == 138
        ui.status = {"ready": False}
        ui._show_page("health")
        root.update()
        assert ui.scroll.canvas.canvasy(0) == 0
        ui._show_page("setup")
        root.update()
        assert ui.scroll.canvas.canvasy(0) == 138
        root.geometry("1152x790")
        root.update()
        assert not rail.compact and ui._header is rail and ui._toolbar is toolbar
        assert root.focus_get() == ui._tabs["setup"]
        assert "cases" not in vars(ui)
        ui._show_page("cases")
        root.update()
        landing = ui._empty_views["cases"]
        ui._show_page("findings")
        root.update()
        assert not landing.winfo_ismapped()
        ui._show_page("cases")
        root.update()
        assert landing.winfo_ismapped() and ui._empty_views["cases"] is landing
        ui.switch()
        root.update()
        assert not landing.winfo_exists() and "findings" not in ui._empty_views
        assert not errors
    finally:
        root.destroy()


@pytest.mark.skipif(find_spec("tkinter") is None, reason="host has no Tk module")
def test_scroll_ignores_nested_inputs_and_stops_on_unmap():
    import tkinter as tk
    from types import SimpleNamespace
    from standalone.native.surface import Scroll

    try:
        root = tk.Tk()
    except tk.TclError as exc:
        pytest.skip(f"Tk display unavailable: {exc}")
    try:
        scroll = Scroll(root, motion=True)
        canvas = tk.Canvas(root, height=140, scrollregion=(0, 0, 300, 1000), highlightthickness=0)
        canvas.pack()
        body = tk.Frame(canvas, width=300, height=1000)
        canvas.create_window(0, 0, window=body, anchor="nw")
        editor = tk.Text(body, height=2)
        editor.place(x=0, y=0)
        field = tk.Entry(body)
        field.place(x=0, y=700)
        scroll.attach(canvas)
        root.update()
        scroll.wheel(SimpleNamespace(widget=editor, num=5))
        assert scroll.page(SimpleNamespace(widget=editor), 1) is None
        assert canvas.canvasy(0) == 0 and scroll.job is None
        scroll.wheel(SimpleNamespace(widget=canvas, num=5))
        assert 0 < canvas.canvasy(0) < 48 and scroll.job
        canvas.pack_forget()
        root.update()
        assert scroll.job is None
        canvas.pack()
        root.update()
        scroll.reveal(SimpleNamespace(widget=field))
        root.update()
        assert canvas.canvasy(0) < 700 < canvas.canvasy(canvas.winfo_height())
        canvas.destroy()
        assert scroll.canvas is None
    finally:
        root.destroy()
