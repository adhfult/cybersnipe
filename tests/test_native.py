"""Native packaging contracts. Final GUI binaries also have a desktop self-test."""

import hashlib
from importlib.util import find_spec
import io
import json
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
"""
    subprocess.run([sys.executable, "-I", "-S", "-B", "-c", script], cwd=tmp_path, check=True)
