"""Deterministic desktop resource checks. Wall clock targets run in the benchmark."""

from pathlib import Path
import subprocess
from types import SimpleNamespace
import sys

import pytest

from tools import bench_desktop


def test_file_choosers_and_editor_load_on_demand():
    pytest.importorskip("tkinter")
    source = Path(__file__).resolve().parents[1]
    code = """
import sys
sys.path[:0] = sys.argv[1:]
import desktop
desktop._load_tk()
import case_view
assert {"tkinter.filedialog", "tkinter.simpledialog", "case_dialogs"}.isdisjoint(sys.modules)
from unittest.mock import patch
dummy = object()
with patch("case_dialogs.editor") as editor:
    case_view.Cases.edit(dummy)
    editor.assert_called_once_with(dummy, None, editing=False)
"""
    subprocess.run([sys.executable, "-I", "-S", "-c", code,
                    str(source / "standalone/native"), str(source / "src")], check=True)


def test_target_results_distinguish_missing_data_and_slow_tails():
    report = {key: {stat: limit} for key, (stat, limit) in bench_desktop.TARGETS.items()}
    assert all(item["passed"] for item in bench_desktop._targets(report).values())
    report["startup_ms"] = {"median": 20, "p95": 2001}
    report["cases_ms"] = {"median": 10, "p95": 101}
    del report["peak_rss_mib"]
    results = bench_desktop._targets(report)
    assert results["startup_ms"]["passed"] is False
    assert results["cases_ms"]["passed"] is False
    assert results["health_ms"]["passed"] is True
    assert results["peak_rss_mib"]["passed"] is None


@pytest.fixture
def display(monkeypatch):
    tk = pytest.importorskip("tkinter")
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "standalone/native"))
    try:
        root = tk.Tk()
    except tk.TclError as error:
        pytest.skip(f"Tk display unavailable: {error}")
    try:
        root.configure(bg="#112233")
        yield root
    finally:
        root.destroy()


def test_hover_frames_release_images_and_leave_shared_buttons_unchanged(display):
    import surface

    ui = SimpleNamespace(root=display, family="TkDefaultFont", px=int, scale=100, motion=True,
                         light=False, soft="#112233", card="#8899aa", accent="#aabbcc",
                         hover="#99aabb", edge="#445566", fg="#ffffff")
    a, b = [surface.Pill(ui, display, "Example", lambda: None) for _ in range(2)]
    assert a.photo is b.photo
    before = set(display.image_names())
    a.value = 0.5
    a.paint()
    assert a.photo is not b.photo
    assert bench_desktop._hover(display, surface) == 2
    assert a.photo is b.photo
    assert set(display.image_names()) == before


def test_hover_measurement_is_optional_in_isolated_runs(display):
    row = bench_desktop._run(1, 15, 10, exercise_hover=True)
    assert row["buttons"] > 0
    assert row["startup_ms"] > 0 and row["startup_cpu_ms"] > 0
    if sys.platform in ("linux", "darwin", "win32") and row["peak_rss_mib"] is not None:
        assert 0 < row["welcome_peak_rss_mib"] <= row["peak_rss_mib"] <= row["hover_peak_rss_mib"]
