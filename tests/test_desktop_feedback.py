"""Desktop reports are reviewed locally and never embedded in a GitHub URL."""

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock
import webbrowser

import pytest

NATIVE = Path(__file__).resolve().parents[1] / "standalone/native"


def test_session_export_allows_only_bounded_measurements(monkeypatch):
    pytest.importorskip("tkinter")
    monkeypatch.syspath_prepend(str(NATIVE))
    from case_dialogs import _measurements

    assert _measurements(SimpleNamespace()) == {}
    sample = {"stall_count": 3, "peak_rss_mib": 14.2, "startup_ms": "PRIVATE",
              "navigation_p95_ms": float("inf"), "render_p95_ms": float("nan"),
              "max_lag_ms": -1, "render_samples": True, "cpu_percent": 10**20, "extra": 123}
    ui = SimpleNamespace(performance=SimpleNamespace(snapshot=lambda: sample))
    assert _measurements(ui) == {"stall_count": 3, "peak_rss_mib": 14.2}


def _widgets(parent, kind):
    for child in parent.winfo_children():
        if isinstance(child, kind):
            yield child
        yield from _widgets(child, kind)


def test_feedback_previews_preserve_edits_and_send_nothing(tmp_path, monkeypatch):
    tk = pytest.importorskip("tkinter")
    from tkinter import filedialog, messagebox, ttk

    try:
        root = tk.Tk()
    except tk.TclError as exc:
        pytest.skip(f"Tk display unavailable: {exc}")
    monkeypatch.syspath_prepend(str(NATIVE))
    import desktop

    def click(title):
        button = next(w for w in _widgets(dialog, tk.Label) if w["text"] == title)
        button.action()
        root.update()

    def preview():
        box, = _widgets(dialog, tk.Text)
        assert box["state"] == "disabled"
        return box.get("1.0", "end-1c")

    errors = []
    root.report_callback_exception = lambda *args: errors.append(args)
    browser = Mock(return_value=True)
    monkeypatch.setattr(webbrowser, "open_new_tab", browser)
    monkeypatch.setattr(messagebox, "showinfo", Mock())
    monkeypatch.setattr(messagebox, "showerror", Mock())
    monkeypatch.setattr(messagebox, "askyesno", Mock(return_value=False))
    path = tmp_path / "report.json"
    monkeypatch.setattr(filedialog, "asksaveasfilename", Mock(return_value=str(path)))
    monkeypatch.setenv("CYBERSNIPE_REDUCED_MOTION", "1")
    try:
        ui = desktop.Desktop(root, tmp_path / "PRIVATE", mode="demo")
        ui.status = {"config": {"warnings": 2}, "log_tail": ["PRIVATE"]}
        measurements = {"startup_ms": 44.8, "other": "PRIVATE"}
        monkeypatch.setattr(ui.performance, "snapshot", lambda: measurements)
        ui.about(diagnostics=True)
        root.update()
        dialog = next(_widgets(root, tk.Toplevel))
        dialog.geometry("390x330")
        copied = Mock()
        monkeypatch.setattr(dialog, "clipboard_clear", Mock())
        monkeypatch.setattr(dialog, "clipboard_append", copied)
        assert "performance" not in json.loads(preview())
        next(_widgets(dialog, tk.Checkbutton)).invoke()
        assert json.loads(preview())["performance"] == {"startup_ms": 44.8}
        click("Feedback")
        click("Preview")
        messagebox.showerror.assert_called_once()
        area = next(_widgets(dialog, ttk.Combobox))
        area.set("Desktop")
        values = ["Change theme", "Readable controls", "Clipped text"]
        for box, value in zip(_widgets(dialog, tk.Text), values, strict=True):
            box.insert("1.0", value)
        click("Preview")
        assert json.loads(preview()) == {"format": "cybersnipe-feedback-1", "area": "Desktop",
                                         "steps": values[0], "expected": values[1], "actual": values[2]}
        click("Edit")
        assert next(_widgets(dialog, ttk.Combobox)).get() == "Desktop"
        assert [w.get("1.0", "end-1c") for w in _widgets(dialog, tk.Text)] == values
        click("Preview")
        next(_widgets(dialog, tk.Checkbutton)).invoke()
        text = preview()
        assert "PRIVATE" not in text
        assert json.loads(text)["diagnostics"]["performance"] == {"startup_ms": 44.8}
        assert json.loads(text)["diagnostics"]["configuration_warnings"] == 2
        measurements["startup_ms"] = 99
        copied.assert_not_called()
        click("Copy")
        copied.assert_called_once_with(text)
        browser.assert_not_called()
        click("Open public bug form")
        browser.assert_called_once_with("https://github.com/adhfult/cybersnipe/issues/new?template=bug_report.yml")
        browser.return_value = False
        messagebox.showerror.reset_mock()
        click("Open public bug form")
        messagebox.showerror.assert_called_once()
        assert "Clipped text" not in str(messagebox.showerror.call_args)
        assert preview() == text and not path.exists()
        click("Save feedback")
        assert path.read_text(encoding="utf-8") == text
        ui.quick_start()
        root.update()
        dialog = next(_widgets(root, tk.Toplevel))
        click("Feedback")
        next(_widgets(dialog, tk.Text)).insert("1.0", "Still editing")
        click("Cancel")
        messagebox.askyesno.assert_called_once()
        assert dialog.winfo_exists()
        assert not errors
    finally:
        root.destroy()


def test_history_keyboard_details_clear_and_disable(tmp_path, monkeypatch):
    tk = pytest.importorskip("tkinter")
    from tkinter import messagebox
    from bounty_hunter.core.desktop_history import read_history, history_path

    monkeypatch.syspath_prepend(str(NATIVE))
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.setenv("CYBERSNIPE_REDUCED_MOTION", "1")
    monkeypatch.setattr(messagebox, "askyesno", Mock(side_effect=[False, True, True]))
    monkeypatch.setattr(messagebox, "showerror", Mock())
    import desktop
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        pytest.skip(f"Tk display unavailable: {exc}")

    def click(name):
        button = next(w for w in _widgets(dialog, tk.Label) if w["text"] == name)
        assert button.winfo_viewable()
        button.action()
        root.update()

    errors = []
    root.report_callback_exception = lambda *args: errors.append(args)
    try:
        ui = desktop.Desktop(root, tmp_path / "PRIVATE")
        ui.about()
        root.update()
        dialog = root.grab_current()
        dialog.geometry("390x330")
        root.update()
        click("History")
        assert not history_path().exists()
        click("Enable history")
        click("Sample now")
        box, = _widgets(dialog, tk.Listbox)
        assert box.size() == 2 and box.accessible_name
        box.focus_force()
        root.update()
        box.event_generate("<Down>")
        root.update()
        assert box.curselection() == (1,)
        assert any("Session age" in label["text"] for label in _widgets(dialog, tk.Label))
        assert "PRIVATE" not in history_path().read_text()
        click("Clear")
        assert len(read_history()) == 2
        click("Clear")
        assert read_history() == () and history_path().is_file()
        click("Disable & erase")
        assert not history_path().exists()
        messagebox.showerror.assert_not_called()
        assert not errors
    finally:
        root.destroy()
