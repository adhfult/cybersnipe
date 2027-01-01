"""Exercise real desktop navigation using an offline synthetic workspace."""

import json
from pathlib import Path
import sys
from unittest.mock import Mock

import pytest

NATIVE = Path(__file__).resolve().parents[1] / "standalone/native"


def descendants(parent, kind):
    for child in parent.winfo_children():
        if isinstance(child, kind):
            yield child
        yield from descendants(child, kind)


@pytest.fixture
def window(tmp_path, monkeypatch):
    tk = pytest.importorskip("tkinter")
    monkeypatch.syspath_prepend(str(NATIVE))
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        pytest.skip(f"Tk unavailable: {exc}")
    import desktop

    class Offline(desktop.Desktop):
        def _initialized(self):
            return True

        def _queue_snapshot(self, delay=50):
            pass

        def _schedule_refresh(self):
            pass

    errors = []
    root.report_callback_exception = lambda *args: errors.append(args)
    try:
        app = Offline(root, tmp_path / "PRIVATE")
        app.status = {"database": {"state": "Example"}}
        app._show_page("cases")
        root.geometry("960x630")
        root.update()
        root.focus_force()
        root.update()
        yield app
    finally:
        root.destroy()
        assert not errors


def test_palette_keyboard_filtering_focus_and_text_integrity(window):
    import tkinter as tk
    from tkinter import ttk
    import desktop_controls as controls

    root = window.root
    field = tk.Entry(window.panel)
    field.place(x=20, y=90)
    field.insert(0, "Keep my unsaved text")
    field.icursor(4)
    field.focus_force()
    root.update()
    field.event_generate(f"<{controls.KEY}-k>")
    root.update()
    assert field.get() == "Keep my unsaved text"
    dialog = root.grab_current()
    search = next(descendants(dialog, tk.Entry))
    tree = next(descendants(dialog, ttk.Treeview))
    search.focus_force()
    root.update()
    assert tree.selection() == ("0",)
    search.event_generate("<Down>")
    assert tree.selection() == ("1",)
    search.insert(0, "not-a-command")
    search.event_generate("<Return>")
    assert not tree.get_children() and dialog.winfo_exists()
    search.event_generate("<Escape>")
    root.update()
    assert not dialog.winfo_exists() and root.focus_get() == field
    window.commands()
    root.update()
    search = next(descendants(root.grab_current(), tk.Entry))
    search.insert(0, "HeaLth open")
    search.focus_force()
    root.update()
    search.event_generate("<Return>")
    root.update()
    assert root.grab_current() is None and window._drawn_page == "health"


def test_case_commands_follow_the_visible_selection(window):
    import tkinter as tk
    import desktop_controls as controls

    def choose(query):
        window.commands()
        window.root.update()
        search = next(descendants(window.root.grab_current(), tk.Entry))
        search.insert(0, query)
        search.focus_force()
        window.root.update()
        search.event_generate("<Return>")
        window.root.update()
        assert window.root.grab_current() is None

    try:
        choose("try examples")
        search = next(descendants(window.panel, tk.Entry))
        search.insert(0, "no such case")
        window.root.update()
        names = [name for name, *_ in controls._actions(window)]
        assert "Compare pending" not in names and "Show case history" not in names
        search.delete(0, "end")
        search.insert(0, "Retention")
        window.root.update()
        choose("compare pending")
        assert [len(window.cases.book.entry(key)["history"]) for key in window.cases.book.ids] == [1, 0, 0]
        choose("case history")
        history = next(descendants(window.root, tk.Toplevel))
        assert "First recorded comparison" in next(descendants(history, tk.Text)).get("1.0", "end")
    finally:
        window.cases.close()


def test_privacy_covers_existing_contents_and_requires_confirmation(window, monkeypatch):
    import tkinter as tk
    from tkinter import messagebox
    import desktop_controls as controls

    root = window.root
    window._plain_window("PRIVATE", "PRIVATE")
    monkeypatch.setattr(messagebox, "showinfo", Mock())
    controls.hide_workspace(window)
    messagebox.showinfo.assert_called_once()
    assert window.privacy_screen is None
    next(descendants(root, tk.Toplevel)).destroy()
    root.focus_force()
    root.update()
    root.event_generate(f"<{controls.KEY}-Shift-P>")
    root.update()
    assert not window.panel.winfo_viewable() and window.privacy_screen.winfo_viewable()
    assert window._modal_open()
    labels = [w for w in descendants(root, tk.Label) if w.winfo_viewable()]
    assert all("PRIVATE" not in w["text"] for w in labels)
    window.commands()
    assert root.grab_current() is None
    root.event_generate("<F5>")
    root.update()
    assert not window.panel.winfo_viewable()
    monkeypatch.setattr(messagebox, "askyesno", Mock(side_effect=[False, True]))
    reveal = next(w for w in labels if w["text"] == "Reveal workspace")
    reveal.action()
    assert window.privacy_screen and not window.panel.winfo_viewable()
    reveal.action()
    root.update()
    assert window.panel.winfo_viewable() and window.privacy_screen is None
    assert window._drawn_page == "cases"


def test_display_preferences_reload_safely_and_preserve_edits(window, tmp_path):
    import tkinter as tk
    from tkinter import ttk
    import desktop_controls as controls

    window._draft.edits[("sample",)] = "PRIVATE"
    old = window._header
    controls.appearance(window)
    window.root.update()
    dialog = window.root.grab_current()
    next(descendants(dialog, ttk.Combobox)).current(2)
    for option in descendants(dialog, tk.Checkbutton):
        option.invoke()
    next(w for w in descendants(dialog, tk.Label) if w["text"] == "Apply").action()
    window.root.update()
    assert window.px(15) == 18 and window.contrast and window.light
    assert not window.motion and not window.scroll.motion
    assert not old.winfo_exists() and window._draft.edits[("sample",)] == "PRIVATE"
    assert controls.preferences() == {"scale": 120, "contrast": True, "light": True, "reduce_motion": True,
                                      "check_shutdown": True}
    path = tmp_path / ".cybersnipe" / "appearance.json"
    assert "PRIVATE" not in path.read_text()
    path.write_text(json.dumps({"scale": -50, "light": "false", "extra": "PRIVATE"}))
    assert controls.preferences() == {}
    path.write_text("[")
    assert controls.preferences() == {}


def test_health_reuses_only_matching_read_only_summary(window, monkeypatch):
    import tkinter as tk
    root = window.root
    window._show_page("health")
    root.update()
    canvas = window.scroll.canvas
    window._show_page("cases")
    root.update()
    assert window.scroll.canvas is None and not canvas.winfo_viewable()
    window._show_page("health")
    root.update()
    assert window.scroll.canvas is canvas and canvas.winfo_viewable()
    window._show_page("cases")
    window.status["database"]["state"] = "Changed"
    window._show_page("health")
    root.update()
    assert not canvas.winfo_exists()
    assert any(w["text"] == "Changed" for w in descendants(window.scroll.canvas, tk.Label))
    window.status["diagnostics"] = [{"level": "warn", "message": "PRIVATE"}]
    window.draw()
    root.update()
    changed = window.scroll.canvas
    window._show_page("cases")
    assert not changed.winfo_exists()
    window._show_page("health")
    monkeypatch.setattr(window, "_queue_snapshot", Mock())
    monkeypatch.setattr(window, "_fetch_status", Mock(side_effect=AssertionError))
    window.refresh()
    window._queue_snapshot.assert_called_once_with(delay=0)


def test_flight_sleeps_and_wakes_without_overriding_user_pause(window):
    if not window.motion:
        pytest.skip("System motion disabled")
    root = window.root
    flight = root._flight
    assert flight and flight.job is not None
    flight.stop()
    flight.active_until = 0
    flight.tick()
    assert flight.job is None
    root.event_generate("<Motion>", x=25, y=40)
    assert flight.job is not None
    flight.toggle(None)
    root.event_generate("<Motion>", x=28, y=42)
    assert flight.job is None
    window.switch()
    root.update()
    assert not flight.canvas.winfo_exists() and root._flight is not flight


def test_session_marker_is_exclusive_and_detects_interrupted_exit(tmp_path, monkeypatch):
    import os
    monkeypatch.syspath_prepend(str(NATIVE))
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    from performance import SessionMarker

    path = tmp_path / ".cybersnipe" / "desktop-session"
    first, second = SessionMarker(), SessionMarker()
    assert not path.exists()
    first.start()
    assert first.file is not None and first.interrupted is None
    second.start()
    assert second.file is None and second.interrupted is None
    os.close(first.file)  # Simulate process termination before the clean-exit callback.
    second.start()
    assert second.interrupted is True
    second.close()
    second.start()
    assert second.interrupted is False
    second.close()
    assert path.read_bytes() == b"0"
    path.write_bytes(b"unrelated")
    second.start()
    assert second.file is None and path.read_bytes() == b"unrelated"
