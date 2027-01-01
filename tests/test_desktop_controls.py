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
    # Unit tests must never connect to a developer's desktop accessibility bus.
    monkeypatch.delenv("DBUS_SESSION_BUS_ADDRESS", raising=False)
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


def test_spend_details_fit_and_show_current_snapshot_on_parked_health(window):
    import tkinter as tk

    window.scale = 120
    window.status["spend_report"] = {"label": "<$0.01", "text": "Before"}
    window._show_page("health")
    window.root.update()
    canvas = window.scroll.canvas
    button = next(w for w in descendants(canvas, tk.Label) if w["text"] == "Daily spend")
    assert button.winfo_width() == button.winfo_reqwidth()
    assert any(w["text"] == "<$0.01" for w in descendants(canvas, tk.Label))
    window._show_page("cases")
    window.status["spend_report"] = {"label": "<$0.01", "text": "New snapshot"}
    window._show_page("health")
    window.root.update()
    assert canvas is window.scroll.canvas
    button.focus_force()
    button.event_generate("<space>")
    window.root.update()
    dialog = next(descendants(window.root, tk.Toplevel))
    text = next(descendants(dialog, tk.Text))
    assert text.get("1.0", "end-1c") == "New snapshot" and text["state"] == "disabled"
    text.event_generate("<Escape>")
    window.root.update()
    assert not dialog.winfo_exists()


def test_flight_rests_until_explicit_replay_and_respects_user_pause(window):
    import tkinter as tk
    import surface

    if not window.motion:
        pytest.skip("System motion disabled")
    root = window.root
    sky = next(c for c in descendants(root, tk.Canvas) if c.find_withtag("bird"))

    def wait():
        root.after(160, root.quit)
        root.mainloop()

    window.flight_time = surface._CIRCUIT - .01
    wait()
    assert window.flight_time == surface._CIRCUIT
    root.event_generate("<Motion>", x=25, y=40)
    sky.event_generate("<Motion>", x=40, y=20)
    window._show_page("health")
    root.update()
    window._show_page("cases")
    wait()
    assert sky.winfo_viewable() and window.flight_time == surface._CIRCUIT
    sky.event_generate("<Button-1>")
    wait()
    assert 0 < window.flight_time < surface._CIRCUIT
    sky.event_generate("<Button-1>")
    paused = window.flight_time
    root.event_generate("<Motion>", x=28, y=42)
    window.switch()
    wait()
    assert not sky.winfo_exists() and window.flight_paused and window.flight_time == paused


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


def test_accessibility_is_optional_without_bus_or_bindings(window, monkeypatch):
    from bounty_hunter import desktop_accessibility as a11y

    assert a11y.install(window) is None
    monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", "test-only")
    monkeypatch.setitem(sys.modules, "accesskit", None)
    assert a11y.install(window) is None


def test_accessibility_describes_only_explicitly_named_safe_text(window, monkeypatch):
    import tkinter as tk
    from tkinter import ttk
    from bounty_hunter.desktop_accessibility import _describe

    for widget in (tk.Entry(window.panel, show="*"), ttk.Entry(window.panel, show="*"),
                   ttk.Combobox(window.panel, show="*")):
        widget.accessible_name = "Masked input"
        widget.insert(0, "PRIVATE")
        monkeypatch.setattr(widget, "get", Mock(side_effect=AssertionError("Read masked text")))
        assert _describe(widget) == ("PASSWORD_INPUT", "Masked input", "")
    text = tk.Text(window.panel)
    text.insert("1.0", "PRIVATE")
    assert _describe(text) is None
    field = tk.Entry(window.panel)
    field.insert(0, "Example")
    assert _describe(field) == ("TEXT_INPUT", "Text field", "")
    field.accessible_name = "Search"
    assert _describe(field) == ("TEXT_INPUT", "Search", "Example")


@pytest.fixture
def bridge(window, monkeypatch):
    if sys.platform != "linux":
        pytest.skip("AccessKit Unix bridge")
    ak = pytest.importorskip("accesskit")
    from bounty_hunter import desktop_accessibility as a11y

    # Real nodes and Tk widgets, with no D-Bus connection.
    monkeypatch.setattr(ak.unix, "Adapter", Mock())
    monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", "test-only")
    installed = a11y.install(window)
    assert installed is not None
    return installed


def test_accessibility_tree_focus_roles_and_disabled_actions(window, bridge):
    import tkinter as tk
    from tkinter import ttk

    root, ak = window.root, bridge.ak
    enabled = tk.BooleanVar(root, True)
    check = tk.Checkbutton(window.panel, variable=enabled, text="Synthetic option")
    check.place(x=10, y=10)
    field = tk.Entry(window.panel, state="disabled")
    field.place(x=10, y=50)
    choice = ttk.Combobox(window.panel)
    choice.state(["disabled"])
    choice.place(x=10, y=130)
    disabled = window.button(window.panel, "Unavailable", Mock(), enabled=False, side=None)
    disabled.place(x=10, y=90)
    check.focus_force()
    root.update()
    bridge.active = True
    bridge.refresh()
    # The callback runs under the adapter lock. A later Tk change must not
    # alter this snapshot or cause the callback to read Tk again.
    snapshot = bridge.adapter.update_if_active.call_args.args[0]
    enabled.set(False)
    tree = snapshot()
    nodes = dict(tree.nodes)
    option = nodes[tree.focus]
    assert option.role == ak.Role.CHECK_BOX and option.label == "Synthetic option"
    assert option.toggled == ak.Toggled.TRUE and option.supports_action(ak.Action.CLICK)
    for widget in (disabled, field, choice):
        node = nodes[widget._access_id]
        assert node.is_disabled, widget.winfo_class()
        assert not node.supports_action(ak.Action.FOCUS)
        assert not node.supports_action(ak.Action.CLICK)
        bridge.perform(widget._access_id, True)
        assert root.focus_get() is check
    disabled.action.assert_not_called()
    bridge.perform(tree.focus, True)
    root.update()
    assert enabled.get()


def test_accessibility_revalidates_actions_after_ui_changes(window, bridge, monkeypatch):
    import desktop_controls as controls

    root = window.root
    clicked = Mock()
    button = window.button(window.panel, "Local test", clicked, side=None)
    button.place(x=10, y=10)
    root.update()
    bridge.tree(root, root, root.focus_get())
    key = button._access_id
    bridge.perform(key, False)
    assert root.focus_get() is button
    clicked.assert_not_called()
    bridge.perform(key, True)
    clicked.assert_called_once()
    clicked.reset_mock()

    # A local action ID can outlive the view which first advertised it.
    with monkeypatch.context() as patch:
        patch.setattr(window, "_drawn_page", "other")
        bridge.perform(key, True)
        clicked.assert_not_called()
        snapshot = bridge.tree(root, root, root.focus_get())
        assert not dict(snapshot.nodes)[key].supports_action(bridge.ak.Action.CLICK)

    button.configure(state="disabled")
    bridge.perform(key, True)
    clicked.assert_not_called()
    button.configure(state="normal")
    button.place_forget()
    root.update()
    bridge.perform(key, True)
    clicked.assert_not_called()
    button.place(x=10, y=10)
    root.update()
    window.commands()
    root.update()
    modal = root.grab_current()
    assert modal and button.winfo_viewable()
    bridge.perform(key, True)
    clicked.assert_not_called()
    assert root.focus_get().winfo_toplevel() is modal
    modal.event_generate("<Escape>")
    root.update()
    controls.hide_workspace(window)
    root.update()
    assert window.privacy_screen and not button.winfo_viewable()
    bridge.perform(key, True)
    clicked.assert_not_called()
    covered = bridge.tree(bridge._window(), root, root.focus_get())
    assert key not in dict(covered.nodes)
    assert dict(covered.nodes)[covered.focus].label == "Reveal workspace"
    bridge.perform(key, True)
    clicked.assert_not_called()
