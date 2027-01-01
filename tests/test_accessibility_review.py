"""Screen-reader focus regressions with a temporary local Tk surface."""
import sys
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from tools.check_desktop_atspi import _announced, _tab_to


def test_orca_must_announce_the_focused_control_with_the_right_role():
    focus = "FOCUS MANAGER: Locus of focus is [button: 'About & Feedback']"
    speech = "SPEECH: Speak [About & Feedback, {'established': 'False'}, button, PAUSE]"
    assert _announced(focus + "\n" + speech, "Return", "About & Feedback")
    for chunk in (focus, speech, focus + "\n" + speech.replace("button,", "frame,"),
                  focus + "\n" + speech.replace("About & Feedback", "About & Feedback dialog"),
                  "Ignoring defunct object: [button: 'About & Feedback']\n" + speech):
        assert not _announced(chunk, "Return", "About & Feedback")


@pytest.fixture
def local_view(monkeypatch):
    tk = pytest.importorskip("tkinter")
    if sys.platform != "linux":
        pytest.skip("Linux AT-SPI bridge")
    ak = pytest.importorskip("accesskit")
    from bounty_hunter.desktop_accessibility import Bridge

    monkeypatch.setattr(ak.unix, "Adapter", Mock())
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        pytest.skip(f"Tk display unavailable: {exc}")
    ui = SimpleNamespace(root=root, privacy_screen=None, _drawn_page="welcome", mode="demo")
    try:
        bridge = Bridge(ui, ak)
        root.update()
        root.focus_force()
        yield ui, bridge
    finally:
        root.destroy()


def test_restored_focus_gets_fresh_identity_without_reviving_queued_clicks(local_view):
    import tkinter as tk

    ui, bridge = local_view
    root = ui.root
    button = tk.Label(root, text="About & Feedback", takefocus=True)
    button.action = Mock()
    button.bind("<space>", button.action)
    button.pack()
    root.update()
    assert _tab_to(root, "About & Feedback")
    old = bridge.tree(root, root, root.focus_get()).focus
    assert old and bridge.tree(root, root, button).focus == old

    modal = tk.Toplevel(root)
    tk.Label(modal, text="Dialog").pack()
    root.update()
    covered = bridge.tree(modal, modal, None)
    assert old not in dict(covered.nodes)
    modal.destroy()
    button.focus_force()
    root.update()
    restored = bridge.tree(root, root, root.focus_get())
    assert restored.focus and restored.focus != old
    assert dict(restored.nodes)[restored.focus].label == "About & Feedback"
    bridge.perform(old, True)
    button.action.assert_not_called()
    bridge.perform(restored.focus, True)
    button.action.assert_called_once()
    assert not _tab_to(root, "Not present")


def test_read_only_document_exposes_unicode_text_and_selection(local_view):
    import tkinter as tk

    ui, bridge = local_view
    field = tk.Text(ui.root)
    field.accessible_name = "Example report"
    value = "Monthly cost · €12\n" + "w" * 300
    field.insert("1.0", value)
    field.tag_add("sel", "2.0", "2.3")
    field.mark_set("insert", "2.3")
    field.configure(state="disabled")
    field.pack()
    ui.root.update()
    tree = bridge.tree(ui.root, ui.root, field)
    nodes = dict(tree.nodes)
    doc = nodes[tree.focus]
    assert doc.is_read_only
    run, = doc.children
    text = nodes[run]
    assert text.role == bridge.ak.Role.TEXT_RUN and text.value == value
    assert sum(text.character_lengths) == len(value.encode())
    assert sum(text.word_lengths) == len(value)
    first = value.index("\n") + 1
    assert doc.text_selection.anchor.node == run
    assert doc.text_selection.anchor.character_index == first
    assert doc.text_selection.focus.character_index == first + 3


def test_masked_or_unnamed_entry_cannot_expose_text_run(local_view, monkeypatch):
    import tkinter as tk

    ui, bridge = local_view
    field = tk.Entry(ui.root)
    field.insert("end", "Sample")
    field.pack()
    ui.root.update()
    tree = bridge.tree(ui.root, ui.root, field)
    assert not dict(tree.nodes)[tree.focus].children
    field.accessible_name = "Named entry"
    tree = bridge.tree(ui.root, ui.root, field)
    run, = dict(tree.nodes)[tree.focus].children
    assert dict(tree.nodes)[run].value == "Sample"
    with monkeypatch.context() as patch:
        field.configure(show="*")
        patch.setattr(field, "get", Mock(side_effect=AssertionError("Masked value read")))
        covered = bridge.tree(ui.root, ui.root, field)
        assert run not in dict(covered.nodes)
        assert not dict(covered.nodes)[covered.focus].children
    field.configure(show="")
    restored = bridge.tree(ui.root, ui.root, field)
    assert run not in dict(restored.nodes)


@pytest.mark.parametrize("method", ["Escape", "WM_DELETE_WINDOW"])
def test_closing_a_report_restores_keyboard_focus(local_view, method):
    from standalone.native import desktop

    ui, _ = local_view
    tk = desktop._load_tk()
    ui.card, ui.fg, ui.family, ui.px = "white", "black", "Sans", int
    button = tk.Label(ui.root, text="View report", takefocus=True)
    button.pack()
    ui.root.update()
    button.focus_force()
    ui.root.update()
    desktop.Desktop._plain_window(ui, "Example report", "Example data")
    ui.root.update()
    text = ui.root.focus_get()
    assert isinstance(text, tk.Text)
    window = text.winfo_toplevel()
    if method == "Escape":
        text.event_generate("<Escape>")
    else:
        window.tk.call(window.protocol("WM_DELETE_WINDOW"))
    ui.root.update()
    assert ui.root.focus_get() is button
    assert not window.winfo_exists()
