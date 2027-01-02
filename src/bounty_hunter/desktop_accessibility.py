"""Expose visible Tk controls to the Linux accessibility bus via AccessKit."""

import os
import re
import socket
import sys
import tkinter as tk
from tkinter import ttk


def install(ui):
    if sys.platform != "linux" or not os.getenv("DBUS_SESSION_BUS_ADDRESS"):
        return None
    try:
        import accesskit
        return Bridge(ui, accesskit)
    except (ImportError, OSError, RuntimeError, tk.TclError):
        return None


def _children(parent):
    for child in parent.winfo_children():
        if not isinstance(child, tk.Toplevel) and child.winfo_viewable():
            yield child
            yield from _children(child)


def _describe(widget):
    """Return role, name, value. Never read masked fields or unnamed text buffers."""
    name = getattr(widget, "accessible_name", "")
    if isinstance(widget, tk.Label):
        text = str(widget["text"])
        if text:
            return ("BUTTON" if hasattr(widget, "action") else "LABEL", text, "")
    elif isinstance(widget, tk.Canvas):
        if hasattr(widget, "title") and hasattr(widget, "index"):
            return "BUTTON", widget.itemcget(widget.title, "text"), ""
        if str(widget.cget("takefocus")) == "1":
            return "BUTTON", "Pause or replay bird animation", ""
    elif isinstance(widget, tk.Checkbutton):
        return "CHECK_BOX", str(widget["text"]), ""
    elif isinstance(widget, (tk.Entry, ttk.Entry)):
        if widget["show"]:
            return "PASSWORD_INPUT", name or "Private field", ""
        if isinstance(widget, ttk.Combobox):
            return "COMBO_BOX", name or "Selection", widget.get()
        return "TEXT_INPUT", name or "Text field", widget.get() if name else ""
    elif isinstance(widget, tk.Text) and name:
        return "MULTILINE_TEXT_INPUT", name, widget.get("1.0", "end-1c")
    elif isinstance(widget, (tk.Listbox, ttk.Treeview)) and name:
        if isinstance(widget, tk.Listbox):
            row = widget.curselection()
            item = widget.get(row[0]) if row else ""
        else:
            row = widget.selection()
            item = " ".join(widget.item(row[0], "values")).strip() if row else ""
        return "LIST_BOX", f"{name}, {item}" if item else f"{name}, no selection", ""


def _selection(widget, value):
    """Return selection endpoints in Python code points, including on Tcl 8.6."""
    if isinstance(widget, tk.Text):
        def offset(index):
            return min(len(value), len(widget.get("1.0", index)))
        selection = widget.tag_ranges("sel")
    else:
        def offset(index):
            position = widget.index(index)
            if widget.index("end") == len(value):
                return position
            # Older Tcl builds count a non-BMP character as two units.
            return len(widget.tk.call("string", "range", value, 0, position - 1))
        selection = ("sel.first", "sel.last") if widget.selection_present() else ()
    cursor = offset("insert")
    if not selection:
        return cursor, cursor
    start, end = map(offset, selection[:2])
    return (end, start) if cursor == start else (start, end)


def _disabled(widget):
    if str(widget.cget("takefocus")) == "0":
        return True
    if isinstance(widget, ttk.Widget):
        return widget.instate(("disabled",))
    # A read-only text document is still selectable and keyboard scrollable.
    return not isinstance(widget, tk.Text) and str(widget["state"]) == "disabled"


def _initial(ak):
    update = ak.TreeUpdate(0)
    update.tree = ak.Tree(0)
    update.tree.toolkit_name = "Tk"
    root = ak.Node(ak.Role.WINDOW)
    root.set_label("CyberSnipe")
    update.nodes.append((0, root))
    return update


class Bridge:
    """AccessKit runs callbacks on a worker. Keep all Tk work on its own thread."""

    def __init__(self, ui, ak):
        self.ui, self.root, self.ak = ui, ui.root, ak
        self.nodes = {}
        self.active = False
        self.pending = None
        self.counter = 0
        # A local datagram wakes Tcl only when a reader connects or sends an
        # action. Never poll or call Tk while AccessKit holds its tree lock.
        self.reader, sender = socket.socketpair(type=socket.SOCK_DGRAM)
        self.sender = sender
        sender.setblocking(False)

        def send(data):
            try:
                sender.send(data)
            except OSError:
                pass  # Window closed or the action queue is full.

        def activate():
            send(b"start")
            return _initial(ak)

        def action(request):
            if request.action in (ak.Action.FOCUS, ak.Action.CLICK):
                kind = b"c" if request.action == ak.Action.CLICK else b"f"
                send(kind + str(request.target).encode("ascii"))

        self.adapter = ak.unix.Adapter(activate, action, lambda: send(b"stop"))
        self.root.createfilehandler(self.reader, tk.READABLE, self.receive)
        self.root.bind("<Destroy>", self.close, add="+")
        self.bound = False

    def close(self, event):
        if event.widget is not self.root:
            return
        self.active = False
        if self.pending is not None:
            self.root.after_cancel(self.pending)
        self.root.deletefilehandler(self.reader)
        self.sender.close()
        self.reader.close()
        self.nodes.clear()
        self.adapter = None

    def receive(self, source, _mask):
        data = source.recv(64)
        if data == b"start":
            self.active = True
            if not self.bound:
                self.bound = True
                for name in ("Map", "Unmap", "Configure", "FocusIn", "FocusOut", "KeyRelease", "ButtonRelease",
                             "<TreeviewSelect>", "<ListboxSelect>", "<ComboboxSelected>"):
                    self.root.bind_all(f"<{name}>", self.schedule, add="+")
        elif data == b"stop":
            self.nodes.clear()
            self.active = False
        elif self.active:
            self.perform(int(data[1:]), data.startswith(b"c"))
        self.schedule()

    def _window(self):
        if self.ui.privacy_screen is not None:
            return self.ui.privacy_screen
        focused = self.root.focus_get()
        return self.root.grab_current() or (focused.winfo_toplevel() if focused else self.root)

    def perform(self, key, click):
        widget = self.nodes.get(key)
        if widget is None or not widget.winfo_exists() or not widget.winfo_viewable():
            return
        # A modal, a covered workspace or a redraw can invalidate queued input.
        try:
            if widget not in _children(self._window()):
                return
        except (KeyError, tk.TclError):
            return
        role, _, _ = _describe(widget) or ("", "", "")
        if role in ("", "LABEL") or _disabled(widget):
            return
        widget.focus_set()
        if click and self._clickable(widget, role):
            widget.event_generate("<space>")

    def _clickable(self, widget, role):
        if role not in ("BUTTON", "CHECK_BOX"):
            return False
        return (widget.winfo_toplevel() is not self.root or self.ui.privacy_screen is not None
                or self.ui._drawn_page in ("welcome", "cases", "health", "go-live")
                or self.ui.mode == "demo")

    def schedule(self, event=None):
        if self.active and self.pending is None:
            self.pending = self.root.after(12, self.refresh)

    def refresh(self):
        self.pending = None
        if not self.active:
            return
        try:
            scope = self._window()
            window = scope.winfo_toplevel()
            focus = self.root.focus_get()
            bounds = self._rect(window, 0, 0)
            self.adapter.set_root_window_bounds(bounds, bounds)
            self.adapter.update_window_focus_state(focus is not None)
            update = self.tree(scope, window, focus)
            self.adapter.update_if_active(lambda: update)
        except (KeyError, tk.TclError):
            # Native popups such as a combobox list can temporarily own focus.
            return

    def _rect(self, widget, x, y):
        left, top = widget.winfo_rootx() - x, widget.winfo_rooty() - y
        return self.ak.Rect(left, top, left + widget.winfo_width(), top + widget.winfo_height())

    def _text_run(self, update, widget, node, value):
        """AccessKit needs a text run for AT-SPI character and caret queries."""
        ak = self.ak
        key = widget._text_run_id
        run = ak.Node(ak.Role.TEXT_RUN)
        run.set_value(value)
        run.set_bounds(node.bounds)
        widths = b"\x01" * len(value) if value.isascii() else bytes(len(c.encode()) for c in value)
        run.set_character_lengths(widths)
        run.set_word_lengths(bytes(len(s) for s in re.findall(r"\w{1,255}|\W{1,255}", value)))
        start, end = _selection(widget, value)
        node.set_text_selection(ak.TextSelection(ak.TextPosition(key, start), ak.TextPosition(key, end)))
        node.push_child(key)
        update.nodes.append((key, run))

    def tree(self, scope, window, focus):
        ak = self.ak
        update = ak.TreeUpdate(0)
        root = ak.Node(ak.Role.WINDOW)
        root.set_label(window.title())
        x, y = window.winfo_rootx(), window.winfo_rooty()
        root.set_bounds(self._rect(window, x, y))
        visible = {}
        for widget in _children(scope):
            item = _describe(widget)
            if not item:
                continue
            role, name, value = item
            # Once a modal or privacy screen removes a node, Orca marks its
            # ID defunct. Reusing it on return silently loses the focus event.
            if self.nodes.get(getattr(widget, "_access_id", None)) is not widget:
                self.counter += 1
                widget._access_id = self.counter
                widget._text_run_id = None
            key = widget._access_id
            visible[key] = widget
            node = ak.Node(getattr(ak.Role, role))
            node.set_bounds(self._rect(widget, x, y))
            node.set_label(name)
            if role == "LABEL":
                node.set_value(name)
            elif _disabled(widget):
                node.set_disabled()
            else:
                node.add_action(ak.Action.FOCUS)
                if self._clickable(widget, role):
                    node.add_action(ak.Action.CLICK)
            if role == "CHECK_BOX":
                checked = str(widget.getvar(widget["variable"])) == str(widget["onvalue"])
                node.set_toggled(ak.Toggled.TRUE if checked else ak.Toggled.FALSE)
            if value:
                node.set_value(value)
            if role in ("TEXT_INPUT", "MULTILINE_TEXT_INPUT") and getattr(widget, "accessible_name", ""):
                if widget._text_run_id is None:
                    self.counter += 1
                    widget._text_run_id = self.counter
                self._text_run(update, widget, node, value)
            else:
                widget._text_run_id = None
            if role == "COMBO_BOX" and value:
                node.set_description(value)
            if role == "MULTILINE_TEXT_INPUT" and widget["state"] == "disabled":
                node.set_read_only()
            if widget is focus:
                update.focus = key
            root.push_child(key)
            update.nodes.append((key, node))
        update.nodes.append((0, root))
        self.nodes = visible
        return update
