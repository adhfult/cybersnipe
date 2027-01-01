"""Window-scoped desktop shortcuts, appearance and screen-sharing controls."""

import json
from pathlib import Path
import sys
import tkinter as tk
from tkinter import font, messagebox, ttk


MOD = "Cmd" if sys.platform == "darwin" else "Ctrl"
KEY = "Command" if sys.platform == "darwin" else "Control"
SCALES = (100, 110, 120)


def preferences():
    """Only read known desktop preferences. Ignore unknown, malformed or oversized files."""
    try:
        folder = Path.home() / ".cybersnipe"
        if not folder.is_dir() or folder.is_symlink():
            return {}
        import workspace_ui
        if not hasattr(workspace_ui, "_read_regular_bytes"):
            return {}
        values = json.loads(workspace_ui._read_regular_bytes(folder / "appearance.json", 1024))
    except (ImportError, OSError, ValueError, RuntimeError):
        return {}
    if not isinstance(values, dict):
        return {}
    result = {k: values[k] for k in ("light", "contrast", "reduce_motion", "check_shutdown") if type(values.get(k)) is bool}
    if type(values.get("scale")) is int and values["scale"] in SCALES:
        result["scale"] = values["scale"]
    return result


def save_preferences(values):
    import workspace_ui
    folder = workspace_ui._pref_dir()
    workspace_ui._ensure_private_dir(folder)
    workspace_ui._atomic_write_private(folder / "appearance.json", json.dumps(values).encode())


def install(ui):
    root = ui.root
    ui.privacy_screen = None
    ui.command_label = f"Commands   {MOD}+K"

    def run(action):
        def invoke(_):
            if ui.privacy_screen is None and not ui._modal_open():
                action()
            return "break"
        return invoke

    # On X11 Tk otherwise runs "delete to end of line" before the window shortcut.
    if KEY == "Control":
        for cls in ("Entry", "Text", "TEntry", "TCombobox"):
            root.unbind_class(cls, "<Control-k>")

    for key, action in ((f"<{KEY}-k>", ui.commands), (f"<{KEY}-comma>", lambda: appearance(ui)),
                        (f"<{KEY}-Shift-P>", lambda: hide_workspace(ui)), ("<F1>", ui.guide),
                        ("<F5>", ui.refresh), (f"<{KEY}-r>", ui.refresh)):
        root.bind(key, run(action))


def _actions(ui):
    yield "Hide workspace for screen sharing", f"{MOD}+Shift+P", "privacy screen", lambda: hide_workspace(ui)
    yield "Appearance & accessibility", f"{MOD}+,", "contrast motion size text zoom", lambda: appearance(ui)
    if ui.mode == "live" and ui._drawn_page != "welcome":
        yield "Daily spend", "", "cost router usage providers price USD", ui.spend_details
        yield "Monthly statements", "", "spend chart invoice export csv history", ui.statements
        for key, name, _ in ui.surface._SECTIONS:
            yield "Open " + name, "", "navigate page", lambda page=key: ui._show_page(page)
    elif ui.mode == "demo":
        yield "Home", "", "navigate", lambda: ui.navigate("home")
        yield "Open Cases", "", "navigate", lambda: ui.navigate("cases")
    if (ui._drawn_page if ui.mode == "live" else ui.view) == "cases":
        cases = ui.cases
        yield "Open case or project", "", "files import", cases.load
        if ui.mode == "live":
            yield "Case recovery & backups", "", "restore portable project", cases.recovery
        if cases.active is None:
            yield "Try examples", "", "cases demo", cases.examples
        else:
            multiple = len(cases.book.ids) > 1
            if multiple and cases.pending:
                yield "Compare pending", "", "cases visible", cases.run_pending
            if not multiple or cases.visible:
                yield "Show case history", "", "comparisons", cases.history
            yield ("Save all cases" if multiple else "Save with history"), "", "project", cases.save_collection
    yield "Switch to " + ("dark" if ui.light else "light") + " mode", "", "theme", ui.switch
    yield "Preview diagnostics", "", "performance report", lambda: ui.about(diagnostics=True)
    if ui.mode == "live":
        yield "Privacy & storage", "", "data delete history feedback", lambda: privacy(ui)
        yield "Desktop diagnostic history", "", "timeline performance", lambda: ui.about(history=True)
    yield "About & Feedback", "", "version bug", ui.about
    yield "Setup guide", "F1", "help", ui.guide
    yield "Keyboard shortcuts", "", "help keys", lambda: shortcuts(ui)


def palette(ui):
    if ui.privacy_screen is not None or ui._modal_open():
        return
    root = ui.root
    previous = root.focus_get()
    win = tk.Toplevel(root, bg=ui.card)
    win.title("CyberSnipe  ·  Commands")
    win.transient(root)
    win.resizable(False, False)
    width = min(566, root.winfo_screenwidth() - 36)
    x = max(0, min(root.winfo_rootx() + (root.winfo_width()-width)//2, root.winfo_screenwidth()-width))
    y = max(0, min(root.winfo_rooty() + 80, root.winfo_screenheight()-500))
    win.geometry(f"+{x}+{y}")
    head = tk.Frame(win, bg=ui.card)
    head.pack(fill="x", padx=20, pady=(16, 10))
    ui.label(head, "Search commands", 20, weight="bold").pack(side="left")
    count = ui.label(head, "", 13, ui.muted)
    count.pack(side="right")
    search = tk.Entry(win, bg=ui.soft, fg=ui.fg, insertbackground=ui.fg,
                      font=(ui.family, -ui.px(16)), bd=0, highlightthickness=2,
                      highlightcolor=ui.accent, highlightbackground=ui.edge)
    search.accessible_name = "Search commands"
    search.pack(fill="x", padx=20, ipady=9)
    entries = tuple(_actions(ui))
    matches = []
    ui.style.configure("Commands.Treeview", foreground=ui.fg, background=ui.card, fieldbackground=ui.card,
                       font=(ui.family, -ui.px(14)), rowheight=ui.px(34), borderwidth=0)
    ui.style.layout("Commands.Treeview", [("Treeview.treearea", {"sticky": "nswe"})])
    ui.style.map("Commands.Treeview", background=[("selected", ui.chip)], foreground=[("selected", ui.blue)])
    body = tk.Frame(win, bg=ui.card)
    body.pack(fill="both", expand=True, padx=18, pady=10)
    box = ttk.Treeview(body, columns=("action", "shortcut"), show="", style="Commands.Treeview",
                       selectmode="browse", height=min(8, len(entries)))
    box.accessible_name = "Commands"
    box.column("action", width=300, minwidth=100)
    box.column("shortcut", width=135, anchor="e", stretch=False)
    if len(entries) > 8:
        bar = ttk.Scrollbar(body, command=box.yview)
        bar.pack(side="right", fill="y", padx=(6, 0))
        box.configure(yscrollcommand=bar.set)
    box.pack(fill="both", expand=True)
    footer = tk.Frame(win, bg=ui.page, width=width, height=48)
    footer.pack(fill="x")
    footer.pack_propagate(False)
    ui.label(footer, "Up / Down   Navigate      Enter   Select      Esc   Close", 13, ui.muted).pack(side="left", padx=20)
    ui.label(footer, f"{MOD}+K", 13, ui.blue, "bold").pack(side="right", padx=20)

    def close(_=None):
        win.destroy()
        if previous and previous.winfo_exists():
            previous.focus_set()
        return "break"

    def select(index):
        if matches:
            index %= len(matches)
            item = str(index)
            box.selection_set(item)
            box.focus(item)
            box.see(item)
        return "break"

    def update(*_):
        words = search.get().casefold().split()
        matches.clear()
        box.delete(*box.get_children())
        for name, hint, aliases, action in entries:
            if all(word in (name + " " + aliases).casefold() for word in words):
                box.insert("", "end", iid=str(len(matches)), values=(name, hint))
                matches.append(action)
        count.configure(text=f"{len(matches)} available" if matches else "No matches")
        select(0)

    def choose(event):
        if matches and box.selection():
            item = box.selection()[0]
            if event.type == tk.EventType.ButtonRelease and box.identify_row(event.y) != item:
                return "break"
            callback = matches[int(item)]
            close()
            callback()
        return "break"

    query = tk.StringVar(win)
    search.configure(textvariable=query)
    token = query.trace_add("write", update)
    search.bind("<Destroy>", lambda _: query.trace_remove("write", token))
    for key, delta in (("<Up>", -1), ("<Down>", 1)):
        search.bind(key, lambda _, n=delta: select(int(box.focus() or 0) + n))
    box.bind("<ButtonRelease-1>", choose)
    for control in (search, box):
        control.bind("<Return>", choose)
    win.bind("<Escape>", close)
    win.protocol("WM_DELETE_WINDOW", close)
    update()
    win.grab_set()
    search.focus_set()


def shortcuts(ui):
    from case_dialogs import Sheet
    panel = Sheet(ui, "Keyboard shortcuts", height=434)
    panel.text("Keyboard shortcuts", title=True)
    for name, keys in (("Search commands", f"{MOD}+K"), ("Appearance", f"{MOD}+,"),
                       ("Hide workspace", f"{MOD}+Shift+P"), ("Setup guide", "F1"),
                       ("Refresh", "F5"), ("Move between controls", "Tab / Shift+Tab"),
                       ("Move along the sidebar", "Up / Down"), ("Select", "Enter"), ("Close a dialog", "Esc")):
        line = tk.Frame(panel.body, bg=ui.card)
        line.pack(fill="x", pady=5)
        ui.label(line, name, 14).pack(side="left")
        ui.label(line, keys, 14, ui.blue, "bold").pack(side="right")
    panel.action("Done", panel.win.destroy, True).focus_set()


def appearance(ui):
    from case_dialogs import Sheet
    panel = Sheet(ui, "Appearance & accessibility", height=530)
    panel.text("Appearance & accessibility", title=True)
    panel.text("Display preferences apply across workspaces on this computer.")
    panel.text("Text and control size", accent=True)
    size = ttk.Combobox(panel.body, values=[f"{s}%" for s in SCALES], state="readonly", width=14)
    size.accessible_name = "Text and control size"
    size.current(SCALES.index(ui.scale))
    size.pack(anchor="w", pady=(0, 10), ipady=2)
    flags = {}
    for key, caption in (("light", "Light theme"), ("contrast", "High contrast"),
                         ("reduce_motion", "Reduce motion"),
                         ("check_shutdown", "Check for interrupted sessions on this computer")):
        if key == "check_shutdown" and ui.mode != "live":
            continue
        flags[key] = tk.BooleanVar(panel.win, getattr(ui, key))
        tk.Checkbutton(panel.body, text=caption, variable=flags[key], font=(ui.family, -ui.px(14)),
                       bg=ui.card, fg=ui.fg, selectcolor=ui.soft, activebackground=ui.soft,
                       activeforeground=ui.fg, highlightbackground=ui.card,
                       highlightcolor=ui.accent, wraplength=290, justify="left", takefocus=1).pack(anchor="w", pady=4)
    panel.text("System settings that disable motion take priority.")
    if ui.mode == "live":
        panel.text("The optional interruption check stores one byte locally. It records no history or workspace details.")

    def apply():
        values = {key: var.get() for key, var in flags.items()}
        values["scale"] = SCALES[size.current()]
        if ui.mode == "live":
            try:
                save_preferences(values)
            except (ImportError, AttributeError, OSError, ValueError):
                messagebox.showwarning("Session only", "Could not save display preferences. "
                                       "Changes will last until you close CyberSnipe.", parent=panel.win)
        panel.win.destroy()
        for key, value in values.items():
            setattr(ui, key, value)
        if ui.check_shutdown:
            ui.performance.session.start()
        else:
            ui.performance.session.close()
        ui.motion = not ui.reduce_motion and ui.surface.motion_enabled()
        ui.scroll.motion = ui.motion
        ui.scroll.cancel()
        ui._theme_light = ui._header_key = None
        if hasattr(ui, "button_font"):
            del ui.button_font
        for face in ("TkDefaultFont", "TkTextFont", "TkMenuFont"):
            font.nametofont(face, root=ui.root).configure(size=-ui.px(14))
        ui.draw()

    panel.action("Apply", apply, True)
    panel.action("Cancel", panel.win.destroy)
    size.focus_set()


def hide_workspace(ui):
    """Replace the whole application panel. Never copy or parse workspace contents."""
    if ui.privacy_screen is not None or ui._modal_open():
        return
    if any(isinstance(child, tk.Toplevel) for child in ui.root.winfo_children()):
        messagebox.showinfo("Close other windows", "Close other CyberSnipe windows before hiding the workspace.",
                            parent=ui.root)
        return
    previous = ui.root.focus_get()
    ui.scroll.cancel()
    ui.panel.pack_forget()
    screen = ui.privacy_screen = tk.Frame(ui.root, bg=ui.page)
    screen.pack(fill="both", expand=True)
    ui.root.focus_set()
    top = tk.Frame(screen, bg=ui.page)
    top.pack(fill="x", padx=30, pady=22)
    ui.surface.brand(ui, top)
    ui.label(top, "PRIVACY MODE  ·  WORKSPACE HIDDEN", 13, ui.green, "bold").pack(side="right")
    card = ui.card_frame(screen, padx=26, pady=22)
    card.pack(expand=True)
    ui.surface.landscape(ui, card, "Sample comparison", "Fictional data only", width=594).pack(fill="x")
    ui.label(card, "Retention review", 22, weight="bold").pack(anchor="w", pady=(20, 8))
    row = tk.Frame(card, bg=ui.card)
    row.pack(fill="x")
    for index, (name, value) in enumerate((("Expected", "30 days"), ("Observed", "45 days"))):
        row.columnconfigure(index, weight=1, uniform="values")
        col = ui.surface.card(row, ui.soft, radius=12, padx=16, pady=14)
        col.grid(row=0, column=index, sticky="ew", padx=(8, 0) if index else (0, 8))
        ui.label(col, name, 14, ui.muted).pack(anchor="w")
        ui.label(col, value, 24, ui.amber if index else ui.fg, "bold").pack(anchor="w", pady=(4, 0))
    ui.label(card, "Records are kept 15 days longer than expected.", 15).pack(anchor="w", pady=(16, 0))

    def reveal():
        if not messagebox.askyesno("Reveal workspace?", "Private information will be visible. "
                                   "Have you finished sharing your screen?", default="no", parent=ui.root):
            return
        screen.destroy()
        ui.privacy_screen = None
        ui.panel.pack(fill="both", expand=True)
        if previous and previous.winfo_exists():
            previous.focus_set()

    footer = tk.Frame(screen, bg=ui.page)
    footer.pack(fill="x", padx=30, pady=22)
    ui.label(footer, "Only this window is covered. Background work continues.", 14, ui.muted).pack(side="left")
    ui.button(footer, "Reveal workspace", reveal).focus_set()


def privacy(ui):
    """Put retention choices and their current state together without displaying paths."""
    from case_dialogs import Sheet

    panel = Sheet(ui, "Privacy & storage", height=635)
    panel.action("Done", panel.win.destroy, True).focus_set()
    panel.text("Privacy & storage", title=True)
    panel.text("These choices apply on this computer. Diagnostic exports and portable copies are unencrypted.")

    def section(title, state, detail, label, action):
        def manage():
            panel.win.destroy()
            action()

        panel.text(f"{title}   ·   {state}", accent=True)
        panel.text(detail)
        row = tk.Frame(panel.body, bg=ui.card)
        row.pack(anchor="w", pady=(0, 10))
        button = ui.button(row, label, manage, side="left", padx=0)
        button.bind("<FocusIn>", lambda _: panel.reveal(row), add="+")

    history = ui.performance.history
    history.restore()
    state = "Read only" if history.unavailable else "On" if history.active else "Off"
    section("Diagnostic history", state,
            "Up to 48 local performance events across workspaces. Entries expire after 14 days and are "
            "removed on the next write. Disable & erase deletes the timeline.",
            "Manage history", lambda: ui.about(history=True))
    section("Interruption check", "On" if ui.check_shutdown else "Off",
            "The separate clean-exit flag stores one byte. Switching it off leaves a cleared flag. "
            "This setting does not turn off diagnostic history.",
            "Change preference", lambda: appearance(ui))
    if ui._drawn_page != "welcome":
        try:
            slot = ui.cases.snapshot
            state = "On" if slot.active else "Saved copy" if slot.generation() else "Off"
        except (OSError, ValueError):
            state = "Unavailable"

        def recovery():
            if ui._drawn_page != "cases":
                ui._show_page("cases")
            ui.cases.recovery()

        section("Case recovery", state,
                "Optional copies include notes and history. Stopping updates leaves the copy until you clear it. "
                "Clearing it does not erase the local case database or your exported files.",
                "Manage recovery", recovery)
    section("Feedback", "Review before sharing",
            "A diagnostic preview can include system details and counts. No statement, invoice or case content "
            "is added automatically. Files you export and text you copy are outside these controls.",
            "Review diagnostics", lambda: ui.about(diagnostics=True))
    panel.text("Statements", accent=True)
    panel.text("Imported invoice totals stay in the statement window. Close it to discard the comparison. "
               "CSV exports include provider names and any invoice amounts. Delete those files separately.")
