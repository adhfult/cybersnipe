"""Resizable dialogs for the offline case desk."""

import json
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from bounty_hunter.case_projects import AREAS, feedback_text, tags
from bounty_hunter.local_cases import clean, controls, private_write, read_column, validate


class Sheet:
    """Keep navigation outside the scroll region, including on short displays."""

    def __init__(self, ui, title, *, height=574):
        self.ui = ui
        self.wrapped = []
        previous = ui.root.focus_get()
        win = self.win = tk.Toplevel(ui.root, bg=ui.card)
        win.title(title)
        win.transient(ui.root)
        width = min(648, win.winfo_screenwidth() - 36)
        height = min(height, win.winfo_screenheight() - 108)
        win.minsize(min(width, max(390, ui.px(330))), min(height, 310))
        x = max(0, min(ui.root.winfo_rootx() + (ui.root.winfo_width()-width)//2, win.winfo_screenwidth()-width))
        y = max(30, min(ui.root.winfo_rooty() + (ui.root.winfo_height()-height)//2, win.winfo_screenheight()-height-50))
        win.geometry(f"{width}x{height}+{x}+{y}")
        self.footer = tk.Frame(win, bg=ui.page, padx=14, pady=12)
        self.footer.pack(side="bottom", fill="x")
        self.nav = tk.Frame(win, bg=ui.page, padx=16, pady=12)
        self.nav.pack(fill="x")
        canvas = self.canvas = tk.Canvas(win, highlightthickness=0, bg=ui.card)
        bar = ttk.Scrollbar(win, command=canvas.yview)
        canvas.configure(yscrollcommand=bar.set)
        bar.pack(side="right", fill="y")
        canvas.pack(fill="both", expand=True)
        self.body = tk.Frame(canvas, bg=ui.card, padx=22, pady=15)
        self.panel = canvas.create_window(0, 0, window=self.body, anchor="nw")
        canvas.bind("<Configure>", self.resize)
        self.body.bind("<Configure>", lambda _: canvas.configure(scrollregion=canvas.bbox("all")))
        self.scroll = ui.surface.Scroll(win, ui.motion)
        self.scroll.attach(canvas)
        def restore_focus(event):
            if event.widget is win and previous and previous.winfo_exists() and previous.winfo_viewable():
                previous.focus_set()

        win.bind("<Destroy>", restore_focus, add="+")
        win.bind("<Escape>", lambda _: win.destroy())
        win.grab_set()

    def resize(self, event):
        self.canvas.itemconfigure(self.panel, width=event.width)
        for label in self.wrapped:
            label.configure(wraplength=max(180, event.width - 48))

    def clear(self):
        self.wrapped = []
        for parent in (self.body, self.nav, self.footer):
            for widget in parent.winfo_children():
                widget.destroy()
        self.scroll.cancel()
        self.canvas.yview_moveto(0)

    def text(self, value, *, title=False, accent=False):
        ui = self.ui
        label = ui.label(self.body, value, 21 if title else 14,
                         ui.blue if accent else ui.fg if title else ui.muted,
                         "bold" if title or accent else "normal", justify="left",
                         wraplength=max(230, self.canvas.winfo_width()-48))
        label.pack(anchor="w", pady=(3, 7))
        self.wrapped.append(label)

    def field(self, label, value="", lines=1):
        self.text(label, accent=True)
        ui = self.ui
        row = tk.Frame(self.body, bg=ui.soft, padx=8, pady=6)
        row.pack(fill="x", pady=(0, 9))
        style = dict(font=(ui.family, -ui.px(14)), fg=ui.fg, bg=ui.soft, insertbackground=ui.fg,
                     relief="flat", highlightthickness=1, highlightbackground=ui.soft,
                     highlightcolor=ui.blue, width=1)
        if lines == 1:
            widget = tk.Entry(row, **style)
            widget.insert(0, value)
        else:
            widget = tk.Text(row, height=lines, wrap="word", undo=True, **style)
            widget.insert("1.0", value)
            bar = ttk.Scrollbar(row, command=widget.yview)
            widget.configure(yscrollcommand=bar.set)
            bar.pack(side="right", fill="y")
            widget.bind("<Tab>", self.advance)
        widget.accessible_name = label
        widget.pack(fill="x", expand=True)
        widget.bind("<FocusIn>", lambda _: self.reveal(row))
        return widget

    @staticmethod
    def advance(event):
        event.widget.tk_focusNext().focus_set()
        return "break"

    def reveal(self, row):
        top = self.canvas.canvasy(0)
        start = row.winfo_y() - 32
        end = row.winfo_y() + row.winfo_height() + 6
        if start < top or end > top + self.canvas.winfo_height():
            self.canvas.yview_moveto(max(0, start) / max(1, self.body.winfo_height()))

    def action(self, title, callback, primary=False):
        return self.ui.button(self.footer, title, callback, primary)


def editor(cases, data=None, *, editing=False):
    ui = cases.ui
    sheet = Sheet(ui, "Edit case" if editing else "New case")
    fields = dict(data or {})
    labels = ", ".join(cases.book.entry(cases.active)["tags"]) if editing else ""

    def step(number, caption):
        sheet.clear()
        ui.label(sheet.nav, f"{'EDIT' if editing else 'NEW'} CASE     /     {number} OF 2     ·     {caption}",
                 12, ui.blue, "bold").pack(anchor="w")

    def details():
        step(1, "DETAILS")
        sheet.text("What are you checking?", title=True)
        sheet.text("Name the check and the records it covers. Use sanitized examples only.")
        title = sheet.field("Case title   ·   e.g. Sign-in notifications", fields.get("title", ""))
        scope = sheet.field("Scope   ·   e.g. Example account", fields.get("scope", ""))
        label = sheet.field("Tags   ·   optional, separated by commas", labels)

        def proceed():
            nonlocal labels
            try:
                for name, widget in (("title", title), ("scope", scope)):
                    value = clean(widget.get(), 100)
                    if not value or "\n" in value:
                        widget.focus_set()
                        raise ValueError(f"Enter a short {name} on one line.")
                    fields[name] = value
                labels = ", ".join(tags(label.get().split(",")))
            except ValueError as error:
                messagebox.showerror("Check details", str(error), parent=sheet.win)
                return
            evidence()

        sheet.action("Next", proceed, True)
        sheet.action("Cancel", sheet.win.destroy)
        title.focus_set()
        sheet.win.after_idle(lambda: sheet.canvas.yview_moveto(0))

    def evidence():
        step(2, "EVIDENCE")
        sheet.text("What did you expect to see?", title=True)
        sheet.text("Use the same field name on both sides. Enter one setting per line, such as email alerts = On.")
        expected = sheet.field("Expected   ·   required", fields.get("expected", ""), 3)
        observed = sheet.field("Observed   ·   what you actually saw", fields.get("observed", ""), 3)
        impact = sheet.field("Why it matters   ·   required for a difference", fields.get("impact", ""), 2)

        def capture():
            for name, widget in (("expected", expected), ("observed", observed), ("impact", impact)):
                fields[name] = widget.get("1.0", "end-1c")

        def back():
            capture()
            details()

        def template():
            path = filedialog.askopenfilename(parent=sheet.win, title="Choose a baseline template")
            if not path:
                return
            try:
                value = clean(read_column(Path(path)), 4096)
                if not controls(value):
                    raise ValueError("The baseline needs at least one field.")
            except (OSError, ValueError) as error:
                messagebox.showerror("Cannot open template", str(error), parent=sheet.win)
                return
            if expected.get("1.0", "end-1c").strip() and not messagebox.askyesno(
                    "Replace baseline?", "Replace the current expected values?", parent=sheet.win):
                return
            expected.delete("1.0", "end")
            expected.insert("1.0", value)
            observed.focus_set()

        def apply():
            capture()
            try:
                cases.active = cases.book.save(validate(fields), case_id=cases.active if editing else None,
                                              labels=labels.split(","))
            except ValueError as error:
                messagebox.showerror("Check evidence", str(error), parent=sheet.win)
                return
            sheet.win.destroy()
            cases.reset_filter()
            cases.unsaved.add(cases.active)
            cases.run()

        sheet.action("Compare", apply, True)
        sheet.action("Back", back)
        sheet.action("Load template", template).pack(side="left", padx=0)
        expected.focus_set()
        sheet.win.after_idle(lambda: sheet.canvas.yview_moveto(0))

    details()


GUIDE = (
    ("Start", "Your first comparison", (
        ("1   Try an example", "Try guided case opens a fictional account. The values are made up. Choose Next to see the sample settings."),
        ("2   Compare the settings", "Email alerts should be on, but the example shows them off. Choose Compare to see what changed and why it matters."),
        ("3   Decide what to keep", "Edit incorrect details or choose Create draft and add a review note. The draft stays local. Nothing is submitted."),
    )),
    ("Files", "What should I save?", (
        ("Save with history", "Keep the case, tags, notes and last 20 comparisons. With multiple cases, Save all cases puts them together in one project file."),
        ("Case or draft", "Save inputs keeps just the inputs and latest note. Export draft creates a text report. Use a new filename each time. Files are unencrypted."),
        ("Template", "Save template keeps expected values only. In New case, choose Load template on step two. Select History to see changes over time."),
    )),
    ("CLI", "Use the same files in a terminal", (
        ("Start with a sample", "CyberSnipe cases sample -o trial.json"),
        ("Create a tagged project", "CyberSnipe cases project trial.json --add-tag demo -o desk.json"),
        ("Record results and inspect changes", "CyberSnipe cases check desk.json --record next.json\nCyberSnipe cases history next.json --tag demo"),
        ("Use your launcher’s filename", "Add --json for structured results. With --strict, differences exit 1. Invalid input exits 2. Health only checks the temporary desktop session."),
    )),
)


def guide(cases):
    ui = cases.ui
    sheet = Sheet(ui, "CyberSnipe guide")

    def demo():
        sheet.win.destroy()
        ui.navigate("cases")
        editor(cases, dict(title="Example · Sign-in notifications", scope="Fictional account",
                           expected="email alerts = On", observed="email alerts = Off",
                           impact="The account owner may miss an unfamiliar sign-in."))

    def show(index):
        sheet.clear()
        for i, (tab, _, _) in enumerate(GUIDE):
            ui.button(sheet.nav, tab, lambda i=i: show(i), i == index).pack(side="left", padx=3)
        _, title, sections = GUIDE[index]
        sheet.text(title, title=True)
        for heading, content in sections:
            sheet.text(heading, accent=True)
            sheet.text(content)
        if index == 0:
            sheet.action("Try guided case", demo, True)
        sheet.action("Close", sheet.win.destroy)
        sheet.action("Feedback", lambda: feedback(ui, sheet, ui.support_report())).pack(side="left", padx=0)

    show(0)


def recovery(cases):
    """Keep recovery consent separate from manual portable exports."""
    import sqlite3
    from bounty_hunter.case_projects import MAX_BYTES
    from bounty_hunter.case_recovery import DIGEST_BYTES, checked_entries, sidecar, write_backup
    from workspace_ui import _read_regular_bytes

    sheet = Sheet(cases.ui, "Case recovery & backups")
    slot = cases.snapshot

    def read_backup(path):
        data = _read_regular_bytes(path, MAX_BYTES)
        checksum = _read_regular_bytes(sidecar(path), DIGEST_BYTES)
        return checked_entries(data, checksum)

    def backup():
        filename = filedialog.asksaveasfilename(parent=sheet.win, title="Create a new backup",
                                                initialfile="CyberSnipe-backup.json", defaultextension=".json")
        if not filename:
            return
        path = Path(filename)
        entries = cases.entries()
        digest = write_backup(path, entries)
        if read_backup(path) != entries:
            raise ValueError("Backup verification failed. Keep your original project.")
        show(digest)

    def restore(entries, generation=None):
        count = sum(len(entry["history"]) for entry in entries)
        if not messagebox.askyesno(
                "Project checked",
                f"Checksum and format passed. Cases  {len(entries)}    Comparisons  {count}\n\n"
                "Add these as new cases? Existing cases stay in place. Review decisions never transfer.",
                default="no", parent=sheet.win):
            return
        cases.restore(entries)
        if generation is not None:
            slot.previous = generation
        sheet.win.destroy()
        cases._changed()

    def open_backup():
        filename = filedialog.askopenfilename(parent=sheet.win, title="Check a backup before opening",
                                              filetypes=[("CyberSnipe backup", "*.json")])
        if filename:
            restore(read_backup(Path(filename)))

    def control(parent, name, action, *, enabled=True):
        def run():
            try:
                action()
            except (OSError, ValueError, sqlite3.Error) as error:
                detail = str(error) if isinstance(error, ValueError) else (
                    "Check both filenames, permissions, available space and whether another window is open.")
                messagebox.showerror("Cannot complete this action", detail, parent=sheet.win)
                show()

        button = cases.ui.button(parent, name, run, enabled=enabled, side="left", padx=(0, 6))
        button.bind("<FocusIn>", lambda _: sheet.reveal(parent))
        return button

    def show(digest=None):
        sheet.clear()
        cases.update_recovery()
        sheet.action("Done", sheet.win.destroy, True).focus_set()
        sheet.text("Case recovery", title=True)
        sheet.text("On for this session" if slot.active else "Off", accent=True)
        sheet.text("Keep one unencrypted copy of case inputs, tags, notes and history for this workspace "
                   "in your local preferences folder. Updates follow completed edits, imports and comparisons. "
                   "Text still in a dialog is excluded. The copy remains until you clear it.")
        try:
            current = slot.generation()
        except (ValueError, OSError):
            sheet.text("Recovery unavailable. Check the privacy and permissions of your preferences folder.")
        else:
            if current is None and not slot.active:
                slot.previous = None

            def toggle():
                if slot.active:
                    slot.lock.close()
                else:
                    slot.enable(cases.entries())
                show()

            def clear():
                if messagebox.askyesno("Clear recovery copy?", "Delete the recovery copy and stop updates? "
                                       "Your open cases and portable backups stay in place.",
                                       default="no", parent=sheet.win):
                    slot.clear(current)
                    show()

            row = tk.Frame(sheet.body, bg=cases.ui.card)
            row.pack(fill="x", pady=(4, 12))
            if slot.active or current == slot.previous:
                control(row, "Stop updates" if slot.active else "Enable this session", toggle)
            elif current is not None:
                control(row, "Restore copy", lambda: restore(slot.read(current), current))
            if current is not None:
                control(row, "Clear copy", clear)
        sheet.text("Portable backup", title=True)
        sheet.text("Keep the unencrypted JSON project and its .sha256 file together. Check the pair before an upgrade "
                   "or move. The checksum detects damage. It cannot confirm who created a backup.")
        row = tk.Frame(sheet.body, bg=cases.ui.card)
        row.pack(fill="x", pady=6)
        control(row, "Create backup", backup, enabled=cases.active is not None)
        control(row, "Check backup", open_backup)
        if digest:
            sheet.text("Backup checked. Keep this SHA-256 separately.", accent=True)
            output = sheet.field("SHA-256", digest, lines=2)
            output.configure(state="disabled")
            output.focus_set()
            sheet.win.after_idle(lambda: sheet.canvas.yview_moveto(1))

    show()


def _history_details(sheet):
    ui = sheet.ui
    card = ui.surface.card(sheet.body, ui.soft, padx=14, pady=9)
    card.pack(fill="x", pady=(0, 8))
    card.columnconfigure((0, 1), weight=1, uniform="readings")
    values = {}
    lines = []
    for key, caption, unit in (
        ("age_s", "Session age", ""), ("startup_ms", "Startup", " ms"),
        ("navigation_p95_ms", "Nav p95", " ms"), ("render_p95_ms", "Render p95", " ms"),
        ("stall_count", "UI stalls", ""), ("max_lag_ms", "Longest delay", " ms"),
        ("cpu_percent", "Average CPU", "%"), ("peak_rss_mib", "Peak memory", " MiB"),
    ):
        row = tk.Frame(card, bg=ui.soft)
        lines.append(row)
        ui.label(row, caption, 13, ui.muted).pack(side="left")
        value = ui.label(row, "", 13, weight="bold")
        value.pack(side="right")
        values[key] = value, unit
    note = ui.label(sheet.body, "The last session ended unexpectedly. Measurements cover the new session.",
                    14, ui.amber, wraplength=max(180, sheet.canvas.winfo_width() - 48), justify="left")
    sheet.wrapped.append(note)

    def fit(width):
        count = 2 if width >= ui.px(490) else 1
        card.columnconfigure(1, weight=count - 1, uniform="readings" if count == 2 else "")
        for index, line in enumerate(lines):
            gap = ((5, 15) if index % 2 == 0 else (15, 5)) if count == 2 else 5
            line.grid(row=index // count, column=index % count, sticky="ew", padx=gap, pady=3)

    fit(sheet.canvas.winfo_width())
    card.bind("<Configure>", lambda event: fit(event.width))

    def show(age, metrics, interrupted=False):
        hours, remainder = divmod(age, 3600)
        minutes, seconds = divmod(remainder, 60)
        for key, (value, unit) in values.items():
            text = f"{metrics[key]:g}{unit}" if key in metrics else "—"
            value.configure(text=f"{hours}h {minutes}m {seconds}s" if key == "age_s" else text)
        if interrupted:
            note.pack(anchor="w", before=card, pady=(0, 6))
        else:
            note.pack_forget()
    return show, card


def _history_rows(sheet, rows):
    from time import gmtime, strftime

    ui = sheet.ui
    names = {"enabled": "History enabled", "opened": "Session opened", "sample": "Manual sample",
             "closed": "Clean exit", "interrupted": "After interruption"}
    frame = tk.Frame(sheet.body, bg=ui.card)
    frame.pack(fill="x", pady=(0, 8))
    box = tk.Listbox(frame, bg=ui.soft, fg=ui.fg, selectbackground=ui.chip, selectforeground=ui.blue,
                     font=(ui.family, -ui.px(14)), exportselection=False, selectmode="browse", takefocus=True,
                     height=4, width=1, relief="flat", highlightcolor=ui.accent, highlightbackground=ui.soft,
                     highlightthickness=2, selectborderwidth=3)
    box.accessible_name = "Desktop events, newest first, UTC"
    bar = ttk.Scrollbar(frame, command=box.yview)
    bar.pack(side="right", fill="y")
    box.configure(yscrollcommand=bar.set)
    box.pack(fill="x", expand=True)
    for row in rows:
        stamp = strftime("%b %d  %H:%M", gmtime(row["at"]))
        box.insert("end", f"{stamp}    {names[row['kind']]}")
    show, detail = _history_details(sheet)

    def select(_=None):
        if box.curselection():
            event = rows[box.curselection()[0]]
            show(event["age_s"], event["metrics"], event["kind"] == "interrupted")

    box.selection_set(0)
    box.bind("<<ListboxSelect>>", select)
    box.bind("<FocusIn>", lambda _: sheet.reveal(frame))
    box.bind("<Return>", lambda _: sheet.reveal(detail))
    select()
    box.focus_set()


def _history(sheet, redraw):
    from bounty_hunter.core.desktop_history import DAYS, MAX_EVENTS, read_history

    ui = sheet.ui
    timeline = ui.performance.history
    timeline.restore()
    rows = read_history() if timeline.active or timeline.unavailable else ()
    sheet.text("Desktop history", title=True)
    sheet.action("Done", sheet.win.destroy)

    def change(action, confirmation=None):
        if confirmation and not messagebox.askyesno("Desktop history", confirmation, default="no", parent=sheet.win):
            return
        try:
            action()
        except (OSError, ValueError, ImportError, AttributeError, RuntimeError):
            messagebox.showerror("History unavailable", "Close any other desktop windows and check that your "
                                 "local preferences folder is private and writable.", parent=sheet.win)
            return
        redraw()

    if timeline.unavailable:
        sheet.text("Read only. Close any other CyberSnipe windows and check your private preferences folder. "
                   "Reopen the app to try again.")
    elif not timeline.active:
        sheet.text("Off  ·  No history is saved", accent=True)
        sheet.text("Save UTC times, session age, responsiveness, CPU, memory and interruption status locally "
                   "when you open or close CyberSnipe or request a sample.")
        sheet.text(f"Keep up to {MAX_EVENTS} events for {DAYS} days across workspaces. Older entries are removed "
                   "on the next write. No paths, input, case data or logs are saved here. Nothing is sent.")
        sheet.text("Current session   ·   Preview only", accent=True)
        show, _ = _history_details(sheet)
        show(ui.performance.age(), _measurements(ui))
        sheet.action("Enable history", lambda: change(timeline.enable), True).focus_set()
        return
    else:
        sheet.action("Sample now", lambda: change(timeline.sample), True)
    if rows:
        sheet.text(f"{len(rows)} saved   ·   UTC   ·   Up and Down select an event", accent=True)
        _history_rows(sheet, rows)
    elif timeline.active:
        sheet.text("On  ·  No saved events", accent=True)
    if timeline.active:
        actions = tk.Frame(sheet.body, bg=ui.card)
        actions.pack(anchor="w", pady=(4, 0))
        ui.button(actions, "Clear", lambda: change(timeline.clear, "Clear saved events and keep history enabled?"),
                  side="left", padx=(0, 8), enabled=bool(rows))
        ui.button(actions, "Disable & erase", lambda: change(
            timeline.disable, "Stop saving desktop history and erase all saved events?"), side="left", padx=0)
        for control in actions.winfo_children():
            control.bind("<FocusIn>", lambda _: sheet.reveal(actions), add="+")


def about(ui, report, *, show_diagnostics=False, show_history=False):
    sheet = Sheet(ui, "About & Feedback")

    def nav(selected):
        sheet.clear()
        tabs = [("About", overview), ("Diagnostics", diagnostics)]
        if ui.mode == "live":
            tabs.append(("History", history))
        tabs.append(("Feedback", form))
        row = tk.Frame(sheet.nav, bg=ui.page)
        row.pack(fill="x")
        buttons = [ui.button(row, name, callback, primary=name == selected, side=None) for name, callback in tabs]
        total = sum(button.winfo_reqwidth() + 4 for button in buttons)

        def fit(width):
            count = len(buttons) if width >= total else 2
            for index, button in enumerate(buttons):
                button.grid(row=index // count, column=index % count, padx=(0, 4), pady=1, sticky="w")

        fit(sheet.win.winfo_width() if sheet.win.winfo_ismapped() else 600)
        row.bind("<Configure>", lambda event: fit(event.width))

    def history():
        nav("History")
        _history(sheet, history)

    def overview():
        nav("About")
        brand = tk.Frame(sheet.body, bg=ui.card)
        brand.pack(fill="x", pady=(4, 10))
        ui.surface.brand(ui, brand)
        sheet.text(f"Version {report['version']}   ·   Desktop build {report['desktop_build']}", accent=True)
        sheet.text(f"{report['os']} ({report['runtime_bits']}-bit)   ·   Python {report['python']}   ·   Tk {report['tk']}")
        if ui.mode == "live":
            def privacy():
                from desktop_controls import privacy as show_privacy
                sheet.win.destroy()
                show_privacy(ui)
            sheet.action("Privacy & storage", privacy)
        sheet.text("Beta limitations", accent=True)
        sheet.text("Setup edits stay in memory until you save them. A crash or forced exit can lose unsaved work.")
        sheet.text("Local exports are plain text. Check each file before sharing it.")
        sheet.text("Reporting a problem", accent=True)
        sheet.text("Describe a problem in Feedback. Preview the exact text before copying or saving it. Nothing is sent automatically.")
        sheet.action("Done", sheet.win.destroy, True).focus_set()

    def diagnostics():
        nav("Diagnostics")
        sheet.text("Diagnostic summary", title=True)
        metrics = _measurements(ui)
        readings = [f"{label}  {metrics[key]:g}{unit}" for key, label, unit in (
            ("startup_ms", "Startup", " ms"), ("navigation_p95_ms", "Navigation p95", " ms"),
            ("stall_count", "UI stalls", ""),
        ) if key in metrics]
        if readings:
            sheet.text("    ·    ".join(readings), accent=True)
        if metrics.get("previous_interruption"):
            sheet.text("The previous monitored session ended without a clean exit. Check unsaved work.")
        sheet.text("The default export includes build details, theme and configuration counts. "
                   "A null count means no reading is available.")
        _preview(sheet, "diagnostics", report, {"performance": metrics} if metrics else {},
                 "Include session performance")

    def form():
        feedback(ui, sheet, report)

    if show_history and ui.mode == "live":
        history()
    elif show_diagnostics:
        diagnostics()
    else:
        overview()


def _save_report(sheet, name, text):
    try:
        path = filedialog.asksaveasfilename(parent=sheet.win, title="Save a new local file",
                                            initialfile=name + ".json", defaultextension=".json")
        if not path:
            return
        private_write(Path(path), text)
    except OSError as error:
        messagebox.showerror("Unable to save " + name, sheet.ui.file_error(error), parent=sheet.win)
        return
    messagebox.showinfo("Saved locally", "Review the file before sharing. Nothing was sent.", parent=sheet.win)
    sheet.win.destroy()


def _measurements(ui):
    performance = getattr(ui, "performance", None)
    if performance is None:
        return {}
    from bounty_hunter.core.desktop_history import measurements

    return measurements(performance.snapshot())


def _open_bug_form(sheet):
    import webbrowser

    url = "https://github.com/adhfult/cybersnipe/issues/new?template=bug_report.yml"
    try:
        if webbrowser.open_new_tab(url):
            return
    except (OSError, webbrowser.Error):
        pass
    messagebox.showerror("Browser unavailable", f"Open this public form manually. Your report stays here.\n\n{url}",
                         parent=sheet.win)


def _preview(sheet, name, data, optional, caption, *, edit=None):
    """Freeze what the user reviews so copy and save always match the displayed snapshot."""
    ui = sheet.ui
    include = tk.BooleanVar(sheet.win, False)
    text = ""

    def render():
        nonlocal text
        payload = data | optional if include.get() else data
        text = json.dumps(payload, indent=2, ensure_ascii=False)
        preview.configure(state="normal")
        preview.delete("1.0", "end")
        preview.insert("1.0", text)
        preview.configure(state="disabled")
        preview.yview_moveto(0)
        copy_button.configure(text="Copy")

    def copy():
        try:
            sheet.win.clipboard_clear()
            sheet.win.clipboard_append(text)
        except tk.TclError:
            messagebox.showerror("Clipboard unavailable", "Save a local file instead.", parent=sheet.win)
            return
        copy_button.configure(text="Copied")

    if optional:
        tk.Checkbutton(sheet.body, variable=include, command=render, text=caption, font=(ui.family, -ui.px(13)),
                       fg=ui.fg, bg=ui.card, activebackground=ui.card, activeforeground=ui.blue,
                       selectcolor=ui.soft, highlightbackground=ui.card, highlightcolor=ui.accent,
                       takefocus=True).pack(anchor="w", pady=(0, 5))
    preview = sheet.field("Exact export", lines=8 if edit else 10)
    preview.configure(exportselection=False, undo=False, takefocus=True)
    if edit:
        sheet.text("Invited testers can use the link in their invitation. The public GitHub form opens "
                   "blank. Only paste fictional examples. Anyone can read submitted issues.")
        ui.button(sheet.body, "Open public bug form", lambda: _open_bug_form(sheet), side="top")
    save = sheet.action("Save " + name, lambda: _save_report(sheet, name, text), True)
    copy_button = sheet.action("Copy", copy)
    if edit:
        sheet.action("Edit", edit)
    else:
        sheet.action("Close", sheet.win.destroy)
    render()
    save.focus_set()


def feedback(ui, sheet, report):
    area = tk.StringVar(sheet.win, AREAS[0])
    values = ["", "", ""]
    entries = []

    def answers():
        return [w.get("1.0", "end-1c") for w in entries] if entries else values

    def edit():
        sheet.clear()
        ui.label(sheet.nav, "BETA FEEDBACK     /     1 OF 2", 12, ui.blue, "bold").pack(anchor="w")
        sheet.text("What happened?", title=True)
        sheet.text("Use fictional examples. Leave out paths, keys, logs and personal details.")
        sheet.text("Area", accent=True)
        field = ttk.Combobox(sheet.body, textvariable=area, state="readonly", values=AREAS)
        field.pack(fill="x", pady=(2, 10))
        entries[:] = [sheet.field(label, value, lines=2) for label, value in
                      zip(("Steps to repeat", "Expected result", "Actual result"), values)]
        sheet.action("Preview", review, True)
        sheet.action("Cancel", cancel)
        field.focus_set()

    def review():
        values[:] = answers()
        try:
            data = json.loads(feedback_text(area.get(), *values))
        except ValueError as error:
            messagebox.showerror("Check feedback", str(error), parent=sheet.win)
            return
        entries.clear()
        sheet.clear()
        ui.label(sheet.nav, "BETA FEEDBACK     /     2 OF 2", 12, ui.blue, "bold").pack(anchor="w")
        sheet.text("Review before sharing", title=True)
        sheet.text("Copy writes to your system clipboard. Saving creates a local file. Neither sends a report.")
        diagnostics = dict(report)
        metrics = _measurements(ui)
        if metrics:
            diagnostics["performance"] = metrics
        _preview(sheet, "feedback", data, {"diagnostics": diagnostics},
                 "Include diagnostics and performance", edit=edit)

    def cancel(*_):
        if any(value.strip() for value in answers()) and not messagebox.askyesno(
                "Discard feedback?", "Close without saving your feedback?", default="no", parent=sheet.win):
            return
        sheet.win.destroy()

    sheet.win.protocol("WM_DELETE_WINDOW", cancel)
    sheet.win.bind("<Escape>", cancel)
    edit()
