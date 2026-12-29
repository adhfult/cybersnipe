"""Resizable dialogs for the offline case desk."""

from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from bounty_hunter.case_projects import AREAS, feedback_text, tags
from bounty_hunter.local_cases import clean, controls, private_write, read_column, validate


class Sheet:
    """Keep navigation outside the scroll region, including on short displays."""

    def __init__(self, ui, title):
        self.ui = ui
        self.wrapped = []
        win = self.win = tk.Toplevel(ui.root, bg=ui.card)
        win.title(title)
        win.transient(ui.root)
        width = min(648, win.winfo_screenwidth() - 36)
        height = min(574, win.winfo_screenheight() - 108)
        win.minsize(min(width, 390), min(height, 310))
        x = max(0, min(ui.root.winfo_rootx() + (ui.root.winfo_width()-width)//2, win.winfo_screenwidth()-width))
        y = max(30, min(ui.root.winfo_rooty() + (ui.root.winfo_height()-height)//2, win.winfo_screenheight()-height-50))
        win.geometry(f"{width}x{height}+{x}+{y}")
        self.footer = tk.Frame(win, bg=ui.page, padx=14, pady=12)
        self.footer.pack(side="bottom", fill="x")
        self.nav = tk.Frame(win, bg=ui.page, padx=16, pady=12)
        self.nav.pack(fill="x")
        canvas = self.canvas = tk.Canvas(win, highlightthickness=0, bg=ui.card)
        bar = ttk.Scrollbar(win, command=canvas.yview)
        canvas.configure(yscrollcommand=bar.set, yscrollincrement=12)
        bar.pack(side="right", fill="y")
        canvas.pack(fill="both", expand=True)
        self.body = tk.Frame(canvas, bg=ui.card, padx=22, pady=15)
        self.panel = canvas.create_window(0, 0, window=self.body, anchor="nw")
        canvas.bind("<Configure>", self.resize)
        self.body.bind("<Configure>", lambda _: canvas.configure(scrollregion=canvas.bbox("all")))
        for key, amount in (("<Prior>", -1), ("<Next>", 1)):
            win.bind(key, lambda _, n=amount: canvas.yview_scroll(n, "pages"))
        for key in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
            win.bind(key, self.wheel)
        win.bind("<Escape>", lambda _: win.destroy())
        win.grab_set()

    def wheel(self, event):
        direction = -1 if event.num == 4 or event.delta > 0 else 1
        self.canvas.yview_scroll(3 * direction, "units")

    def resize(self, event):
        self.canvas.itemconfigure(self.panel, width=event.width)
        for label in self.wrapped:
            label.configure(wraplength=max(180, event.width - 48))

    def clear(self):
        self.wrapped = []
        for parent in (self.body, self.nav, self.footer):
            for widget in parent.winfo_children():
                widget.destroy()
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
        style = dict(font=(ui.family, -14), fg=ui.fg, bg=ui.soft, insertbackground=ui.fg,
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
        title = sheet.field("Case title   ·   e.g. Backup check", fields.get("title", ""))
        scope = sheet.field("Scope   ·   e.g. March records", fields.get("scope", ""))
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
        sheet.text("Compare the same names", title=True)
        sheet.text("Use one name = value per line. Try copies = 3 under Expected and copies = 2 under Observed.")
        expected = sheet.field("Expected   ·   required", fields.get("expected", ""), 3)
        observed = sheet.field("Observed   ·   leave blank if unknown", fields.get("observed", ""), 3)
        impact = sheet.field("Impact   ·   why a difference matters", fields.get("impact", ""), 2)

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
        ("1   Name a check", "A case describes one question. Choose New case and give it a title and a scope, such as Backup check and March records."),
        ("2   Compare two values", "Enter copies = 3 in Expected and copies = 2 in Observed. Explain the missing copy under Impact, then select Compare."),
        ("3   Review the difference", "Check the evidence. Return it for changes or add a reason to accept a local draft. Nothing is submitted."),
    )),
    ("Files", "What should I save?", (
        ("Project", "Save project keeps all cases, tags, notes and the latest 20 comparisons per case in one new file. Open adds those cases to this session. Each requires fresh review."),
        ("Case or draft", "Save case keeps just the inputs and latest note. Export draft creates a text report. Use a new filename each time. Files are unencrypted."),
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
        editor(cases, dict(title="Backup check", scope="March records", expected="copies = 3",
                           observed="copies = 2", impact="One backup copy is missing."))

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
        sheet.action("Feedback", lambda: feedback(ui, sheet)).pack(side="left", padx=0)

    show(0)


def feedback(ui, sheet):
    sheet.clear()
    ui.label(sheet.nav, "BETA FEEDBACK", 12, ui.blue, "bold").pack(anchor="w")
    sheet.text("What happened?", title=True)
    sheet.text("Export only the four answers below. Remove sensitive details. Nothing is sent automatically.")
    area = ttk.Combobox(sheet.body, state="readonly", values=AREAS)
    area.current(0)
    area.pack(fill="x", pady=(2, 10))
    entries = [sheet.field(caption, lines=2) for caption in ("Steps to repeat", "Expected result", "Actual result")]

    def export():
        try:
            text = feedback_text(area.get(), *(w.get("1.0", "end-1c") for w in entries))
            path = filedialog.asksaveasfilename(parent=sheet.win, initialfile="feedback.json", defaultextension=".json")
            if path:
                private_write(Path(path), text)
                sheet.win.destroy()
        except (OSError, ValueError) as error:
            messagebox.showerror("Check feedback or choose a new filename", str(error), parent=sheet.win)

    sheet.action("Save feedback", export, True)
    sheet.action("Cancel", sheet.win.destroy)
