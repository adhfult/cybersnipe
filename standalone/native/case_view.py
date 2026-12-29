"""Interactive case desk for local, user-supplied evidence."""

from collections import Counter
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog

from casebook import Casebook, FIELDS, SAMPLES, private_write, read_case


class Cases:
    def __init__(self, app):
        self.ui = app
        self.book = Casebook(app.workspace.parent / "local-cases")
        for sample in SAMPLES:
            self.book.save(sample)
        self.active = self.book.ids[0]
        self.visible = True
        self.unsaved = set()
        self.notice = "Try a sample or create a local case. Save a copy to keep your work."

    def toggle(self):
        self.visible = not self.visible
        self.ui.draw()

    def select(self, case_id):
        self.active = case_id
        self.notice = "Case files contain plain text. Use sanitized data only."
        self.ui.draw()

    def run(self):
        state = self.book.run(self.active)
        self.notice = {
            "In review": "A difference needs your review. Check the evidence before drafting.",
            "Matched": "All expected values match. No draft is needed.",
            "Needs evidence": "Edit the case to supply missing observations, then run again.",
            "Needs impact": "Describe the impact of the difference, then run again.",
        }[state]
        self.ui.draw()

    def run_pending(self):
        counts = Counter(self.book.run_pending())
        self.notice = "   /   ".join(f"{state}   {count}" for state, count in counts.items())
        self.ui.draw()

    def review(self, accept):
        note = simpledialog.askstring("Local review", "Record a reason for this decision.\n"
                                      "This is a local review only. Nothing will be submitted.",
                                      parent=self.ui.root)
        if note is None:
            return
        try:
            self.book.review(self.active, accept, note)
        except ValueError as error:
            messagebox.showerror("Review incomplete", str(error))
            return
        self.unsaved.add(self.active)
        self.notice = "Export the draft for review." if accept else "Edit the observations and rerun the comparison."
        self.ui.draw()

    def edit(self, new=False):
        ui = self.ui
        data = {} if new else self.book.db.get_case(self.active).metadata["fields"]
        dialog = tk.Toplevel(ui.root, bg=ui.card, padx=20, pady=16)
        dialog.title("New case" if new else "Edit case")
        dialog.transient(ui.root)
        ui.label(dialog, "Add sanitized, local observations only. No addresses or credentials.", 13, ui.blue).pack(anchor="w")
        def next_field(event):
            event.widget.tk_focusNext().focus_set()
            return "break"

        widgets = {}
        for name, caption, height in zip(FIELDS, (
            "Case title", "Scope or record label", "Expected controls   ·   One name = value per line",
            "Observed controls   ·   Use the same names", "Impact if different"), (1, 1, 4, 4, 3)):
            ui.label(dialog, caption, 13, ui.muted).pack(anchor="w", pady=(9, 3))
            widget = tk.Text(dialog, height=height, width=60, font=(ui.family, -14), wrap="word",
                             bg=ui.soft, fg=ui.fg, insertbackground=ui.fg, borderwidth=0, padx=8, pady=5)
            widget.insert("1.0", data.get(name, ""))
            widget.pack(fill="x")
            widget.bind("<Tab>", next_field)
            widgets[name] = widget

        def apply():
            try:
                fields = {key: w.get("1.0", "end-1c") for key, w in widgets.items()}
                self.active = self.book.save(fields, case_id=None if new else self.active)
            except ValueError as error:
                messagebox.showerror("Check your inputs", str(error), parent=dialog)
                return
            dialog.destroy()
            self.unsaved.add(self.active)
            self.notice = "Changes held in this session. Run comparison to refresh the evidence."
            ui.draw()

        buttons = tk.Frame(dialog, bg=ui.card)
        buttons.pack(fill="x", pady=(12, 0))
        ui.button(buttons, "Apply changes" if not new else "Create case", apply, True)
        ui.button(buttons, "Cancel", dialog.destroy)
        dialog.bind("<Escape>", lambda _: dialog.destroy())
        widgets["title"].focus_set()
        dialog.grab_set()

    def load(self):
        path = filedialog.askopenfilename(title="Open a saved case", filetypes=[("CyberSnipe case", "*.json")])
        if not path:
            return
        try:
            data, notes = read_case(Path(path))
            self.active = self.book.save(data, notes=notes)
        except (OSError, ValueError):
            messagebox.showerror("Cannot open case", "Choose a valid CyberSnipe case JSON file up to 128 KB.")
            return
        self.notice = "Loaded as unreviewed. Run comparison to verify the inputs."
        self.ui.draw()

    def write(self, draft=False):
        ext = ".txt" if draft else ".json"
        name = "CyberSnipe-draft" if draft else "CyberSnipe-case"
        path = filedialog.asksaveasfilename(title="Save to a new file", initialdir=Path.home(),
                                           initialfile=name + ext, defaultextension=ext)
        if not path:
            return
        try:
            private_write(Path(path), self.book.report(self.active) if draft else self.book.snapshot(self.active))
        except (OSError, ValueError):
            messagebox.showerror("Unable to save", "Choose a new file in a writable directory.")
            return
        if not draft:
            self.unsaved.discard(self.active)
        self.notice = "Draft saved. Use Save case to keep editable inputs." if draft else "Case saved. Reopening requires a fresh review."
        self.ui.draw()

    def draw(self, top):
        ui = self.ui
        ui.button(top, "New case", lambda: self.edit(True), True)
        ui.button(top, "Open case", self.load)
        hero = tk.Canvas(ui.panel, height=103, bg="#101935", highlightthickness=0)
        hero.pack(fill="x")
        hero.create_image(0, -12, anchor="nw", image=ui.scene)
        hero.create_text(24, 34, text="Case workspace", anchor="w", fill="#f3f7ff", font=(ui.family, -26, "bold"))
        hero.create_text(25, 72, text="Local evidence review   /   No target access or submissions",
                         anchor="w", fill="#c9d8ef", font=(ui.family, -14))
        ui.label(ui.panel, self.notice, 13, ui.muted).pack(side="bottom", anchor="w", padx=24, pady=(0, 15))
        body = tk.Frame(ui.panel, bg=ui.page)
        body.pack(fill="both", expand=True, padx=22, pady=16)
        left = tk.Frame(body, bg=ui.card, padx=12, pady=14)
        left.pack(side="left", fill="y", padx=(0, 14))
        ui.label(left, f"Cases   /   {len(self.book.ids)}", 14, ui.muted, "bold").pack(anchor="w", padx=5, pady=(0, 10))
        queue = tk.Listbox(left, width=24, height=1, selectbackground=ui.soft, selectforeground=ui.blue,
                           exportselection=False, fg=ui.fg, bg=ui.card, activestyle="none",
                           font=(ui.family, -14), borderwidth=0, highlightthickness=0)
        pending = 0
        for index, key in enumerate(self.book.ids):
            case = self.book.db.get_case(key)
            pending += case.status == "Ready"
            title = case.metadata["fields"]["title"]
            marker = "*" if key in self.unsaved else ""
            queue.insert("end", f" {index+1:02}   {marker}{title[:20]}")
            if case.status != "Ready":
                queue.itemconfig(index, fg=self.status_color(case.status))
        queue.pack(fill="both", expand=True)
        current = self.book.ids.index(self.active)
        queue.selection_set(current)
        queue.activate(current)
        queue.see(current)

        def choose(_):
            if queue.curselection():
                key = self.book.ids[queue.curselection()[0]]
                if key != self.active:
                    self.select(key)

        queue.bind("<<ListboxSelect>>", choose)
        if pending:
            buttons = tk.Frame(left, bg=ui.card)
            buttons.pack(fill="x", pady=10)
            ui.button(buttons, f"Compare pending ({pending})", self.run_pending).pack(side="top", fill="x", padx=0)
        ui.label(left, f"{len(self.unsaved)} unsaved", 12, ui.muted).pack(anchor="w", padx=4)
        self.details(body)

    def status_color(self, state):
        if state in ("Matched", "Draft ready"):
            return self.ui.green
        if state in ("Needs evidence", "Needs impact", "Changes requested"):
            return "#995000" if self.ui.light else "#ffbf77"
        return self.ui.blue

    def details(self, parent):
        ui = self.ui
        case = self.book.db.get_case(self.active)
        fields = case.metadata["fields"]
        card = tk.Frame(parent, bg=ui.card, padx=18, pady=15)
        card.pack(fill="both", expand=True)
        title = tk.Frame(card, bg=ui.card)
        title.pack(fill="x")
        ui.label(title, case.status, 13, self.status_color(case.status), "bold").pack(side="right")
        ui.label(title, fields["title"], 18, weight="bold").pack(side="left", padx=(0, 8))
        ui.label(card, fields["scope"], 13, ui.muted).pack(anchor="w", pady=(4, 12))
        actions = tk.Frame(card, bg=ui.card)
        actions.pack(fill="x", side="bottom", pady=(12, 0))
        if case.status == "In review":
            ui.button(actions, "Accept draft", lambda: self.review(True), True)
            ui.button(actions, "Return", lambda: self.review(False))
        elif case.status == "Draft ready":
            ui.button(actions, "Export draft", lambda: self.write(True), True)
        elif case.status == "Ready":
            ui.button(actions, "Run comparison", self.run, True)
        ui.button(actions, "Edit", self.edit)
        ui.button(actions, "Save case", self.write)
        text = tk.Text(card, bg=ui.card, fg=ui.fg, font=(ui.family, -14), wrap="word", width=1, height=1,
                       borderwidth=0, highlightthickness=0, spacing3=3)
        bar = tk.Scrollbar(card, command=text.yview)
        text.configure(yscrollcommand=bar.set)
        bar.pack(side="right", fill="y")
        text.pack(fill="both", expand=True)
        text.tag_configure("section", foreground=ui.blue, font=(ui.family, -13, "bold"))
        if case.status == "Draft ready":
            text.insert("end", self.book.report(self.active))
        else:
            blocks = [("Expected", fields["expected"]), ("Observed", fields["observed"])] if case.status == "Ready" else [
                ("Evidence comparison", "\n".join(self.book.evidence(self.active)))]
            blocks.append(("Reported impact", fields["impact"]))
            if case.metadata["notes"]:
                blocks.append(("Review notes", case.metadata["notes"]))
            for heading, content in blocks:
                text.insert("end", heading + "\n", "section")
                text.insert("end", (content or "Missing") + "\n\n")
        text.configure(state="disabled")
