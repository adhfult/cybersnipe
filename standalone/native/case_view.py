"""Interactive case desk for local, user-supplied evidence."""

from collections import Counter
from functools import cached_property
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk

from case_dialogs import editor
from bounty_hunter.case_projects import (MAX_CASES, history_text, load_entries, matches, project_text,
                                         template_text, timeline)
from bounty_hunter.local_cases import SAMPLES, from_files, private_write


class Cases:
    def __init__(self, app):
        self.ui = app
        self.project_dirty = False
        self.query = tk.StringVar(app.root)
        self.filter = tk.StringVar(app.root, "All states")
        self.active = None
        self.unsaved = set()
        self.notice = "Choose Guide for a fictional example or New case to start with your own values."

    @cached_property
    def book(self):
        from casebook import Casebook
        return Casebook(self.ui.workspace.parent / "local-cases")

    def close(self):
        if "book" in self.__dict__:
            self.book.db.close()

    def reset_filter(self):
        self.query.set("")
        self.filter.set("All states")

    def examples(self):
        for sample in SAMPLES:
            self.book.save(sample)
        self.active = self.book.ids[0]
        self.notice = "Choose Compare pending to review all three examples."
        self.ui.draw()

    def run(self):
        self.reset_filter()
        state = self.book.run(self.active)
        self.project_dirty = True
        self.notice = {
            "In review": "Check both values before creating a draft. Nothing will be submitted.",
            "Matched": "All fields match. No draft is needed.",
            "Extra observations": "Review the extra fields. Edit the baseline if they belong in the comparison.",
            "Needs evidence": "Edit the case to supply missing observations, then run again.",
            "Needs impact": "Describe the impact of the difference, then run again.",
        }[state]
        self.ui.draw()

    def run_pending(self):
        counts = Counter(self.book.run(key) for key in self.pending)
        self.project_dirty = True
        self.reset_filter()
        self.notice = "  ·  ".join(f"{state} ({count})" for state, count in counts.items())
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
        self.reset_filter()
        self.unsaved.add(self.active)
        self.notice = "Export the draft for review." if accept else "Edit the observations and rerun the comparison."
        self.ui.draw()

    def load(self):
        paths = filedialog.askopenfilenames(title="Add cases or projects to this session",
                                            filetypes=[("CyberSnipe files", "*.json")])
        if not paths:
            return
        entries = []
        try:
            for path in paths:
                entries.extend(load_entries(Path(path)))
                if len(self.book.ids) + len(entries) > MAX_CASES:
                    raise ValueError(f"Open up to {MAX_CASES} cases in a session.")
        except (OSError, ValueError) as error:
            messagebox.showerror("No cases opened", f"{Path(path).name}\n{error}")
            return
        self.active = self.book.import_entries(entries)
        self.reset_filter()
        self.notice = f"Added {len(entries)} cases. Compare the inputs to review them again."
        self.ui.draw()

    def save_collection(self, template=False):
        name = "template" if template else "project"
        path = filedialog.asksaveasfilename(title=f"Save {name} as a new file",
                                           initialfile=f"CyberSnipe-{name}.json", defaultextension=".json")
        if not path:
            return
        try:
            if template:
                text = template_text(self.book.entry(self.active)["fields"])
            else:
                text = project_text([self.book.entry(key) for key in self.book.ids])
            private_write(Path(path), text)
        except (ValueError, OSError) as error:
            messagebox.showerror(f"Cannot save {name}", str(error))
            return
        if not template:
            self.project_dirty = False
            self.unsaved.clear()
        self.notice = "Template saved with expected values only." if template else "Saved all cases, tags, notes and history."
        self.ui.draw()

    def history(self):
        content = history_text(timeline(self.book.entry(self.active)))
        self.ui._plain_window("Comparison history   ·   Last 20 runs", content)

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
        self.notice = "Draft saved. Use Save inputs to keep editable inputs." if draft else "Inputs and latest note saved. Tags and history are saved separately."
        self.ui.draw()

    def compare_files(self):
        paths = []
        for label in ("expected", "observed"):
            path = filedialog.askopenfilename(title=f"Select {label} values · UTF-8 text")
            if not path:
                return
            paths.append(Path(path))
        try:
            self.active = self.book.save(from_files(*paths))
        except (OSError, ValueError) as error:
            messagebox.showerror("Cannot compare files", str(error))
            return
        self.unsaved.add(self.active)
        self.run()

    def welcome(self, body):
        ui = self.ui
        body.rowconfigure(0, weight=1)
        body.columnconfigure((0, 1), weight=1, uniform="welcome")
        for column, heading, caption in (
            (0, "Compare two files", "Choose expected and observed values. Use flat JSON or one name = value per line in text files."),
            (1, "From the terminal", "Try the CLI with a sample. Open the saved JSON here to review it or check it again in a script."),
        ):
            card = ui.card_frame(body, padx=22, pady=22)
            card.grid(row=0, column=column, sticky="nsew", padx=(0, 7) if column == 0 else (7, 0))
            ui.label(card, heading, 19, weight="bold").pack(anchor="w")
            ui.label(card, caption, 14, ui.muted, wraplength=350, justify="left").pack(anchor="w", pady=(8, 16))
            panel = tk.Frame(card, bg=ui.soft, padx=12, pady=12)
            panel.pack(fill="x")
            if column == 0:
                for label, value in (("Expected", "email alerts = On"), ("Observed", "email alerts = Off")):
                    row = tk.Frame(panel, bg=ui.soft)
                    row.pack(fill="x", pady=3)
                    ui.label(row, label, 13, ui.blue, "bold", width=11, anchor="w").pack(side="left")
                    ui.label(row, value, 14).pack(side="left")
                buttons = tk.Frame(card, bg=ui.card)
                buttons.pack(fill="x", pady=18)
                ui.button(buttons, "Choose files", self.compare_files, True).pack(side="left", padx=(0, 8))
                ui.button(buttons, "Try examples", self.examples).pack(side="left", padx=0)
            else:
                for cmd in ("sample -o example.json", "check example.json --json"):
                    ui.label(panel, f"CyberSnipe cases {cmd}", 13, ui.blue).pack(anchor="w", pady=3)
                ui.label(card, "Use your launcher's filename in place of CyberSnipe. See Guide for more commands.",
                         13, ui.muted, wraplength=340, justify="left").pack(anchor="w", pady=18)

    def draw(self, top):
        ui = self.ui
        ui.button(top, "New case", lambda: editor(self), True)
        ui.button(top, "Open", self.load)
        if self.active is None:
            hero = tk.Canvas(ui.panel, height=103, bg="#101935", highlightthickness=0)
            hero.pack(fill="x")
            hero.create_image(0, -12, anchor="nw", image=ui.scene)
            hero.create_text(24, 34, text="Compare two sets of values", anchor="w", fill="#f3f7ff",
                             font=(ui.family, -26, "bold"))
            hero.create_text(25, 72, text="A case records what you expected, what you saw and why it matters.",
                             anchor="w", fill="#c9d8ef", font=(ui.family, -14))
        else:
            single = len(self.book.ids) == 1
            ui.button(top, "Save with history" if single else "Save all cases", self.save_collection)
            if ui.mode == "live":
                caption = "Case details" if single else "Your cases"
                ui.label(top, caption, 21, weight="bold").pack(side="left")
                if self.project_dirty or self.unsaved:
                    message = "Unsaved changes" if self.unsaved else "History not saved"
                    ui.label(top, message, 13, ui.amber).pack(side="left", padx=14)
        ui.label(ui.panel, self.notice, 13, ui.muted, wraplength=810, justify="left").pack(side="bottom", anchor="w", padx=24, pady=(0, 15))
        body = tk.Frame(ui.panel, bg=ui.page)
        body.pack(fill="both", expand=True, padx=22, pady=16)
        if self.active is None:
            self.welcome(body)
            return
        if len(self.book.ids) == 1:
            self.details(body)
            return
        left = ui.card_frame(body, width=278, padx=12, pady=14)
        left.pack_propagate(False)
        left.pack(side="left", fill="y", padx=(0, 14))
        ui.label(left, "Search title, scope or tags", 13, ui.muted).pack(anchor="w", pady=(0, 4))
        search = tk.Entry(left, textvariable=self.query, bg=ui.soft, fg=ui.fg, insertbackground=ui.fg,
                          font=(ui.family, -14), relief="flat")
        search.pack(fill="x", ipady=4)
        states = ttk.Combobox(left, textvariable=self.filter, state="readonly", values=(
            "All states", "Ready", "In review", "Needs evidence", "Matched", "Needs impact",
            "Changes requested", "Draft ready", "Extra observations"))
        states.pack(fill="x", pady=7)
        summary = ui.label(left, "", 12, ui.muted)
        summary.pack(side="bottom", anchor="w", pady=(6, 0))
        compare = ui.button(left, "Compare pending", self.run_pending)
        listing = tk.Frame(left, bg=ui.card)
        listing.pack(fill="both", expand=True)
        queue = tk.Listbox(listing, width=1, height=1, selectbackground=ui.soft, selectforeground=ui.blue,
                           exportselection=False, fg=ui.fg, bg=ui.card, activestyle="none",
                           font=(ui.family, -14), borderwidth=0, highlightthickness=0)
        scroll = ttk.Scrollbar(listing, command=queue.yview)
        scroll.pack(side="right", fill="y")
        queue.configure(yscrollcommand=scroll.set)
        queue.pack(fill="both", expand=True)
        view = tk.Frame(body, bg=ui.page)
        view.pack(fill="both", expand=True)
        records = [self.book.db.get_case(key) for key in self.book.ids]
        visible = []

        def display():
            for child in view.winfo_children():
                child.destroy()
            if visible:
                self.details(view)
            else:
                ui.label(view, "No matches. Clear the search or change the filter.", 14, ui.muted).pack(pady=30)

        def refresh(_=None):
            visible.clear()
            queue.delete(0, "end")
            self.pending = []
            for case in records:
                if self.filter.get() not in ("All states", case.status) or not matches(case.metadata, self.query.get()):
                    continue
                key = case.case_id
                visible.append(key)
                if case.status == "Ready":
                    self.pending.append(key)
                title = case.metadata["fields"]["title"]
                queue.insert("end", title if len(title) <= 30 else title[:29] + "…")
            compare.pack_forget()
            if self.pending:
                compare.configure(text=f"Compare pending ({len(self.pending)})")
                compare.pack(side="bottom", before=listing, fill="x", padx=0)
            summary.configure(text=f"Showing {len(visible)} of {len(records)} cases")
            if visible:
                if self.active not in visible:
                    self.active = visible[0]
                current = visible.index(self.active)
                queue.selection_set(current)
                queue.activate(current)
                queue.see(current)
            display()

        def choose(_):
            selected = queue.curselection()
            if selected and visible[selected[0]] != self.active:
                self.active = visible[selected[0]]
                display()

        search.bind("<KeyRelease>", refresh)
        states.bind("<<ComboboxSelected>>", refresh)
        queue.bind("<<ListboxSelect>>", choose)
        refresh()

    def status_color(self, state):
        if state in ("Matched", "Draft ready"):
            return self.ui.green
        if state in ("Needs evidence", "Needs impact", "Changes requested", "Extra observations"):
            return "#995000" if self.ui.light else "#ffbf77"
        return self.ui.blue

    def details(self, parent):
        ui = self.ui
        case = self.book.db.get_case(self.active)
        fields = case.metadata["fields"]
        card = ui.card_frame(parent, padx=18, pady=15)
        card.pack(fill="both", expand=True)
        title = tk.Frame(card, bg=ui.card)
        title.pack(fill="x")
        status = "Ready for review" if case.status == "In review" else case.status
        ui.label(title, status, 13, self.status_color(case.status), "bold").pack(side="right")
        ui.label(title, fields["title"], 18, weight="bold").pack(side="left", padx=(0, 8))
        ui.label(card, "Scope   ·   " + fields["scope"], 13, ui.muted).pack(anchor="w", pady=(4, 6))
        tools = tk.Frame(card, bg=ui.card)
        tools.pack(fill="x", pady=(0, 8))
        for name, action in (("History", self.history), ("Save template", lambda: self.save_collection(True)),
                             ("Compare files", self.compare_files)):
            ui.button(tools, name, action).pack(side="left", padx=(0, 6))
        actions = tk.Frame(card, bg=ui.card)
        actions.pack(fill="x", side="bottom", pady=(12, 0))
        if case.status == "In review":
            ui.button(actions, "Create draft", lambda: self.review(True), True)
            ui.button(actions, "Request changes", lambda: self.review(False))
        elif case.status == "Draft ready":
            ui.button(actions, "Export draft", lambda: self.write(True), True)
        elif case.status == "Ready":
            ui.button(actions, "Run comparison", self.run, True)
        ui.button(actions, "Edit", lambda: editor(self, fields, editing=True))
        ui.button(actions, "Save inputs", self.write)
        text = tk.Text(card, bg=ui.card, fg=ui.fg, font=(ui.family, -14), wrap="word", width=1, height=1,
                       borderwidth=0, highlightthickness=0, spacing3=3)
        bar = ttk.Scrollbar(card, command=text.yview)
        text.configure(yscrollcommand=bar.set)
        bar.pack(side="right", fill="y")
        text.pack(fill="both", expand=True)
        text.tag_configure("section", foreground=ui.blue, font=(ui.family, -13, "bold"))
        if case.metadata["tags"]:
            text.insert("end", "Tags   ·   " + ", ".join(case.metadata["tags"]) + "\n\n", "section")
        if case.status == "Draft ready":
            text.insert("end", self.book.report(self.active))
        else:
            blocks = [("Expected", fields["expected"]), ("Observed", fields["observed"])] if case.status == "Ready" else [
                ("Comparison result", "\n".join(self.book.evidence(self.active)))]
            if fields["impact"]:
                blocks.append(("Why it matters", fields["impact"]))
            if case.metadata["notes"]:
                blocks.append(("Review notes", case.metadata["notes"]))
            for heading, content in blocks:
                text.insert("end", heading + "\n", "section")
                text.insert("end", (content or "Missing") + "\n\n")
        text.configure(state="disabled")
