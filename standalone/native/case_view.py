"""Interactive case desk for local, user-supplied evidence."""

from collections import Counter
from functools import cached_property
import os
from pathlib import Path
import stat
import tkinter as tk
from tkinter import messagebox, ttk

from bounty_hunter.case_projects import (MAX_CASES, history_text, load_entries, matches, project_text,
                                         template_text, timeline)
from bounty_hunter.local_cases import SAMPLES, from_files, private_write


class _Recovery:
    """One opt-in case snapshot per workspace, owned by at most one desktop."""

    def __init__(self, workspace):
        from hashlib import sha256
        from performance import SessionMarker
        from workspace_ui import _pref_dir

        key = sha256(os.fsencode(os.path.normcase(workspace.absolute()))).hexdigest()[:32]
        self.path = _pref_dir() / f"case-recovery-{key}.snapshot"
        self.lock = SessionMarker()
        self.lock.name = self.path.stem + ".lock"
        self.previous = None

    @property
    def active(self):
        return self.lock.file is not None

    def generation(self):
        try:
            folder = self.path.parent.lstat()
        except FileNotFoundError:
            return None
        if not stat.S_ISDIR(folder.st_mode) or not self._private(folder):
            raise ValueError("Check the privacy of your recovery folder.")
        try:
            info = self.path.lstat()
        except FileNotFoundError:
            return None
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not self._private(info):
            raise ValueError("Recovery needs a private, regular file.")
        return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns

    @staticmethod
    def _private(info):
        if getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            return False
        return os.name != "posix" or (info.st_uid == os.getuid() and not info.st_mode & 0o077)

    def _require_owner(self, expected):
        if not self.lock.owns_lock() or self.generation() != expected:
            raise ValueError("Another window is using recovery or the file changed. Reopen Recovery.")

    def enable(self, entries):
        if self.generation() != self.previous:
            raise ValueError("Restore or clear the existing snapshot before enabling recovery.")
        self.lock.start()
        try:
            self.save(entries)
        except Exception:
            self.lock.close()
            raise

    def save(self, entries):
        from bounty_hunter.case_recovery import encode
        from workspace_ui import _atomic_write_private

        self._require_owner(self.previous)
        if not entries:
            return
        data, checksum = encode(entries)
        if self.previous is None:
            private_write(self.path, (checksum + data).decode("utf-8"))
        else:
            _atomic_write_private(self.path, checksum + data)
        self.previous = self.generation()

    def read(self, expected):
        from bounty_hunter.case_projects import MAX_BYTES
        from bounty_hunter.case_recovery import DIGEST_BYTES, checked_entries
        from workspace_ui import _read_regular_bytes

        if expected is None or self.generation() != expected:
            raise ValueError("Snapshot changed. Reopen Recovery.")
        raw = _read_regular_bytes(self.path, MAX_BYTES + DIGEST_BYTES)
        if self.generation() != expected:
            raise ValueError("Snapshot changed. Reopen Recovery.")
        return checked_entries(raw[DIGEST_BYTES:], raw[:DIGEST_BYTES])

    def clear(self, expected):
        if self.generation() != expected:
            raise ValueError("Snapshot changed. Reopen Recovery.")
        self.lock.start()
        try:
            self._require_owner(expected)
            if expected is not None:
                self.path.unlink()
            self.previous = None
        finally:
            self.lock.close()


class Cases:
    def __init__(self, app):
        self.ui = app
        self.project_dirty = False
        self.query = tk.StringVar(app.root)
        self.filter = tk.StringVar(app.root, "All states")
        self.active = None
        self.unsaved = set()
        self._resetting = False
        self.notice = "Start with Try examples, enter your own values in New case or open a saved project."

    @cached_property
    def book(self):
        from casebook import Casebook
        return Casebook(self.ui.workspace.parent / "local-cases")

    def close(self):
        if "snapshot" in self.__dict__:
            self.snapshot.lock.close()
        if "book" in self.__dict__:
            self.book.db.close()

    @cached_property
    def snapshot(self):
        return _Recovery(self.ui.workspace)

    def entries(self):
        return [self.book.entry(key) for key in self.book.ids] if self.active else []

    def recovery(self):
        from case_dialogs import recovery
        recovery(self)

    def update_recovery(self):
        if hasattr(self, "recovery_button") and self.recovery_button.winfo_exists():
            present = os.path.lexists(self.snapshot.path)
            self.recovery_button.configure(text="Recovery on" if self.snapshot.active else
                                           "Recover cases" if present else "Recovery")

    def _changed(self):
        if "snapshot" in self.__dict__ and self.snapshot.active:
            import sqlite3
            try:
                self.snapshot.save(self.entries())
            except (ValueError, OSError, sqlite3.Error):
                self.snapshot.lock.close()
                self.notice = "Recovery stopped. Save your work to a new file and check Recovery."
        self.ui.draw()

    def restore(self, entries):
        if len(self.book.ids) + len(entries) > MAX_CASES:
            raise ValueError(f"Restoring would exceed {MAX_CASES} cases. Use an empty session.")
        self.active = self.book.import_entries(entries)
        self.reset_filter()
        self.project_dirty = True
        self.notice = "Restored as new cases. Check History and save the project to a new file."

    def reset_filter(self):
        # The caller redraws the queue. The old search must not select a
        # different case during an import or edit.
        self._resetting = True
        try:
            self.query.set("")
            self.filter.set("All states")
        finally:
            self._resetting = False

    def examples(self):
        for sample in SAMPLES:
            self.book.save(sample)
        self.active = self.book.ids[0]
        self.notice = "Choose Compare pending, then check what changed in Retention review."
        self._changed()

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
        self._changed()

    def run_pending(self):
        counts = Counter(self.book.run(key) for key in self.pending)
        self.project_dirty = True
        self.reset_filter()
        self.notice = "  ·  ".join(f"{self.status_label(state)} ({count})" for state, count in counts.items())
        self._changed()

    def review(self, accept):
        from tkinter import simpledialog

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
        self._changed()

    def _file_problem(self, title, error):
        detail = self.ui.file_error(error) if isinstance(error, OSError) else str(error)
        messagebox.showerror(title, detail, parent=self.ui.root)

    def load(self):
        from tkinter import filedialog

        paths = filedialog.askopenfilenames(title="Open cases or projects",
                                            filetypes=[("CyberSnipe files", "*.json")])
        if not paths:
            return
        entries = []
        try:
            for path in paths:
                entries.extend(load_entries(Path(path)))
                if len(entries) > MAX_CASES:
                    raise ValueError(f"Open up to {MAX_CASES} cases in a session.")
            previous = len(self.book.ids)
            # Reopen an unchanged saved list without duplicating it. Never
            # replace unsaved work or carry session-only decisions across.
            reopen = (len(paths) == 1 and not self.unsaved and not self.project_dirty
                      and len(entries) == previous and all(
                          entry == self.book.entry(key) for entry, key in zip(entries, self.book.ids)))
            if not reopen and previous + len(entries) > MAX_CASES:
                raise ValueError(f"Open up to {MAX_CASES} cases in a session.")
            self.active = self.book.import_entries(entries)
        except (OSError, ValueError) as error:
            self._file_problem("No cases opened", error)
            return
        if reopen:
            del self.book.ids[:previous]
        self.reset_filter()
        verb = "Reopened" if reopen else "Added" if previous else "Opened"
        hint = "Choose History for saved comparisons." if entries[0]["history"] else "Compare the inputs to review them."
        self.notice = f"{verb} {len(entries)} {'case' if len(entries) == 1 else 'cases'}. {hint}"
        self._changed()

    def save_collection(self, template=False):
        from tkinter import filedialog

        name = "template" if template else "project"
        path = filedialog.asksaveasfilename(title=f"Save {name} as a new file",
                                           initialfile=f"CyberSnipe-{name}.json", defaultextension=".json")
        if not path:
            return
        try:
            if template:
                text = template_text(self.book.entry(self.active)["fields"])
            else:
                text = project_text(self.entries())
            private_write(Path(path), text)
        except (ValueError, OSError) as error:
            self._file_problem(f"Cannot save {name}", error)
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
        from tkinter import filedialog

        ext = ".txt" if draft else ".json"
        name = "CyberSnipe-draft" if draft else "CyberSnipe-case"
        path = filedialog.asksaveasfilename(title="Save to a new file", initialdir=Path.home(),
                                           initialfile=name + ext, defaultextension=ext)
        if not path:
            return
        try:
            private_write(Path(path), self.book.report(self.active) if draft else self.book.snapshot(self.active))
        except (OSError, ValueError) as error:
            self._file_problem("Unable to save", error)
            return
        if not draft:
            self.unsaved.discard(self.active)
        self.notice = "Draft saved. Use Save inputs to keep editable inputs." if draft else "Inputs and latest note saved. Tags and history are saved separately."
        self.ui.draw()

    def compare_files(self):
        from tkinter import filedialog

        paths = []
        for label in ("expected", "observed"):
            path = filedialog.askopenfilename(title=f"Select {label} values · UTF-8 text")
            if not path:
                return
            paths.append(Path(path))
        try:
            self.active = self.book.save(from_files(*paths))
        except (OSError, ValueError) as error:
            self._file_problem("Cannot compare files", error)
            return
        self.unsaved.add(self.active)
        self.run()

    def welcome(self, body):
        ui = self.ui
        body.rowconfigure(0, weight=1)
        body.columnconfigure((0, 1), weight=1, uniform="welcome")

        def column(index, heading, symbol, caption, hint):
            card = ui.card_frame(body, padx=20, pady=12)
            card.grid(row=0, column=index, sticky="nsew", padx=(0, 7) if index == 0 else (7, 0))
            ui.surface.heading(ui, card, heading, symbol)
            ui.label(card, caption, 14, ui.muted, wraplength=330, justify="left").pack(anchor="w")
            footer = tk.Frame(card, bg=ui.card)
            footer.pack(side="bottom", fill="x")
            ui.label(card, hint, 13, ui.muted, wraplength=340, justify="left").pack(
                side="bottom", anchor="w", pady=(0, 10))
            panel = ui.surface.card(card, ui.page, radius=12, padx=14, pady=8)
            panel.pack(fill="both", expand=True, pady=6)
            return panel, footer

        def example(panel, label, color, index):
            if index:
                tk.Frame(panel, height=1, bg=ui.edge).pack(fill="x")
            row = tk.Frame(panel, bg=ui.page)
            row.pack(fill="x", pady=1, expand=True)
            ui.label(row, label, 12, color, "bold").pack(anchor="w", pady=(0, 3))
            return row

        files, buttons = column(0, "Compare two files", "folder",
                                "Select expected, then observed values.",
                                "Use flat JSON or text with one name = value pair per line.")
        for i, (label, value, ink) in enumerate((("Expected", "On", ui.green), ("Observed", "Off", ui.amber))):
            row = example(files, label, ui.muted, i)
            ui.label(row, value, 14, ink, "bold").pack(side="right")
            ui.label(row, "Email alerts", 14).pack(side="left")
        ui.button(buttons, "Choose files", self.compare_files, True, side="left", padx=0)
        ui.button(buttons, "Try examples", self.examples, side="left")

        terminal, note = column(1, "From the terminal", "report",
                                "Check a sample case from the command line.",
                                "Replace CyberSnipe with your launcher name.")
        for i, (label, cmd) in enumerate((("Create", "sample -o example.json"), ("Check", "check example.json --json"))):
            row = example(terminal, label, ui.blue, i)
            line = ui.label(row, f"CyberSnipe cases {cmd}", wraplength=315, justify="left")
            line.configure(font=(ui.mono, -ui.px(12)))
            line.pack(anchor="w")
        ui.label(note, "See Guide for more commands.", 13, ui.muted).pack(anchor="w", pady=11)

    def edit(self, fields=None):
        from case_dialogs import editor
        editor(self, fields, editing=fields is not None)

    def draw(self, top):
        ui = self.ui
        ui.button(top, "New case", self.edit, True)
        ui.button(top, "Open", self.load)
        if ui.mode == "live":
            self.recovery_button = ui.button(top, "Recovery", self.recovery)
            self.update_recovery()
        if self.active is None:
            ui.label(top, "Offline cases", 21, weight="bold").pack(side="left")
            ui.surface.landscape(ui, top.master, "Compare two sets of values",
                                 "Record what you expected, what you saw and why it matters.",
                                 height=104).pack(fill="x", padx=22)
        else:
            single = len(self.book.ids) == 1
            ui.button(top, "Save with history" if single else "Save all cases", self.save_collection)
            if ui.mode == "live":
                caption = "Case details" if single else "Your cases"
                ui.label(top, caption, 21, weight="bold").pack(side="left")
                if self.project_dirty or self.unsaved:
                    message = "Unsaved changes" if self.unsaved else "History not saved"
                    ui.label(top, message, 13, ui.amber).pack(side="left", padx=14)
        ui.label(top.master, self.notice, 13, ui.muted, wraplength=810, justify="left").pack(side="bottom", anchor="w", padx=24, pady=(0, 15))
        body = tk.Frame(top.master, bg=ui.page)
        body.pack(fill="both", expand=True, padx=22, pady=16)
        if self.active is None:
            self.welcome(body)
            return
        if len(self.book.ids) == 1:
            self.details(body)
            return
        left = ui.card_frame(body, width=236, padx=14, pady=16)
        left.pack_propagate(False)
        left.pack(side="left", fill="y", padx=(0, 14))
        ui.label(left, "Search title, scope or tags", 13, ui.muted).pack(anchor="w", pady=(0, 4))
        search = tk.Entry(left, textvariable=self.query, bg=ui.soft, fg=ui.fg, insertbackground=ui.fg,
                          font=(ui.family, -ui.px(14)), relief="flat", highlightthickness=1,
                          highlightbackground=ui.edge, highlightcolor=ui.blue)
        search.accessible_name = "Search title, scope or tags"
        search.pack(fill="x", ipady=6)
        states = ttk.Combobox(left, textvariable=self.filter, state="readonly", values=(
            "All states", "Ready", self.status_label("In review"), "Needs evidence", "Matched", "Needs impact",
            "Changes requested", "Draft ready", "Extra observations"))
        states.accessible_name = "Filter cases by status"
        states.pack(fill="x", pady=(8, 14))
        summary = ui.label(left, "", 12, ui.muted)
        summary.pack(side="bottom", anchor="w", pady=(6, 0))
        compare = ui.button(left, "Compare pending", self.run_pending, side=None)
        listing = tk.Frame(left, bg=ui.card)
        listing.pack(fill="both", expand=True)
        queue = tk.Listbox(listing, width=1, height=1, selectbackground=ui.chip, selectforeground=ui.blue,
                           exportselection=False, fg=ui.fg, bg=ui.card, activestyle="none",
                           font=(ui.family, -ui.px(15)), borderwidth=0, selectborderwidth=0,
                           highlightthickness=1, highlightbackground=ui.card, highlightcolor=ui.blue)
        scroll = ttk.Scrollbar(listing, command=queue.yview)
        scroll.pack(side="right", fill="y")
        queue.accessible_name = "Cases"
        queue.configure(yscrollcommand=scroll.set)
        queue.pack(fill="both", expand=True)
        view = tk.Frame(body, bg=ui.page)
        view.pack(fill="both", expand=True)
        records = [self.book.db.get_case(key) for key in self.book.ids]
        visible = self.visible = []
        displayed = object()

        def display():
            nonlocal displayed
            # Filtering often keeps the same case. Preserve its scroll position and selection.
            key = self.active if visible else None
            if key == displayed:
                return
            displayed = key
            for child in view.winfo_children():
                child.destroy()
            if visible:
                self.details(view)
            else:
                ui.label(view, "No matches. Clear the search or change the filter.", 14, ui.muted).pack(pady=30)

        def refresh(_=None):
            if self._resetting:
                return
            visible.clear()
            self.pending = []
            state, query = self.filter.get(), self.query.get()
            titles = []
            for case in records:
                if state not in ("All states", self.status_label(case.status)) or not matches(case.metadata, query):
                    continue
                key = case.case_id
                visible.append(key)
                if case.status == "Ready":
                    self.pending.append(key)
                title = case.metadata["fields"]["title"]
                titles.append(title if len(title) <= 23 else title[:22] + "…")
            queue.delete(0, "end")
            if titles:
                queue.insert("end", *titles)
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

        # Include mouse paste and clear actions without rebuilding on every arrow key.
        token = self.query.trace_add("write", lambda *_: refresh())
        search.bind("<Destroy>", lambda _: self.query.trace_remove("write", token))
        states.bind("<<ComboboxSelected>>", refresh)
        queue.bind("<<ListboxSelect>>", choose)
        refresh()

    @staticmethod
    def status_label(state):
        return "Ready for review" if state == "In review" else state

    def status_color(self, state):
        if state in ("Matched", "Draft ready"):
            return self.ui.green
        if state in ("Needs evidence", "Needs impact", "Changes requested", "Extra observations"):
            return self.ui.amber
        return self.ui.blue

    def details(self, parent):
        ui = self.ui
        case = self.book.db.get_case(self.active)
        fields = case.metadata["fields"]
        card = ui.card_frame(parent, padx=18, pady=15)
        card.pack(fill="both", expand=True)
        title = tk.Frame(card, bg=ui.card)
        title.pack(fill="x")
        status = self.status_label(case.status)
        badge = ui.surface.card(title, ui.soft, radius=10, padx=12, pady=5)
        badge.pack(side="right")
        ui.label(badge, status, 12, self.status_color(case.status), "bold").pack()
        ui.label(title, fields["title"], 20, weight="bold", anchor="w").pack(side="left", padx=(0, 8))
        ui.label(card, "Scope   ·   " + fields["scope"], 13, ui.muted).pack(anchor="w", pady=(4, 12))
        tools = tk.Frame(card, bg=ui.card)
        tools.pack(fill="x", pady=(0, 12))
        for name, action in (("History", self.history), ("Save template", lambda: self.save_collection(True)),
                             ("Compare files", self.compare_files)):
            ui.button(tools, name, action, side="left", padx=(0, 6))
        actions = tk.Frame(card, bg=ui.card)
        actions.pack(fill="x", side="bottom", pady=(12, 0))
        if case.status == "In review":
            ui.button(actions, "Create draft", lambda: self.review(True), True)
            ui.button(actions, "Request changes", lambda: self.review(False))
        elif case.status == "Draft ready":
            ui.button(actions, "Export draft", lambda: self.write(True), True)
        elif case.status == "Ready":
            ui.button(actions, "Run comparison", self.run, True)
        ui.button(actions, "Edit", lambda: self.edit(fields))
        ui.button(actions, "Save inputs", self.write)
        inset = ui.surface.card(card, ui.page, radius=12, padx=14, pady=12)
        inset.pack(fill="both", expand=True)
        text = tk.Text(inset, bg=ui.page, fg=ui.fg, font=(ui.family, -ui.px(14)), wrap="word", width=1, height=1,
                       borderwidth=0, highlightthickness=0, spacing3=4)
        bar = ttk.Scrollbar(inset, command=text.yview)
        text.accessible_name = "Case details"
        text.configure(yscrollcommand=bar.set)
        bar.pack(side="right", fill="y")
        text.pack(fill="both", expand=True)
        text.tag_configure("section", foreground=ui.blue, font=(ui.family, -ui.px(13), "bold"))
        if case.metadata["tags"]:
            text.insert("end", "Tags   ·   " + ", ".join(case.metadata["tags"]) + "\n\n", "section")
        if case.status == "Draft ready":
            text.insert("end", self.book.report(self.active))
        else:
            if case.status == "Ready":
                blocks = [("Expected", fields["expected"]), ("Observed", fields["observed"])]
            else:
                rows = self.book.describe(fields)
                differences = [line for status, line in rows if status != "Matched"]
                matched = [line for status, line in rows if status == "Matched"]
                blocks = [("What needs attention", "\n".join(differences))] if differences else []
                if matched:
                    blocks.append(("What matched", "\n".join(matched)))
            if fields["impact"]:
                blocks.insert(2 if case.status == "Ready" else 1, ("Why it matters", fields["impact"]))
            if case.metadata["notes"]:
                blocks.append(("Review notes", case.metadata["notes"]))
            for heading, content in blocks:
                text.insert("end", heading + "\n", "section")
                text.insert("end", (content or "Missing") + "\n\n")
        text.configure(state="disabled")
