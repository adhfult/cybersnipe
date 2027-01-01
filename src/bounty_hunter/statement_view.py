"""Desktop spending history. File pickers and Tk updates stay on the UI thread."""

from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
from queue import Empty, SimpleQueue
import sqlite3
from threading import Thread
import tkinter as tk
from tkinter import filedialog, messagebox

from .core.spend import _money
from .core.statements import export_csv, monthly_report, reconcile


def _usd(amount):
    return _money(Decimal(amount), detail=True)


def _calls(count):
    return f"{count} call" if count == 1 else f"{count} calls"


def _rows(report):
    for day, row in report["days"].items():
        suffix = f"    ·    {row['unpriced_calls']} unpriced" if row["unpriced_calls"] else ""
        yield f"{day}    ·    {_usd(row['known_usd'])}    ·    {_calls(row['calls'])}{suffix}"


def _chart(sheet, report):
    ui = sheet.ui
    chart = tk.Canvas(sheet.body, bg=ui.soft, bd=0, highlightthickness=0, height=154, width=1)
    chart.pack(fill="x", pady=(6, 8))
    series = list(report["days"].values())
    peak = max(Decimal(row["known_usd"]) for row in series)

    def paint(event):
        chart.delete("all")
        step = (event.width - 28) / len(series)
        for y in (24, 76, 128):
            chart.create_line(14, y, event.width - 14, y, fill=ui.edge)
        for index, row in enumerate(series):
            x = 14 + index * step
            top = 128
            for key, color in (("recorded_usd", ui.blue), ("estimated_usd", ui.accent)):
                amount = Decimal(row[key])
                if amount:
                    height = max(1, float(amount * 100 / peak))
                    chart.create_rectangle(x + 1, top - height, x + step - 1, top, fill=color, outline="")
                    top -= height
            if row["unpriced_calls"]:
                chart.create_text(x + step / 2, top - 9, text="?", fill=ui.amber)
            if index % 7 == 0:
                chart.create_text(x + step / 2, 142, text=str(index + 1), fill=ui.muted)

    chart.bind("<Configure>", paint)
    box = tk.Listbox(sheet.body, width=1, height=3, bg=ui.soft, fg=ui.fg, selectbackground=ui.chip,
                     selectforeground=ui.blue, font=(ui.family, -ui.px(13)), relief="flat",
                     highlightbackground=ui.soft, highlightcolor=ui.accent, exportselection=False)
    box.accessible_name = "Daily subtotals in USD, UTC. Use up and down to select a day"
    box.pack(fill="x", pady=(0, 8))
    for text in _rows(report):
        box.insert("end", text)

    detail = ui.label(sheet.body, "", 13, ui.muted, justify="left", wraplength=315)
    detail.pack(anchor="w")
    sheet.wrapped.append(detail)

    def breakdown(_=None):
        if box.curselection():
            row = series[box.curselection()[0]]
            detail.configure(text=f"Recorded {_usd(row['recorded_usd'])}    Estimated {_usd(row['estimated_usd'])}"
                             f"    Unpriced calls {row['unpriced_calls']}")

    box.bind("<<ListboxSelect>>", breakdown)

    def select(i):
        i = min(max(0, i), len(series) - 1)
        box.selection_clear(0, "end")
        box.selection_set(i)
        box.activate(i)
        box.see(i)
        breakdown()

    def click(event):
        select(int((event.x - 14) * len(series) / max(1, chart.winfo_width() - 28)))
        box.focus_set()

    chart.bind("<Button-1>", click)
    select(next((i for i, row in enumerate(series) if row["calls"]), 0))
    box.bind("<FocusIn>", lambda _: sheet.reveal(box))


class StatementView:
    def __init__(self, ui):
        from case_dialogs import Sheet

        self.sheet = Sheet(ui, "Monthly statements", height=720)
        self.workspace = ui.workspace
        self.month = datetime.now(timezone.utc).strftime("%Y-%m")
        self.pending = None
        self.sheet.win.bind("<Destroy>", self.close, add="+")
        self.load()

    def close(self, event):
        if event.widget is self.sheet.win and self.pending is not None:
            self.sheet.win.after_cancel(self.pending)
            self.pending = None

    def load(self):
        sheet = self.sheet
        self.report = None
        sheet.clear()
        sheet.text("Reading local statement…", title=True)
        sheet.action("Done", sheet.win.destroy).focus_set()
        result = SimpleQueue()
        workspace, month = self.workspace, self.month

        def work():
            try:
                result.put(monthly_report(workspace, month))
            except (OSError, ValueError, sqlite3.Error, ArithmeticError):
                result.put(None)

        def collect():
            self.pending = None
            try:
                self.report = result.get_nowait()
            except Empty:
                self.pending = sheet.win.after(30, collect)
                return
            self.draw()

        Thread(target=work, daemon=True, name="monthly-statement").start()
        self.pending = sheet.win.after(15, collect)

    def shift(self, months):
        year, month = map(int, self.month.split("-"))
        year, index = divmod(year * 12 + month - 1 + months, 12)
        if 1 <= year <= 9999:
            self.month = f"{year:04d}-{index + 1:02d}"
            self.load()

    def draw(self):
        sheet, report = self.sheet, self.report
        ui = sheet.ui
        sheet.clear()
        ui.button(sheet.nav, "Previous", lambda: self.shift(-1), side="left", padx=0)
        ui.button(sheet.nav, "Next", lambda: self.shift(1))
        ui.label(sheet.nav, self.month + " UTC", 15, weight="bold").pack(expand=True, pady=7)
        sheet.action("Done", sheet.win.destroy, True).focus_set()
        if report is None:
            sheet.text("Statement unavailable", title=True)
            sheet.text("Couldn’t read the cost ledger. A new workspace may have no usage yet.")
            sheet.action("Refresh", self.load)
            return
        total = report["total"]
        amount = _usd(total["known_usd"])
        if total["unpriced_calls"] and not Decimal(total["known_usd"]):
            amount = "Unpriced"
        sheet.text(f"{amount}   ·   Known spend", title=True)
        sheet.text(f"Recorded {_usd(total['recorded_usd'])}     Estimated {_usd(total['estimated_usd'])}"
                   f"     Unpriced calls {total['unpriced_calls']}", accent=True)
        if total["calls"]:
            _chart(sheet, report)
            sheet.text("Daily USD   ·   Recorded below, estimates above, ? for unpriced calls. Select a bar or use the list.")
        else:
            sheet.text("No usage recorded for this month.")
        if "comparison" in report:
            self.comparison()
        else:
            for name, row in report["providers"].items():
                sheet.text(f"{name}    ·    {_usd(row['known_usd'])}    ·    {_calls(row['calls'])}"
                           f"    ·    {row['unpriced_calls']} unpriced")
        sheet.text("Recorded costs can include earlier estimates. Zero-amount entries use current prices and local-provider settings. "
                   "Unpriced calls are excluded. This workspace can cover only part of your invoice.")
        sheet.text("Compare a local CSV with columns month,provider,currency,amount. Use one USD usage subtotal "
                   "per provider for this UTC month. Exclude taxes, credits and fees. Imported rows stay in memory.")
        sheet.text("Export saves a plain-text CSV of this snapshot including any invoice comparison. Keep it private.")
        sheet.action("Export CSV", self.export)
        sheet.action("Compare CSV", self.compare)

    def comparison(self):
        sheet = self.sheet
        title = sheet.ui.label(sheet.body, "Invoice minus workspace", 16, weight="bold")
        title.pack(anchor="w", pady=6)
        for name, row in self.report["comparison"].items():
            state = row["state"].replace("_", " ")
            bill = _usd(row["invoice_usd"]) if row["invoice_usd"] is not None else "—"
            delta = row["difference_usd"]
            diff = f"    ·    {Decimal(delta):+f} USD" if delta is not None else ""
            usage = self.report["providers"].get(name)
            known = (f"Known {_usd(usage['known_usd'])}    ·    {usage['unpriced_calls']} unpriced"
                     if usage else "No workspace entry")
            sheet.text(f"{name}    ·    {known}    ·    Invoice {bill}    ·    {state}{diff}", accent=True)
        sheet.win.after_idle(lambda: sheet.reveal(title) if title.winfo_exists() else None)

    def compare(self):
        path = filedialog.askopenfilename(parent=self.sheet.win, title="Compare provider usage totals",
                                          filetypes=[("Invoice CSV", "*.csv")])
        if path:
            try:
                self.report = reconcile(self.report, Path(path))
            except (OSError, ValueError):
                messagebox.showerror("Invoice unavailable", "Use a UTF-8 CSV up to 64 KiB with columns "
                                     "month,provider,currency,amount. Check for duplicate providers, a different "
                                     "month or non-USD amounts. The current view is unchanged.", parent=self.sheet.win)
                return
            self.draw()

    def export(self):
        path = filedialog.asksaveasfilename(parent=self.sheet.win, title="Save a new private statement",
                                            initialfile=f"spend-{self.month}.csv", defaultextension=".csv")
        if path:
            try:
                export_csv(self.report, Path(path))
            except (OSError, ValueError):
                messagebox.showerror("Statement not saved", "Choose a new CSV name in a writable private folder.",
                                     parent=self.sheet.win)
                return
            messagebox.showinfo("Statement saved", "Keep the unencrypted CSV private.", parent=self.sheet.win)
