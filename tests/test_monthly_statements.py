"""Synthetic usage, local CSV and real dialog tests without provider accounts."""

import csv
from datetime import datetime, timezone
from decimal import Decimal
import json
import os
from pathlib import Path
import sqlite3
import sys
import time
from unittest.mock import Mock

import pytest

from bounty_hunter import maintenance
from bounty_hunter.core import statements
from bounty_hunter.core.spend import daily_report


@pytest.fixture
def ledger(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    db = sqlite3.connect(state / "pipeline.db")
    db.execute("""CREATE TABLE cost_ledger (
        created_at TEXT, provider TEXT, model TEXT, cost_usd REAL, input_tokens INTEGER,
        output_tokens INTEGER, cached_tokens INTEGER)""")
    db.execute("CREATE INDEX ts ON cost_ledger(created_at)")
    (tmp_path / "config").mkdir()
    (tmp_path / "config/routing.json").write_text(json.dumps({
        "providers": {"middle": {"api_key_env": "PRIVATE_API_KEY"}},
        "pricing_per_million": {"middle/chat": {"input": 2, "cached_input": .2, "output": 5}}}))
    def add(day, router, amount=0.0):
        with db:
            db.execute("INSERT INTO cost_ledger VALUES (?,?,?,?,?,?,?)",
                       (day + "T00:00:00+00:00", router, "chat", amount, 1000, 200, 500))
    try:
        yield add
    finally:
        db.close()


def test_leap_boundary_and_same_pricing_as_daily(ledger, tmp_path):
    ledger("2024-01-31", "one", 999)
    ledger("2024-02-01", "one", .10)
    ledger("2024-02-29", "middle", .12)
    ledger("2024-02-29", "middle")
    ledger("2024-02-29", "unpriced")
    ledger("2024-03-01", "two", 999)
    report = statements.monthly_report(tmp_path, "2024-02")
    assert len(report["days"]) == 29 and report["days"]["2024-02-02"]["calls"] == 0
    total = report["total"]
    assert total["calls"] == 4 and total["unpriced_calls"] == 1
    assert Decimal(total["known_usd"]) == Decimal(".2221")
    assert Decimal(total["estimated_usd"]) == Decimal(".0021")
    assert Decimal(report["days"]["2024-02-29"]["known_usd"]) == Decimal(".1221")
    assert "PRIVATE_API_KEY" not in str(report)
    daily = daily_report(tmp_path, now=datetime(2024, 2, 29, tzinfo=timezone.utc))
    assert "$0.1221 USD" in daily["text"] and daily["label"] == "~$0.12+"


def test_reconcile_every_coverage_state_and_export_once(tmp_path, ledger):
    for provider, price in (("one", .105), ("two", 2), ("middle", 0), ("missing", 0), ("third", 1)):
        ledger("2024-01-31", provider, price)
    ledger("2024-01-31", "missing", 1)
    invoice = tmp_path / "bill.csv"
    invoice.write_text("month,provider,currency,amount\n2024-01,one,USD,0.11\n2024-01,two,USD,2.25\n"
                       "2024-01,middle,USD,0.0021\n2024-01,missing,USD,1\n2024-01,external,USD,8\n")
    statement = statements.monthly_report(tmp_path, "2024-01")
    result = statements.reconcile(statement, invoice)
    rows = result["comparison"]
    assert "comparison" not in statement
    assert {key: row["state"] for key, row in rows.items()} == {
        "one": "agrees_to_cent", "two": "difference", "middle": "estimate_agrees",
        "missing": "incomplete", "third": "no_invoice", "external": "no_ledger_entry"}
    assert Decimal(rows["two"]["difference_usd"]) == Decimal(".25")
    assert rows["missing"]["difference_usd"] is None
    path = tmp_path / "statement.csv"
    statements.export_csv(result, path)
    before = path.read_bytes()
    with pytest.raises(FileExistsError):
        statements.export_csv(statement, path)
    assert path.read_bytes() == before and b"PRIVATE" not in before
    if os.name == "posix":
        assert path.stat().st_mode & 0o077 == 0
    with path.open(newline="") as stream:
        lines = list(csv.DictReader(stream))
    assert len(lines) == 1 + 6 + 31
    assert next(line for line in lines if line["provider"] == "external")["known_usd"] == ""
    for kind in ("day", "provider"):
        assert sum(Decimal(row["known_usd"] or 0) for row in lines if row["row_type"] == kind) == Decimal(lines[0]["known_usd"])


@pytest.mark.parametrize("row", [
    "2024-01,one,USD,1\n2024-01,one,USD,2", "2024-02,one,USD,1", "2024-01,one,EUR,1",
    "2024-01,=X,USD,1", "2024-01,one,USD,-1", "2024-01,one,USD,NaN", "2024-01,one,USD,1,extra",
    "2024-01,one,USD,1e30", "2024-01,one,USD,0.000000001", "2024-01,Other provider,USD,1", "",
])
def test_refuse_invalid_invoices(tmp_path, row):
    path = tmp_path / "invoice.csv"
    path.write_text("month,provider,currency,amount\n" + row)
    with pytest.raises(ValueError):
        statements.read_invoice(path, "2024-01")


@pytest.mark.parametrize("stamp", ["2024-02-30T00:00:00+00:00", "2024-02-09T02:00:00",
                                   "2024-02-01T00:01:00+02:00", "2024-02-01 00:00:00+00:00"])
def test_monthly_refuses_noncanonical_ledger_dates(ledger, tmp_path, stamp):
    ledger("2024-02-01", "one", 10)
    with sqlite3.connect(tmp_path / "state/pipeline.db") as db:
        db.execute("UPDATE cost_ledger SET created_at=?", (stamp,))
    db.close()
    with pytest.raises(ValueError):
        statements.monthly_report(tmp_path, "2024-02")


def test_cli_redaction_and_bad_inputs(ledger, tmp_path, capsys):
    ledger("2024-02-01", "=SENSITIVE", 2)
    out = tmp_path / "statement.csv"
    args = ["statement", "--workspace", str(tmp_path), "--month", "2024-02", "--json"]
    assert maintenance.main([*args, "--export", str(out)]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["providers"]["Other provider"]["calls"] == 1
    assert "SENSITIVE" not in str(data) + out.read_text()
    assert maintenance.main([*args, "--invoice", str(out)]) == 1
    assert str(out) not in capsys.readouterr().out
    with pytest.raises(ValueError):
        statements.monthly_report(tmp_path, "2024-*")
    with pytest.raises(ValueError):
        statements.monthly_report(tmp_path / "absent", "2024-01")
    assert not (tmp_path / "absent").exists()


def test_statement_and_privacy_controls(tmp_path, ledger, monkeypatch):
    tk = pytest.importorskip("tkinter")
    from tkinter import filedialog, messagebox
    from bounty_hunter.statement_view import StatementView
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "standalone/native"))
    for key in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(key, str(tmp_path))
    monkeypatch.delenv("DBUS_SESSION_BUS_ADDRESS", raising=False)
    import desktop

    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("needs a Tk display")
    class LocalWindow(desktop.Desktop):
        def _initialized(self):
            return True
        def _queue_snapshot(self, delay=50):
            pass
        def _schedule_refresh(self):
            pass

    def children(widget):
        for child in widget.winfo_children():
            yield child
            yield from children(child)

    def click(name):
        next(w for w in children(root.grab_current()) if isinstance(w, tk.Label) and w["text"] == name).action()
        root.update()

    def ready():
        limit = time.monotonic() + 5
        while view.report is None and time.monotonic() < limit:
            root.update()
            time.sleep(.01)
        assert view.report
        root.update()

    errors = []
    root.report_callback_exception = lambda *args: errors.append(args)
    today = datetime.now(timezone.utc).date().isoformat()
    ledger(today, "middle", 2.50)
    bill = tmp_path / "bill.csv"
    bill.write_text(f"month,provider,currency,amount\n{today[:7]},middle,USD,2.80\n")
    out = tmp_path / "output.csv"
    monkeypatch.setattr(filedialog, "askopenfilename", lambda **kw: str(bill))
    monkeypatch.setattr(filedialog, "asksaveasfilename", lambda **kw: str(out))
    monkeypatch.setattr(messagebox, "showinfo", Mock())
    try:
        app = LocalWindow(root, tmp_path)
        app.status = {"initialized": True}
        app._show_page("cases")
        root.update()
        view = StatementView(app)
        ready()
        assert view.report["total"]["calls"] == 1
        assert any(isinstance(w, tk.Listbox) and w.size() >= 28 for w in children(root.grab_current()))
        click("Compare CSV")
        assert view.report["comparison"]["middle"]["state"] == "difference"
        click("Export CSV")
        assert "difference" in out.read_text()
        click("Previous")
        ready()
        assert view.report["total"]["calls"] == 0 and "comparison" not in view.report
        click("Done")
        app.about()
        root.update()
        click("Privacy & storage")
        assert root.grab_current().title() == "Privacy & storage"
        click("Manage history")
        assert root.grab_current().title() == "About & Feedback"
        assert not app.performance.history.active
        assert not errors
    finally:
        root.destroy()
