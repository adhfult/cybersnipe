"""Monthly, read-only workspace statements and local invoice comparisons."""

from calendar import monthrange
import csv
from datetime import date
from decimal import Decimal, ROUND_HALF_UP
import io
import os
from pathlib import Path
import re
from tempfile import NamedTemporaryFile

from .recovery import checked_path, database_generation
from .spend import _Spend, _config_version, _read_period, provider_label


def month_start(month):
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}", month):
        raise ValueError("Use a month in YYYY-MM format.")
    return date.fromisoformat(month + "-01")


def _summary(bucket):
    return dict(calls=bucket.calls, unpriced_calls=bucket.missing, estimated_calls=bucket.estimates,
                recorded_usd=format(bucket.recorded, "f"), estimated_usd=format(bucket.estimated, "f"),
                known_usd=format(bucket.total, "f"))


def monthly_report(workspace, month):
    first = month_start(month)
    root = Path(workspace).expanduser().absolute()
    if database_generation(root / "state/pipeline.db")[0] is None:
        raise ValueError("No ledger exists in this workspace.")
    groups, _ = _read_period(root, month + "-", _config_version(root))
    by_day = {first.replace(day=i).isoformat(): _Spend()
              for i in range(1, monthrange(first.year, first.month)[1] + 1)}
    by_provider = {}
    total = _Spend()
    for (day, provider), row in groups.items():
        name = provider_label(provider)
        if name not in by_provider:
            by_provider[name] = _Spend()
        by_provider[name].combine(row)
        by_day[day].combine(row)
        total.combine(row)
    return dict(month=month, currency="USD", timezone="UTC", total=_summary(total),
                providers={name: _summary(by_provider[name]) for name in sorted(by_provider)},
                days={day: _summary(bucket) for day, bucket in by_day.items()})


def read_invoice(path, month):
    """Only accept monthly USD usage subtotals. Never echo arbitrary invoice fields."""
    with checked_path(Path(path)).open("rb") as source:
        raw = source.read(65537)
    if len(raw) > 65536:
        raise ValueError("Invoice is too large.")
    try:
        rows = csv.reader(io.StringIO(raw.decode("utf-8-sig"), newline=""), strict=True)
        if next(rows, None) != ["month", "provider", "currency", "amount"]:
            raise ValueError("Expected month,provider,currency,amount.")
        totals = {}
        for period, name, currency, amount in rows:
            if (period != month or currency != "USD" or name in totals or name == "Other provider"
                    or name != provider_label(name)
                    or not re.fullmatch(r"[0-9]{1,12}(?:\.[0-9]{1,8})?", amount)):
                raise ValueError("Invalid invoice month, provider, currency or amount.")
            totals[name] = Decimal(amount)
        if not totals:
            raise ValueError("Empty invoice.")
        return totals
    except (UnicodeError, csv.Error) as exc:
        raise ValueError("Invalid invoice CSV.") from exc


def reconcile(report, invoice):
    """Report invoice minus known subtotal. Never turn missing information into a match."""
    bills = read_invoice(invoice, report["month"])
    comparison = {}
    for name in sorted(report["providers"].keys() | bills.keys()):
        usage = report["providers"].get(name)
        bill = bills.get(name)
        delta = None
        if usage is None:
            state = "no_ledger_entry"
        elif bill is None:
            state = "no_invoice"
        elif usage["unpriced_calls"]:
            state = "incomplete"
        else:
            known = Decimal(usage["known_usd"])
            delta = bill - known
            if bill.quantize(Decimal(".01"), rounding=ROUND_HALF_UP) != known.quantize(
                    Decimal(".01"), rounding=ROUND_HALF_UP):
                state = "difference"
            else:
                state = "estimate_agrees" if usage["estimated_calls"] else "agrees_to_cent"
        comparison[name] = dict(state=state, invoice_usd=None if bill is None else format(bill, "f"),
                                difference_usd=None if delta is None else format(delta, "f"))
    return dict(report, comparison=comparison)


def statement_csv(report):
    """Separate provider and day dimensions to make their overlapping totals explicit."""
    out = io.StringIO(newline="")
    writer = csv.writer(out)
    columns = ("calls", "recorded_usd", "estimated_usd", "estimated_calls", "known_usd", "unpriced_calls")
    writer.writerow(("month_utc", "row_type", "provider", "date_utc", *columns,
                     "invoice_usd", "difference_usd", "comparison"))
    writer.writerow((report["month"], "summary", "", "", *(report["total"][k] for k in columns), "", "", ""))
    comparison = report.get("comparison", {})
    for name in sorted(report["providers"].keys() | comparison.keys()):
        item = report["providers"].get(name, {})
        bill = comparison.get(name, {})
        writer.writerow((report["month"], "provider", name, "", *(item.get(k) for k in columns),
                         bill.get("invoice_usd"), bill.get("difference_usd"), bill.get("state")))
    for day, item in report["days"].items():
        writer.writerow((report["month"], "day", "", day, *(item[k] for k in columns), "", "", ""))
    return out.getvalue()


def export_csv(report, destination):
    """Publish complete UTF-8 statements using a new name in the selected directory."""
    path = Path(destination).absolute()
    if path.suffix.lower() != ".csv" or path.parent.resolve() != path.parent:
        raise ValueError("Choose a new CSV file in an unlinked folder.")
    temp = NamedTemporaryFile(dir=path.parent, delete=False)
    try:
        with temp:
            temp.write(statement_csv(report).encode("utf-8"))
            temp.flush()
            os.fsync(temp.fileno())
        if os.name == "nt":
            os.rename(temp.name, path)
        else:
            os.link(temp.name, path)
    finally:
        Path(temp.name).unlink(missing_ok=True)


def statement_lines(report):
    total = report["total"]
    yield f"{report['month']} UTC    {total['calls']} calls    Known USD {total['known_usd']}"
    yield f"Recorded {total['recorded_usd']}    Estimated {total['estimated_usd']}    Unpriced calls {total['unpriced_calls']}"
    for name, row in report["providers"].items():
        yield f"{name}    USD {row['known_usd']}    {row['calls']} calls    {row['unpriced_calls']} unpriced"
    for name, row in report.get("comparison", {}).items():
        suffix = "" if row["difference_usd"] is None else f"    Invoice minus known USD {row['difference_usd']}"
        amount = row["invoice_usd"] if row["invoice_usd"] is not None else "unavailable"
        yield f"{name}    Invoice USD {amount}    {row['state'].replace('_', ' ')}{suffix}"
    peak = max(Decimal(row["known_usd"]) for row in report["days"].values())
    for day, row in report["days"].items():
        if row["calls"]:
            width = round(24 * Decimal(row["known_usd"]) / peak) if peak else 0
            yield f"{day}    {row['known_usd']} USD    {row['unpriced_calls']} unpriced    {'#' * width}"


def run(workspace, args):
    report = monthly_report(workspace, args.month)
    if args.invoice:
        report = reconcile(report, args.invoice)
    if args.export:
        export_csv(report, args.export)
    return report
