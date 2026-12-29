"""HTML for the local diagnostics report. Inputs contain no workspace paths or case details."""

from datetime import datetime, timezone
from html import escape
from importlib import metadata
import platform
import sqlite3
from urllib.parse import urlencode

from . import __version__


def _time(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%d %b · %H:%M:%S")


def _spark(values):
    if len(values) < 2:
        return '<div class="empty">Two samples needed for a trend</div>'
    high, low = max(values), min(values)
    points = []
    for index, value in enumerate(values):
        x = 240 * index / (len(values) - 1)
        y = 21 if high == low else 37 - 32 * (value - low) / (high - low)
        points.append(f"{x:.1f},{y:.1f}")
    line = " ".join(points)
    return f'''<svg class="spark" viewBox="0 0 240 42" preserveAspectRatio="none" role="img"
      aria-label="Recorded range {low:.2f} to {high:.2f}, oldest first">
      <polygon points="0,42 {line} 240,42"/><polyline points="{line}"/></svg>'''


def _metric(label, value, unit, samples, key, scale=1):
    trend = [s[key] / scale for s in reversed(samples) if s[key] is not None]
    text = "—" if value is None else f"{value / scale:,.2f}"
    return f'''<section class="metric"><h2>{label}</h2><strong>{text}</strong> <small>{unit}</small>
      {_spark(trend)}</section>'''


def _metrics(report, samples):
    process = report["process"]
    return "".join((
        _metric("Check duration", report["elapsed_ms"], "ms", samples, "duration_ms"),
        _metric("CPU time", process["cpu_ms"], "ms", samples, "cpu_ms"),
        _metric("Peak memory", process.get("peak_rss_kib"), "MiB", samples, "rss_kib", 1024),
        _metric("Database size", report["database"].get("bytes"), "MiB", samples, "db_bytes", 1048576),
    ))


def _pairs(entries):
    return "<dl>" + "".join(f"<div><dt>{k}</dt><dd>{escape(str(v))}</dd></div>" for k, v in entries) + "</dl>"


def _versions(available):
    items = [("Package", __version__), ("Python", platform.python_version()), ("SQLite", sqlite3.sqlite_version)]
    for package in ("httpx", "PyYAML"):
        try:
            version = metadata.version(package)
        except metadata.PackageNotFoundError:
            version = "Not installed"
        items.append((package, version))
    notice = "No version supplied"
    if available:
        newer = tuple(map(int, available.split("."))) > tuple(map(int, __version__.split(".")))
        notice = f"{available} available" if newer else f"No upgrade to {available}"
    return _pairs([*items, ("Local release notice", notice)])


def _table(samples):
    if not samples:
        return '<p class="blank">No samples in this selection. Reset the dates or record a new check.</p>'
    rows = []
    for row in samples:
        style, label = ("good", "Passed") if row["healthy"] else ("bad", "Failed")
        outcome = escape(row["outcome"].replace("_", " ").capitalize())
        rows.append(f'''<tr><td>{_time(row["recorded"])}</td><td>{escape(row["job"].capitalize())}</td>
          <td><span class="{style}">{label}</span></td><td>{outcome}</td>
          <td>{row["duration_ms"]:,.1f} ms</td></tr>''')
    return f'''<div class="scroll"><table><thead><tr><th>Time · UTC</th><th>Job</th><th>Result</th>
        <th>Detail</th><th>Duration</th></tr></thead><tbody>{"".join(rows)}</tbody></table></div>'''


def _toolbar(report, theme):
    span = report["range_utc"]
    query = escape(urlencode({"start": span["start"], "end": span["end"]}))
    switch = "light" if theme == "dark" else "dark"
    return f'''<form action="/" method="get" class="filters">
      <input type="hidden" name="theme" value="{theme}">
      <label>From UTC<input type="date" name="start" value="{span['start']}"></label>
      <label>Through UTC<input type="date" name="end" value="{span['end']}"></label>
      <button>Apply</button><a class="quiet" href="/?theme={theme}">Reset</a>
      <a class="quiet theme" href="/?{query}&amp;theme={switch}">{switch.capitalize()} mode</a>
      <a class="export" href="/diagnostics.json?{query}" download>Export JSON</a>
    </form>'''


def _details(report):
    disk = report["storage"]
    plan = report["schedule"]
    settings = plan.get("plan", {})
    providers = report["configuration"].get("providers", {})
    missed = plan.get("missed", 0)
    warning = ""
    if missed or plan["state"] in ("failed", "interrupted", "invalid_or_unavailable"):
        warning = f'<p class="notice" role="alert">Maintenance needs attention · {missed} missed intervals</p>'
    storage = _pairs([
        ("Volume free", f"{disk['free'] / 2**30:.2f} of {disk['total'] / 2**30:.2f} GiB"),
        ("Diagnostic history", f"{disk['history'] / 1024:,.1f} KiB"),
        ("Declared providers", providers.get("declared", "Unknown")),
        ("Local providers", providers.get("local", "Unknown")),
    ])
    plan_info = _pairs([
        ("Last state", plan["state"].replace("_", " ").capitalize()),
        ("Next due · UTC", plan.get("due_utc", "—").replace("T", " ").removesuffix("+00:00")),
        ("Interval", f"{settings['interval']} seconds" if settings else "—"),
        ("Sample retention", f"{settings['retain_days']} days" if settings.get("retain_days") else "Manual"),
    ])
    label = escape(settings.get("job", "No saved plan").capitalize())
    return f'''{warning}<div class="details"><section><h2>Storage &amp; configuration</h2>{storage}</section>
      <section><h2>Saved schedule · {label}</h2>{plan_info}</section></div>'''


def render(report, records, available=None, *, theme="light"):
    samples = records["samples"]
    database = report["database"]
    config = report["configuration"]
    latest = next((s for s in samples if s["job"] in ("checkup", "backup")), None)
    checks = _pairs([
        ("Database", database["state"].replace("_", " ").capitalize()),
        ("Integrity", database.get("integrity", "Unchecked").upper()),
        ("Configuration", f"{config['failures']} errors · {config['warnings']} warnings"),
        ("Backup or drill", latest["outcome"].replace("_", " ").capitalize() if latest else "No recent record"),
        ("Latest in selection", _time(latest["recorded"]) if latest else "—"),
        ("Samples pruned", records["pruned"]),
    ])
    label, style = ("Healthy", "good") if report["healthy"] else ("Needs attention", "bad")
    if report["healthy"] and database["state"] == "absent":
        label, style = "Empty workspace", "idle"
    updated = datetime.now(timezone.utc).strftime("%d %b %Y · %H:%M:%S UTC")
    return f'''<!doctype html><html lang="en"><head><meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Workspace health · Maintenance</title><link rel="stylesheet" href="/dashboard.css"></head>
    <body class="{theme}"><header><div class="bar"><b><svg viewBox="0 0 32 32" aria-hidden="true">
      <path d="M3 16h6l4-10 6 20 4-10h6" fill="none" stroke="currentColor" stroke-width="3"
      stroke-linejoin="round"/></svg> Maintenance</b><span><em>Local only &nbsp; / &nbsp;</em> Read-only</span></div></header>
    <main><div class="intro"><div><div class="title"><h1>Workspace health</h1>
    <span class="{style}">{label}</span></div><p>Updated {updated}</p></div><a href="">↻ &nbsp;Refresh</a></div>
    {_toolbar(report, theme)}
    <div class="grid">{_metrics(report, samples)}</div>
    <p class="caption">Current health read · Trends show {len(samples)} selected jobs, oldest first.
    CPU and memory refer to the checking process.</p>
    <div class="details"><section><h2>Health &amp; recovery</h2>{checks}</section>
    <section><h2>Installed versions</h2>{_versions(available)}</section></div>
    {_details(report)}
    <section class="history"><h2>Maintenance history <small>Latest {len(samples)}</small></h2>
    {_table(samples)}</section></main></body></html>'''
