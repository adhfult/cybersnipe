"""HTML for the local diagnostics report. Inputs contain no workspace paths or case details."""

from datetime import datetime, timezone
from html import escape
from importlib import metadata
import platform
import sqlite3
from statistics import median
from urllib.parse import urlencode

from . import __version__


def _time(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%d %b · %H:%M:%S")


# Paths share a 24-unit grid and inherit the surrounding control's color.
_ICONS = {
    "overview": "M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z",
    "history": "M3 5v5h5M3 10a9 9 0 1 1 1.5 7M12 7v5l3 2",
    "schedule": "M6 4h12q2 0 2 2v13q0 2-2 2H6q-2 0-2-2V6q0-2 2-2zM8 2v5m8-5v5M4 10h16M8 14h1m3 0h1m3 0h.1M8 17h1m3 0h1",
    "storage": "M3 14l3-10h12l3 10M5 13h14q2 0 2 2v3q0 2-2 2H5q-2 0-2-2v-3q0-2 2-2zM7 16.5h.1m3 0h.1",
    "health": "M2 12h5l3-9 4 18 3-9h5",
    "system": "M5 3h14q2 0 2 2v9q0 2-2 2H5q-2 0-2-2V5q0-2 2-2zM12 16v5m-4 0h8",
    "lock": "M12 2l8 3v6q0 7-8 11-8-4-8-11V5zM8.5 12l2.5 2.5 5-5",
    "download": "M12 3v12m-5-5 5 5 5-5M4 15v4q0 2 2 2h12q2 0 2-2v-4",
    "refresh": "M20 4v6h-6M4 20v-6h6M20 10a8.3 8.3 0 0 0-15.7-1M4 14a8.3 8.3 0 0 0 15.7 1",
    "light": "M17 12a5 5 0 1 1-10 0 5 5 0 1 1 10 0M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.5 1.5m11 11L19 19M5 19l1.5-1.5m11-11L19 5",
    "dark": "M20.8 14.3A9 9 0 0 1 9.7 3.2 9 9 0 1 0 20.8 14.3z",
    "arrow": "M4 12h16m-6-6 6 6-6 6",
    "down": "M6 9l6 6 6-6",
    "good": "M5 12l4.5 4.5L19 7",
    "bad": "M6 6l12 12M6 18 18 6",
    "idle": "M5 12h14",
    "duration_ms": "M20 14a8 8 0 1 1-16 0 8 8 0 1 1 16 0M10 2h4m-2 0v4m0 8 3-4m3-2 2-2",
    "cpu_ms": "M5 5h14v14H5zM9 9h6v6H9zM9 2v3m6 0V2M9 19v3m6 0v-3M2 9h3m0 6H2m17-6h3m0 6h-3",
    "rss_kib": "M2 6h20v12H2zM6 10v3m4-3v3m4-3v3m4-3v3M5 18v2m4-2v2m6-2v2m4-2v2",
    "db_bytes": "M4 6a8 3 0 1 1 16 0 8 3 0 1 1-16 0v12a8 3 0 1 0 16 0V6M4 12a8 3 0 1 0 16 0",
}


def _icon(name):
    return (f'<svg class="icon" viewBox="0 0 24 24" aria-hidden="true">'
            f'<path d="{_ICONS[name]}"/></svg>')


def _spark(values, key, unit):
    if len(values) < 2:
        return '<div class="empty">Trend needs two samples</div>'
    high, low = max(values), min(values)
    step = 240 / (len(values) - 1)
    points = []
    for index, value in enumerate(values):
        x = step * index
        y = 22 if high == low else 37 - 32 * (value - low) / (high - low)
        # Horizontal tangents ease between observations without overshooting their range.
        if index:
            bend = step * .38
            points.append(f"C{x-step+bend:.1f} {previous:.1f} {x-bend:.1f} {y:.1f} {x:.1f} {y:.1f}")
        else:
            points.append(f"M0 {y:.1f}")
        previous = y
    line = "".join(points)
    label = f"Recorded range {low:.2f} to {high:.2f} {unit}, oldest first"
    return f'''<svg class="spark" viewBox="0 0 240 52" preserveAspectRatio="none" role="img"
      aria-label="{label}"><title>{label}</title>
      <defs><linearGradient id="{key}" x2="0" y2="1">
      <stop stop-color="currentColor" stop-opacity=".32"/>
      <stop offset="1" stop-color="currentColor" stop-opacity=".015"/></linearGradient></defs>
      <path fill="url(#{key})" d="{line}L240 52H0Z"/><path class="line" d="{line}"/></svg>'''


def _metric(label, value, unit, samples, key, scale=1):
    trend = [s[key] / scale for s in reversed(samples) if s[key] is not None]
    text = "—" if value is None else f"{value / scale:,.2f}"
    return f'''<section class="metric"><h2>{_icon(key)}{label}</h2>
      <strong>{text}</strong> <small>{unit}</small>{_spark(trend, key, unit)}</section>'''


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


_OUTCOMES = {
    "ok": "The workspace passed its health checks.",
    "created": "A verified backup was saved.",
    "verified": "The backup passed a temporary restore drill.",
    "failed": "No specific cause was recorded. Review workspace health and configuration.",
    "unknown": "This older record has no outcome details.",
    "resource_limit": "The run was skipped because a storage or database limit was reached.",
    "timed_out": "The recovery check did not finish in time.",
    "stale": "The backup exceeded the age limit. Choose a newer verified copy.",
    "upgrade_required": "The restored copy uses an older schema. Review the migration plan.",
    "invalid_or_unavailable": "Required data was invalid or unavailable.",
    "source_not_current": "The workspace database was missing or not on the current schema.",
    "same_as_live": "The backup pointed to the live database. Select a separate snapshot.",
    "future_timestamp": "The backup timestamp was ahead of the system clock.",
    "unverified_origin": "The backup lacks a verifiable workspace identity or manifest.",
    "workspace_mismatch": "This backup belongs to a different workspace.",
    "changed_during_check": "The backup changed during verification.",
}
_JOBS = {"status": "Health check", "checkup": "Restore drill", "backup": "Backup"}


_FOLLOW_UP = {
    "resource_limit": "Check free space",
    "timed_out": "Check storage speed",
    "stale": "Refresh backup",
    "upgrade_required": "Review migration",
    "invalid_or_unavailable": "Check file access",
    "source_not_current": "Check database",
    "same_as_live": "Select a snapshot",
    "future_timestamp": "Check clock",
    "unverified_origin": "Check the manifest and identity",
    "workspace_mismatch": "Choose the correct workspace",
    "changed_during_check": "Retry on a stable copy",
}


def _duration(ms):
    return f"{ms / 1000:,.2f} s" if ms >= 1000 else f"{ms:,.1f} ms"


def _run(row):
    style, result = ("good", "Passed") if row["healthy"] else ("bad", "Failed")
    outcome = _OUTCOMES[row["outcome"]]
    if not row["healthy"] and row["outcome"] == "verified":
        outcome += " A separate workspace check failed."
    when = datetime.fromtimestamp(row["recorded"], timezone.utc)
    cpu, rss = row["cpu_ms"], row["rss_kib"]
    # Historical samples use zero when a database size could not be measured.
    change = {"created": "Backup created", "verified": "Temporary restore only",
              "ok": "Health sample recorded"}.get(row["outcome"], "Review outcome")
    metrics = _pairs([
        ("Result", change),
        ("Next step", "None" if row["healthy"] else _FOLLOW_UP.get(row["outcome"], "Review health")),
        ("Check CPU", _duration(cpu) if cpu is not None else "—"),
        ("Peak memory", f"{rss / 1024:,.2f} MiB" if rss is not None else "—"),
        ("Database", f"{row['db_bytes'] / 1048576:,.2f} MiB" if row["db_bytes"] else "—"),
    ])
    return f'''<details class="run {style}">
      <summary><span class="job">{_icon("down")}{_JOBS[row["job"]]}</span>
      <time datetime="{when.isoformat()}" aria-label="{when:%d %B %Y, %H:%M:%S UTC}">{when:%d %b · %H:%M:%S}</time>
      <span class="result">{result}</span><span class="elapsed">{_duration(row["duration_ms"])}</span></summary>
      <div class="record"><p>{outcome}</p><small>{when:%d %b %Y, %H:%M:%S UTC}</small>{metrics}</div></details>'''


def _runs(samples):
    if not samples:
        return '<p class="blank">No runs in this selection. Reset the dates or record a check.</p>'
    passed = sum(row["healthy"] for row in samples)
    failed = len(samples) - passed
    typical = _duration(median(row["duration_ms"] for row in samples))
    empty = '' if failed else '<p class="none">No failures in this selection.</p>'
    return f'''<div class="pick" role="radiogroup" aria-label="Filter maintenance runs">
      <label><input type="radio" name="result" aria-controls="run-list" checked>All</label>
      <label><input type="radio" name="result" id="failed" aria-controls="run-list">Failed {failed}</label></div>
      <p class="stats" role="status" aria-atomic="true">
      <span class="all-stats">{passed} of {len(samples)} passed · {typical} median · UTC</span>
      <span class="failed-stats">Showing {failed} of {len(samples)} runs · Failed only · UTC</span></p>
      <div class="scroll" id="run-list" tabindex="0" role="region" aria-label="Maintenance runs, newest first">
      {''.join(_run(row) for row in samples)}{empty}</div>'''


def _privacy(report):
    providers = report["configuration"].get("providers", {})
    retention = report["schedule"].get("plan", {}).get("retain_days")
    counts = _pairs([
        ("Declared remote providers", providers.get("remote", "Unknown")),
        ("Location unspecified", providers.get("unspecified", "Unknown")),
        ("Diagnostic retention", f"{retention} days" if retention else "Manual pruning"),
        ("History pruned", report["history"]["pruned"]),
        ("Database", report["database"]["state"].replace("_", " ").capitalize()),
    ])
    if "integrity_age_seconds" in report["database"]:
        age = report["database"]["integrity_age_seconds"]
        counts += _pairs([("Integrity scan", f"{age} s ago")])
    return counts


def _safety(info, privacy=""):
    policy = info["policy"]
    audit = info["audit"]
    state = audit["state"]
    check = {
        "uninitialized": "Not recorded", "consistent": "Matches snapshot",
        "changed": "Changes detected", "head_mismatch": "Head mismatch",
        "invalid": "Unavailable or broken",
    }[state]
    if state == "consistent":
        check = "Verified" if audit.get("anchored") else "Locally consistent"
    warnings = state != "consistent" or not audit.get("anchored") or not info["restricted"]
    times = _pairs([(name.title() + " lifetime", f"{value:g} h")
                    for name, value in info.get("limits", {}).items()])
    changed = ", ".join(audit.get("changed", []))
    dispatch = info.get("dispatch", {})
    flags = _pairs([
        ("Dispatch setting", policy.get("dispatch", "Unknown")),
        ("Dispatch marker", dispatch.get("marker", "Unknown")),
        ("CLI dispatch gate", dispatch.get("effective", "Blocked")),
        ("Scheduled research", policy.get("scheduled", "Unknown")),
        ("Active testing default", policy.get("testing", "Unknown")),
        ("Public reports", "Owner decision required"),
    ])
    integrity = _pairs([
        ("Checkpoint", check),
        ("External head", "Matched" if audit.get("anchored") else "Unverified"),
        ("Changed groups", changed or "—"),
        ("Workspace mode bits", info.get("permissions", "Unknown")),
        ("Dashboard access", "Local only · Read-only"),
        ("Credential source", info["source"]),
    ])
    alert = '<p class="notice" role="alert">Review workspace safeguards before relying on this configuration.</p>' if warnings else ""
    if dispatch.get("effective") == "Blocked":
        alert = '<p class="notice" role="alert">Dispatch settings disagree or cannot be verified. Check the policy and marker.</p>'
    return f'''<button class="tool safety{' attention' if warnings else ''}" popovertarget="safety"
      aria-label="Safeguards" title="Safeguards">{_icon("lock")}<span>Safeguards</span></button>
      <section id="safety" popover aria-labelledby="policy-title">
      <button class="tool close" popovertarget="safety" popovertargetaction="hide" aria-label="Close safeguards">{_icon("bad")}</button>
      <h2 id="policy-title">{_icon("lock")}Bounty safeguards</h2>
      <p>Local policy settings only. Check external schedulers and authorization separately.</p>{alert}{flags}{times}
      <h2>Integrity &amp; privacy</h2>{integrity}
      <p>Keep the latest checkpoint outside this workspace. Rotate credentials or terminate dashboard access from the local CLI.</p>
      <h2>Privacy &amp; recovery</h2>{privacy}
      <p>Diagnostics export aggregate measurements. Reports, evidence and billing stay out of exports. Review provider retention separately.</p>
      <p>Prune diagnostic history from the CLI. Keep backups encrypted off-device and review restored decisions before resuming.</p>
      </section>'''


def _toolbar(report, theme):
    span = report["range_utc"]
    query = escape(urlencode({"start": span["start"], "end": span["end"]}))
    switch = "light" if theme == "dark" else "dark"
    dates = "Date range"
    if span["start"] or span["end"]:
        dates = f'{span["start"] or "Start"} – {span["end"] or "Latest"}'
    return f'''<header><h1>Overview</h1>
      {_safety(report["security"], _privacy(report)) if "security" in report else ""}
      <a class="tool theme" aria-label="{switch.capitalize()} mode" title="{switch.capitalize()} mode"
        href="/?{query}&amp;theme={switch}">{_icon(switch)}</a>
      <a class="tool refresh" href="" aria-label="Refresh" title="Refresh">{_icon("refresh")}</a>
      <button class="tool dates{" filtered" if span["start"] or span["end"] else ""}" popovertarget="dates" aria-label="Filter runs by date · {dates}">
      {_icon("schedule")}<span>{dates}</span>{_icon("down")}</button>
      <form id="dates" aria-label="Filter by UTC date" popover action="/" method="get">
      <input type="hidden" name="theme" value="{theme}">
      <label>From UTC<input type="date" min="1970-01-01" name="start" value="{span['start']}"></label>
      <label>Through UTC<input type="date" min="1970-01-01" name="end" value="{span['end']}"></label>
      <a class="tool" href="/?theme={theme}">Reset</a><button class="tool primary">Apply</button></form>
      <a class="tool primary export" href="/diagnostics.json?{query}" download aria-label="Export JSON">
        {_icon("download")}<span>Export JSON</span></a></header>'''


def _nav():
    links = []
    for key, name in (("overview", "Overview"), ("history", "Runs"), ("schedule", "Schedule"),
                      ("storage", "Storage"), ("health", "Health &amp; recovery"), ("system", "System")):
        short = {"health": "Health", "schedule": "Plan", "storage": "Disk"}.get(key, name)
        links.append(f'<a href="#{key}" aria-label="{name}">{_icon(key)}<span>{name}</span>'
                     f'<span class="short">{short}</span></a>')
    return f'''<aside><div class="brand"><svg viewBox="0 0 36 36" aria-hidden="true">
      <path fill="#397aff" d="M2 33 12 17 4 5 23 15 32 12 27 21Z"/>
      <path fill="#8dcaff" d="M4 5 19 9 26 15 16 19Z"/>
      <path fill="#569aff" d="M8 26 25 10 30 10 36 14 28 14 22 21Z"/>
      <path fill="#bce8ff" d="M12 2 25 10 22 13Z"/></svg>CyberSnipe</div>
      <nav aria-label="Workspace sections">{"".join(links)}</nav>
      <footer>{_icon('lock')}<div>Local only<small>Read-only · v{__version__}</small></div></footer></aside>'''


def _hero(report):
    label, style = ("Workspace healthy", "good") if report["healthy"] else ("Needs attention", "bad")
    if report["healthy"] and report["database"]["state"] == "absent":
        label, style = "Empty workspace", "idle"
    security = report.get("security", {})
    audit = security.get("audit", {})
    if report["database"]["state"] == "recovery_required":
        label, style = "Recovery required", "bad"
    elif security and (not security["restricted"] or audit.get("state") in {"changed", "head_mismatch", "invalid"}):
        label, style = "Review safeguards", "bad"
    elif report["healthy"] and style == "good" and security and not audit.get("anchored"):
        label, style = "Local checks only", "idle"
    updated = datetime.fromisoformat(report["at"]).strftime("%d %b %Y, %H:%M:%S UTC")
    return f'''<section class="hero {style}"><h2><span>{_icon(style)}</span>{label}</h2>
      <p>Last checked {updated}</p><a class="tool" href="#health">View details {_icon("arrow")}</a></section>'''


def _panel(key, title, content):
    return f'<section id="{key}" tabindex="-1" aria-labelledby="{key}-title"><h2 id="{key}-title">{_icon(key)}{title}</h2>{content}</section>'


def _storage(report):
    disk = report["storage"]
    providers = report["configuration"].get("providers", {})
    total = disk["total"]
    used = 100 * (total - disk["free"]) / total if total else 0
    meter = f'''<div class="capacity"><strong>{disk["free"]/2**30:.1f} GiB free</strong>
        <small>of {total/2**30:.1f} GiB</small>
        <progress value="{used}" max="100" aria-label="Disk space used"></progress></div>'''
    return _panel("storage", "Storage", meter + _pairs([
        ("Diagnostic history", f"{disk['history'] / 1024:,.1f} KiB"),
        ("Providers", f"{providers.get('declared', '—')} declared · {providers.get('local', '—')} local"),
    ]))


def _schedule(plan):
    settings = plan.get("plan", {})
    missed = plan.get("missed", 0)
    warning = ""
    if missed or plan["state"] in ("failed", "interrupted", "invalid_or_unavailable"):
        warning = f'<p class="notice" role="alert">Maintenance needs attention · {missed} missed intervals</p>'
    interval = settings.get("interval")
    cadence = "—"
    if interval:
        cadence = f"{interval // 60} min" if interval % 60 == 0 else f"{interval} sec"
    plan_info = _pairs([
        ("Job", _JOBS.get(settings.get("job"), "No saved plan")),
        ("Last state", plan["state"].replace("_", " ").capitalize()),
        ("Next due · UTC", plan.get("due_utc", "—").replace("T", " ").removesuffix("+00:00")),
        ("Interval", cadence),
        ("Retention", f"{settings['retain_days']} days" if settings.get("retain_days") else "Manual"),
    ])
    return warning, _panel("schedule", "Schedule", plan_info)


def _health(report, records):
    database = report["database"]
    config = report["configuration"]
    latest = next((s for s in records["samples"] if s["job"] in ("checkup", "backup")), None)
    return _panel("health", "Health &amp; recovery", _pairs([
        ("Database", database["state"].replace("_", " ").capitalize()),
        ("Integrity", database.get("integrity", "Unchecked").upper()),
        ("Configuration", f"{config['failures']} errors · {config['warnings']} warnings"),
        ("Backup or drill", latest["outcome"].replace("_", " ").capitalize() if latest else "No recent record"),
        ("Latest in selection", _time(latest["recorded"]) if latest else "—"),
        ("Samples pruned", records["pruned"]),
    ]))


def render(report, records, available=None, *, theme="dark"):
    samples = records["samples"]
    warning, schedule = _schedule(report["schedule"])
    return f'''<!doctype html><html lang="en"><head><meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>CyberSnipe · Overview</title><link rel="stylesheet" href="/dashboard.css"></head>
    <body class="{theme}"><a class="skip" href="#overview">Skip to overview</a>{_nav()}
    <main id="overview" tabindex="-1">{_toolbar(report, theme)}{_hero(report)}{warning}
    <div class="grid">{_metrics(report, samples)}</div>
    <p class="caption">Values show the current check. Charts show recorded runs, oldest first.</p>
    <div class="monitor">{_panel("history", "Maintenance runs", _runs(samples))}
    <div class="stack">{schedule}{_storage(report)}</div></div>
    <div class="details">{_health(report, records)}{_panel("system", "System versions", _versions(available))}</div>
    </main></body></html>'''
