"""Portable offline projects. Imported documents can carry observations, never decisions."""

from datetime import datetime, timezone
import json

from .local_cases import assess, case_fields, clean, controls, decode_case, read_text, validate


FORMAT = "cybersnipe-project-1"
MAX_CASES = 200
MAX_BYTES = 8 * 1024 * 1024
MAX_HISTORY = 20
AREAS = ("Getting started", "Desktop", "Setup", "Health", "Case editor", "Projects", "Comparisons", "Terminal", "Other")
STATES = ("Matched", "Needs evidence", "Needs impact", "In review", "Extra observations")


def tags(values):
    result = []
    for value in values:
        name = clean(value, 32).casefold()
        if not name:
            continue
        if "," in name or "\n" in name or len(name) > 32:
            raise ValueError("Use single-line tags of up to 32 characters.")
        if name not in result:
            result.append(name)
    if len(result) > 12:
        raise ValueError("Use up to 12 tags per case.")
    return result


def matches(entry, search="", tag=""):
    labels = entry["tags"]
    fields = entry["fields"]
    haystack = " ".join((fields["title"], fields["scope"], *labels)).casefold()
    return search.strip().casefold() in haystack and (not tag or tag.casefold() in labels)


def record(entry):
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    history = entry["history"]
    history.append({"time": now, "fields": entry["fields"].copy()})
    del history[:-MAX_HISTORY]


def timeline(entry):
    previous = None
    result = []
    for run in entry["history"]:
        state, rows = assess(run["fields"])
        current = {row["name"]: row for row in rows}
        changes = []
        if previous is not None:
            for key in sorted(previous.keys() | current.keys()):
                before, after = previous.get(key), current.get(key)
                if before != after:
                    changes.append(dict(name=key, before=before, after=after))
        result.append(dict(time=run["time"], state=state, changes=changes))
        previous = current
    return result


def history_text(runs):
    if not runs:
        return "No comparisons yet. Run a comparison, then save the project."
    lines = []
    for number, run in enumerate(runs, 1):
        lines.append(f"{number:02}   {run['time']}   /   {run['state']}")
        if number == 1:
            lines.append("     First recorded comparison")
        elif not run["changes"]:
            lines.append("     No field changes")
        for change in run["changes"]:
            def describe(row):
                if row is None:
                    return "absent"
                return f"expected {row['expected']!r}, observed {row['observed']!r}"
            lines.append(f"     {change['name']}   {describe(change['before'])} → {describe(change['after'])}")
    return "\n".join(lines)


def _entry(item):
    if (not isinstance(item, dict) or set(item) != {"fields", "tags", "notes", "history"}
            or not isinstance(item["tags"], list) or not isinstance(item["history"], list)
            or len(item["history"]) > MAX_HISTORY):
        raise ValueError("Invalid project entry.")
    history = []
    for run in item["history"]:
        if not isinstance(run, dict) or set(run) != {"time", "fields"}:
            raise ValueError("Invalid comparison history.")
        stamp = clean(run["time"], 40)
        instant = datetime.fromisoformat(stamp)
        if "\n" in stamp or instant.tzinfo is None:
            raise ValueError("Invalid comparison time.")
        # Canonical UTC keeps imported ISO dates portable across backup readers.
        try:
            stamp = instant.astimezone(timezone.utc).isoformat()
        except OverflowError:
            raise ValueError("Comparison time is outside the UTC date range.") from None
        history.append(dict(time=stamp, fields=validate(run["fields"])))
    return dict(fields=validate(item["fields"]), tags=tags(item["tags"]),
                notes=clean(item["notes"], 1000), history=history)


def project_text(entries):
    if not 1 <= len(entries) <= MAX_CASES:
        raise ValueError(f"Projects hold 1 to {MAX_CASES} cases.")
    content = json.dumps(dict(format=FORMAT, cases=[_entry(item) for item in entries]), ensure_ascii=False)
    if len(content.encode()) > MAX_BYTES:
        raise ValueError("Project exceeds 8 MiB. Save a smaller selection.")
    return content


def load_entries(path):
    return decode_entries(read_text(path, limit=MAX_BYTES))


def decode_entries(raw, *, project_only=False):
    """Validate the bytes already read and checked, without reopening a file."""
    item = decode_case(raw)
    if isinstance(item, dict) and item.get("format") == FORMAT:
        if (set(item) != {"format", "cases"} or not isinstance(item["cases"], list)
                or not 1 <= len(item["cases"]) <= MAX_CASES):
            raise ValueError("Invalid case project.")
        return [_entry(case) for case in item["cases"]]
    if project_only or (isinstance(item, dict) and str(item.get("format", "")).startswith("cybersnipe-project-")):
        raise ValueError("Unsupported project format. Keep the original file and check its version.")
    if len(raw.encode()) > 128 * 1024:
        raise ValueError("Case exceeds 128 KiB.")
    fields, notes = case_fields(item)
    return [dict(fields=fields, notes=notes, tags=[], history=[])]


def template_text(fields):
    # Flat JSON doubles as a normal baseline for both comparison interfaces.
    return json.dumps(controls(fields["expected"]), indent=2, ensure_ascii=False)


def feedback_text(area, steps, expected, actual):
    values = [clean(text, 2000) for text in (steps, expected, actual)]
    if area not in AREAS or not all(values):
        raise ValueError("Choose an area and complete all three feedback fields.")
    return json.dumps(dict(format="cybersnipe-feedback-1", area=area, steps=values[0],
                           expected=values[1], actual=values[2]), indent=2, ensure_ascii=False)
