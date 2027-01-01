"""Aggregate a private, opt-in offline desktop trial. See docs/BETA_STUDY.md."""

import argparse
from collections import Counter
import csv
import io
import json
from pathlib import Path
import re
from statistics import median


FIELDS = {
    "os": ("Windows", "macOS", "Linux"),
    "outcome": ("Completed unaided", "Completed with help", "Did not finish", "Did not start"),
    "blocker": ("None", "Installation", "Launch", "Workspace", "Navigation", "Comparison",
                "Save or reopen", "Feedback", "Accessibility", "Other", ""),
    "crash": ("Yes", "No", "Unsure", ""),
    "return_7d": ("Yes", "No", "Too early", "Unknown", ""),
    "timings": ("Yes", "No", ""),
}
METRICS = ("startup_ms", "navigation_p95_ms", "render_p95_ms")


def read_text(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError("Expected a regular local file")
    with path.open("rb") as stream:
        raw = stream.read(65537)
    if len(raw) > 65536:
        raise ValueError("File exceeds 64 KiB")
    return raw.decode("utf-8-sig")


def measurements(path, build, os_name):
    payload = json.loads(read_text(path))
    if isinstance(payload, dict) and payload.get("format") == "cybersnipe-feedback-1":
        payload = payload.get("diagnostics")
    if not isinstance(payload, dict) or payload.get("format") != "cybersnipe-diagnostics-1":
        raise ValueError("Expected desktop diagnostics")
    if payload.get("desktop_build") != build or payload.get("os") != os_name:
        raise ValueError("Check the desktop build and OS")
    perf = payload.get("performance", {})
    if not isinstance(perf, dict):
        raise ValueError("Invalid performance data")
    for key in METRICS:
        if key not in perf:
            continue
        value = perf[key]
        if type(value) not in (int, float) or not 0 <= value < 1e12:
            raise ValueError("Invalid measurement")
        if key.endswith("_p95_ms"):
            count = perf.get(key.removesuffix("_p95_ms") + "_samples")
            if type(count) is not int or not 1 <= count <= 128:
                raise ValueError("Invalid sample count")
        yield key, value


def ratio(yes, total):
    return {"count": yes, "denominator": total, "percent": round(100 * yes / total, 1) if total else None}


def summarize(path, invited, build):
    if not 1 <= invited <= 20 or not re.fullmatch("[a-f0-9]{12}", build):
        raise ValueError("Use 1–20 invitations and the 12-digit hexadecimal desktop build")
    rows = csv.DictReader(io.StringIO(read_text(path)), strict=True)
    if rows.fieldnames != ["slot", "consent", *FIELDS]:
        raise ValueError("Use the exact CSV header from docs/BETA_STUDY.md")
    slots = {str(i) for i in range(1, invited + 1)}
    counts = {field: Counter() for field in FIELDS}
    samples = {key: [] for key in METRICS}
    for row in rows:
        if row["slot"] not in slots:
            raise ValueError(f"Missing, duplicate or out-of-range slot at line {rows.line_num}")
        slots.remove(row["slot"])
        if row["consent"] in ("", "No"):
            continue
        if row["consent"] != "Yes" or None in row:
            raise ValueError(f"Check consent and column count at line {rows.line_num}")
        for field, choices in FIELDS.items():
            if row[field] not in choices:
                raise ValueError(f"Check {field} at line {rows.line_num}")
        counts["os"][row["os"]] += 1
        counts["outcome"][row["outcome"]] += 1
        if row["outcome"] == "Did not start":
            continue
        for field in ("crash", "return_7d", "blocker", "timings"):
            counts[field][row[field] or "Unknown"] += 1
        if row["timings"] == "Yes":
            report = path.with_name(row["slot"] + ".json")
            try:
                for key, value in measurements(report, build, row["os"]):
                    samples[key].append(value)
            except (OSError, ValueError, RecursionError):
                raise ValueError(f"Check report format, build, OS and measurements at line {rows.line_num}") from None

    outcomes = counts["outcome"]
    respondents = outcomes.total()
    attempts = respondents - outcomes["Did not start"]
    unaided = outcomes["Completed unaided"]
    returns, crashes = counts["return_7d"], counts["crash"]
    return {
        "desktop_build": build,
        "participation": ratio(respondents, invited),
        "without_opted_in_response": invited - respondents,
        "os": counts["os"],
        "first_use": outcomes,
        "completed": ratio(unaided + outcomes["Completed with help"], attempts),
        "unaided": ratio(unaided, attempts),
        "first_blocker": counts["blocker"],
        "observed_crash": ratio(crashes["Yes"], crashes["Yes"] + crashes["No"]),
        "crash_unsure_or_missing": crashes["Unsure"] + crashes["Unknown"],
        "returned_7d": ratio(returns["Yes"], returns["Yes"] + returns["No"]),
        "return_pending": returns["Too early"],
        "return_unknown": returns["Unknown"],
        "timings_opted_in": ratio(counts["timings"]["Yes"], attempts),
        "latency": {
            key: {"n": len(values), "missing": attempts - len(values),
                  "median": median(values) if values else None}
            for key, values in samples.items()
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("responses", type=Path, help="private responses.csv")
    parser.add_argument("--invited", required=True, type=int)
    parser.add_argument("--build", required=True, help="desktop fingerprint shown in About & Feedback")
    args = parser.parse_args()
    try:
        result = summarize(args.responses, args.invited, args.build)
    except (OSError, UnicodeError, csv.Error):
        parser.error("Check the CSV file, UTF-8 encoding and access permissions")
    except ValueError as error:
        parser.error(str(error))
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
