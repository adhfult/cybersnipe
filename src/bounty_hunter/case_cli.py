"""Compare local files and saved cases without starting a workspace or GUI."""

import argparse
from collections import Counter
import json
from pathlib import Path
import sys

from .local_cases import SAMPLES, assess, from_files, private_write, read_case, snapshot
from .case_projects import (AREAS, MAX_CASES, STATES, feedback_text, history_text, load_entries,
                            matches, project_text, record, tags, template_text, timeline)


def parser(prog):
    root = argparse.ArgumentParser(
        prog=prog, description="Compare expected and observed values offline. Use sanitized data.",
        epilog=f"Try {prog} sample -o example.json, then {prog} check example.json --json",
    )
    commands = root.add_subparsers(dest="command", required=True)
    sample = commands.add_parser("sample", help="try a comparison with built-in example data")
    browse = commands.add_parser("browse", help="explore a case or project in a read-only terminal")
    source = browse.add_mutually_exclusive_group(required=True)
    source.add_argument("file", type=Path, nargs="?", help="one case or project JSON file")
    source.add_argument("--demo", action="store_true", help="browse three built-in examples in memory")
    browse.add_argument("--plain", "--no-color", "--screen-reader", action="store_true",
                        help="linear output without color or aligned columns")
    compare = commands.add_parser("compare", help="compare name = value files or flat JSON objects")
    compare.add_argument("expected", type=Path, help="baseline text file")
    compare.add_argument("observed", type=Path, help="actual values, one per line")
    compare.add_argument("--title", help="case title (defaults to the observed file name)")
    compare.add_argument("--scope", default="Local files", help="label for the data being compared")
    compare.add_argument("--impact", default="", help="why a difference matters")
    check = commands.add_parser("check", help="recheck one or more saved case files")
    check.add_argument("--record", type=Path, help="save selected comparisons and history as a new project")
    project = commands.add_parser("project", help="combine cases or projects into a new project")
    project.add_argument("--add-tag", action="append", default=[], help="add a tag to all selected cases")
    history = commands.add_parser("history", help="show recorded field changes over time")
    history.add_argument("--json", action="store_true")
    for cmd in (project, check, history):
        cmd.add_argument("files", type=Path, nargs="+", help="case or project JSON files")
    for cmd in (project, check, history, browse):
        cmd.add_argument("--search", default="", help="find text in title, scope or tags")
        cmd.add_argument("--tag", default="", help="match an exact tag")
        cmd.add_argument("--state", choices=STATES, help="filter by current comparison result")
    template = commands.add_parser("template", help="copy a case baseline for use with compare")
    template.add_argument("case", type=Path)
    feedback = commands.add_parser("feedback", help="save a local feedback file without sending anything")
    feedback.add_argument("--area", choices=AREAS, default="Terminal")
    for field in ("steps", "expected", "actual"):
        feedback.add_argument("--" + field, required=True, help="sanitized text only")
    for cmd in (project, template, feedback):
        cmd.add_argument("-o", "--output", required=True, type=Path, help="new output file")
    for cmd in (sample, compare):
        cmd.add_argument("-o", "--output", type=Path, help="save a new editable case JSON file")
    for cmd in (sample, compare, check):
        cmd.add_argument("--json", action="store_true", help="emit structured results, including values")
        cmd.add_argument("--strict", action="store_true", help="exit 1 for any difference, missing or extra field")
    return root


def _evaluate(args):
    if args.command == "sample":
        fields = SAMPLES[0]
    else:
        fields = from_files(args.expected, args.observed, title=args.title, scope=args.scope, impact=args.impact)
    state, rows = assess(fields)
    result = dict(title=fields["title"], scope=fields["scope"], state=state, fields=rows)
    if args.output is not None:
        private_write(args.output, snapshot(fields))
        result["saved"] = str(args.output)
    return result


def _print(result):
    prefix = f"{result['file']!r}  " if "file" in result else ""
    if "error" in result:
        print(f"{prefix}{result['error']}", file=sys.stderr)
        return
    print(f"{prefix}{result['title']}  /  {result['state']}")
    matched = 0
    for field in result["fields"]:
        if field["status"] == "Matched":
            matched += 1
            continue
        values = "  ".join(f"{key} {field[key]!r}" for key in ("expected", "observed") if field[key] is not None)
        print(f"  {field['status']:<10} {field['name']}  {values}")
    print(f"  {matched} of {len(result['fields'])} fields matched")
    if "saved" in result:
        print(f"  Saved {result['saved']!r}")


def _save(args, content):
    private_write(args.output, content)
    print(f"Saved {str(args.output)!r}")
    return 0


_CASE_COMMANDS = {
    "#": ("detail NUMBER", "Show differences with values, e.g. 2"),
    "a": ("all NUMBER", "Show every field and value"),
    "h": ("history NUMBER", "Show recorded comparisons without values"),
    "v": ("changes NUMBER RUN", "Show changes and values for one recorded run"),
    "/": ("search [text]", "Find titles, scopes or tags. / clears text"),
    "t": ("tag [name]", "Filter by exact tag. t clears the tag"),
    "i": ("state [name]", "Filter by state. i lists states, i all clears"),
}


def _case_page(pages, key):
    for number, (entry, state) in pages.page("Cases", key):
        title = entry["fields"]["title"]
        if pages.ui.linear:
            pages.ui.say(f"Case {number}. {title}. {state}.")
        else:
            pages.ui.say(f"{number:>3}  {state:<18}  {title}")


def _case_history(ui, entry, run_id):
    runs = timeline(entry)
    if not runs:
        ui.say("No recorded comparisons.")
    elif run_id is None:
        for index, run in enumerate(runs, 1):
            summary = f"Fields changed {len(run['changes'])}" if index > 1 else "First comparison"
            ui.say(f"Run {index}  {run['time']}  {run['state']}  {summary}")
    else:
        run = next((item for i, item in enumerate(runs[1:], 2) if str(i) == run_id), None)
        if run is None:
            ui.say("Choose a run after the first comparison. Use v NUMBER RUN.")
            return
        ui.say(f"Run {run_id}  {run['time']}  {run['state']}")
        if not run["changes"]:
            ui.say("No field changes.")
        for change in run["changes"]:
            ui.say(change["name"])
            for label in ("before", "after"):
                row = change[label]
                text = f"expected {row['expected']!r}, observed {row['observed']!r}" if row else "absent"
                ui.say(f"{label}  {text}")


def _case_detail(pages, key, arg):
    ui = pages.ui
    number, _, run = arg.partition(" ") if key == "v" else (arg, "", "")
    selected = pages.selected.get(number)
    if not selected:
        ui.say("Choose a listed case number. Type l to see the page.")
        return
    entry, state = selected
    fields = entry["fields"]
    ui.say(f"Case {number}  /  {fields['title']}  /  {state}", heading=True)
    ui.say(f"Scope  {fields['scope']}")
    if entry["tags"]:
        ui.say("Tags  " + ", ".join(entry["tags"]))
    if key in {"h", "v"}:
        _case_history(ui, entry, run.strip() if key == "v" else None)
        return
    _, rows = assess(fields)
    matched = sum(row["status"] == "Matched" for row in rows)
    ui.say(f"{matched} of {len(rows)} fields matched")
    for row in rows:
        if key == "a" or row["status"] != "Matched":
            values = "  ".join(f"{name} {row[name]!r}" for name in ("expected", "observed") if row[name] is not None)
            ui.say(f"{row['status']}  {row['name']}  {values}")


def _filter_cases(pages, filters, key, arg):
    if key == "c":
        filters.clear()
    elif key == "i":
        names = {state.casefold(): state for state in STATES}
        if arg != "all" and arg not in names:
            pages.ui.say("Available states  " + ", ".join(STATES) + ". Use i all to clear.")
            return
        filters[key] = names.get(arg)
    else:
        filters[key] = arg
    pages.select(lambda pair: (not filters.get("i") or pair[1] == filters["i"])
                 and matches(pair[0], filters.get("/", ""), filters.get("t", "")))
    active = [name for k, name in (("/", "text"), ("t", "tag"), ("i", "state")) if filters.get(k)]
    if active:
        pages.ui.say("Filtering by " + ", ".join(active) + ". Type c to clear.")
    _case_page(pages, "l")


def _browse(args):
    if not all(stream and stream.isatty() for stream in (sys.stdin, sys.stdout)):
        raise ValueError("Browse needs an interactive terminal. Use check or history for redirected output.")
    from .terminal import Pages, Terminal

    entries = ([dict(fields=fields, tags=[], history=[]) for fields in SAMPLES]
               if args.demo else load_entries(args.file))
    ui = Terminal("Cases", _CASE_COMMANDS, args.plain)
    pages = Pages(ui, ((entry, assess(entry["fields"])[0]) for entry in entries))
    filters = {"i": args.state, "t": args.tag}
    ui.start("Number shows differences. h NUMBER for history, /text to search, s for summary.")
    _filter_cases(pages, filters, "/", args.search)
    try:
        for key, arg in ui.actions():
            if key in {"#", "h", "v", "a"}:
                _case_detail(pages, key, arg)
            elif key in {"/", "t", "i", "c"}:
                _filter_cases(pages, filters, key, arg)
            elif key == "s":
                counts = Counter(state for _, state in pages.selected.values())
                ui.say(f"Selected {len(pages.selected)} of {len(pages.rows)} cases", heading=True)
                for state in STATES:
                    ui.say(f"{state}  {counts[state]}")
            else:
                _case_page(pages, key)
    except KeyboardInterrupt:
        return 130
    return 0


def _batch(args):
    selected, results = [], []
    for path in args.files:
        try:
            entries = load_entries(path)
        except (OSError, ValueError) as error:
            results.append(dict(file=str(path), state="Invalid", error=str(error)))
            continue
        for entry in entries:
            if not matches(entry, args.search, args.tag):
                continue
            data = entry["fields"]
            state, rows = assess(data)
            if args.state and args.state != state:
                continue
            item = dict(file=str(path), title=data["title"], scope=data["scope"],
                        tags=entry["tags"], state=state)
            if args.command == "history":
                item["history"] = timeline(entry)
            else:
                item["fields"] = rows
            results.append(item)
            selected.append(entry)
    if not results:
        raise ValueError("No cases matched. Check your filters.")
    if args.command == "project" or getattr(args, "record", None):
        if len(selected) > MAX_CASES:
            raise ValueError(f"Select up to {MAX_CASES} cases.")
        if len(selected) == len(results):
            if args.command == "project":
                for entry in selected:
                    entry["tags"] = tags(entry["tags"] + args.add_tag)
                return _save(args, project_text(selected))
            for entry in selected:
                record(entry)
            private_write(args.record, project_text(selected))
    return _display(args, results)


def _display(args, results):
    counts = Counter(item["state"] for item in results)
    if getattr(args, "json", False):
        kind = "history" if args.command == "history" else "check"
        print(json.dumps(dict(format=f"cybersnipe-{kind}-1", summary=counts, results=results)))
    else:
        for result in results:
            if "history" in result:
                print(result["title"])
                print(history_text(result["history"]))
            else:
                _print(result)
        if len(results) > 1:
            print("  /  ".join(f"{state} {count}" for state, count in counts.items()))
    if counts["Invalid"]:
        return 2
    return int(getattr(args, "strict", False) and counts["Matched"] != len(results))


def main(argv=None, *, prog="cybersnipe-cases"):
    args = parser(prog).parse_args(argv)
    try:
        if args.command == "browse":
            return _browse(args)
        if args.command == "feedback":
            return _save(args, feedback_text(args.area, args.steps, args.expected, args.actual))
        if args.command == "template":
            fields, _ = read_case(args.case)
            return _save(args, template_text(fields))
        if args.command in ("check", "project", "history"):
            return _batch(args)
        return _display(args, [_evaluate(args)])
    except (OSError, ValueError) as exc:
        error = "Output already exists. Choose a new filename." if isinstance(exc, FileExistsError) else str(exc)
        return _display(args, [dict(state="Invalid", error=error)])


if __name__ == "__main__":
    raise SystemExit(main())
