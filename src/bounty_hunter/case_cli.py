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


_PAGE_SIZE = 10
_BROWSE_HELP = (
    "Number shows differences and values. h NUMBER shows recorded states.\n"
    "/text searches titles, scopes and tags. / clears the search.\n"
    "n next page, p previous page, l list, ? help, q quit. Press Enter after each."
)


def _case_page(selection, offset):
    if not selection:
        print("No cases matched. Type / to clear the search.")
        return
    end = min(offset + _PAGE_SIZE, len(selection))
    print(f"Cases {offset + 1}-{end} of {len(selection)}")
    for number, entry in selection[offset:end]:
        fields = entry["fields"]
        state, _ = assess(fields)
        print(f"{number:>3}  {state:<18}  {fields['title']}")


def _case_detail(entry, history):
    fields = entry["fields"]
    print(f"{fields['title']}  /  {fields['scope']}")
    if entry["tags"]:
        print("Tags  " + ", ".join(entry["tags"]))
    if history:
        runs = timeline(entry)
        if not runs:
            print("No recorded comparisons.")
        for index, run in enumerate(runs):
            summary = f"Fields changed {len(run['changes'])}" if index else "First comparison"
            print(f"{run['time']}  {run['state']}  {summary}")
    else:
        state, rows = assess(fields)
        _print(dict(title="Current comparison", state=state, fields=rows))


def _browse(args):
    if not all(stream and stream.isatty() for stream in (sys.stdin, sys.stdout)):
        raise ValueError("Browse needs an interactive terminal. Use check or history for redirected output.")
    entries = ([dict(fields=fields, tags=[], history=[]) for fields in SAMPLES]
               if args.demo else load_entries(args.file))
    # Keep case numbers stable across searches, including projects with duplicate titles.
    cases = [(str(i), entry) for i, entry in enumerate(entries, 1)]
    selection, offset = cases, 0
    print("Local cases (read-only)")
    print(_BROWSE_HELP)
    _case_page(selection, offset)
    while True:
        try:
            command = input("Cases (? help) > ").strip().casefold()
        except EOFError:
            return 0
        except KeyboardInterrupt:
            return 130
        if command == "q":
            return 0
        if command == "?":
            print(_BROWSE_HELP)
            continue
        if command.startswith("/"):
            selection = [(key, item) for key, item in cases if matches(item, command[1:])]
            offset = 0
        elif command == "n":
            if offset + _PAGE_SIZE >= len(selection):
                print("No next page.")
                continue
            offset += _PAGE_SIZE
        elif command == "p":
            if not offset:
                print("No previous page.")
                continue
            offset -= _PAGE_SIZE
        elif command != "l":
            history = command.startswith("h ")
            number = command[2:].strip() if history else command
            entry = dict(selection).get(number)
            if entry is None:
                print("Choose a listed case number or type ? for help.")
            else:
                _case_detail(entry, history)
            continue
        _case_page(selection, offset)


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
