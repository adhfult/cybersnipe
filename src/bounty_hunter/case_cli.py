"""Compare local files and saved cases without starting a workspace or GUI."""

import argparse
from collections import Counter
import json
from pathlib import Path
import sys

from .local_cases import SAMPLES, assess, from_files, private_write, read_case, snapshot


def parser(prog):
    root = argparse.ArgumentParser(
        prog=prog, description="Compare expected and observed values offline. Use sanitized data.",
        epilog=f"Try {prog} sample -o example.json, then {prog} check example.json --json",
    )
    commands = root.add_subparsers(dest="command", required=True)
    sample = commands.add_parser("sample", help="try a comparison with built-in example data")
    compare = commands.add_parser("compare", help="compare name = value files or flat JSON objects")
    compare.add_argument("expected", type=Path, help="baseline text file")
    compare.add_argument("observed", type=Path, help="actual values, one per line")
    compare.add_argument("--title", help="case title (defaults to the observed file name)")
    compare.add_argument("--scope", default="Local files", help="label for the data being compared")
    compare.add_argument("--impact", default="", help="why a difference matters")
    check = commands.add_parser("check", help="recheck one or more saved case files")
    check.add_argument("files", type=Path, nargs="+", help="case JSON files in display order")
    for cmd in (sample, compare):
        cmd.add_argument("-o", "--output", type=Path, help="save a new editable case JSON file")
    for cmd in (sample, compare, check):
        cmd.add_argument("--json", action="store_true", help="emit structured results, including values")
        cmd.add_argument("--strict", action="store_true", help="exit 1 for any difference, missing or extra field")
    return root


def _evaluate(args, path):
    if args.command == "check":
        fields, _ = read_case(path)
    elif args.command == "sample":
        fields = SAMPLES[0]
    else:
        fields = from_files(args.expected, args.observed, title=args.title, scope=args.scope, impact=args.impact)
    state, rows = assess(fields)
    result = dict(title=fields["title"], scope=fields["scope"], state=state, fields=rows)
    if args.command != "check" and args.output is not None:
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


def main(argv=None, *, prog="cybersnipe-cases"):
    args = parser(prog).parse_args(argv)
    results = []
    for path in getattr(args, "files", [None]):
        try:
            result = _evaluate(args, path)
        except FileExistsError:
            result = dict(state="Invalid", error="Output already exists. Choose a new filename.")
        except (OSError, ValueError) as exc:
            result = dict(state="Invalid", error=str(exc))
        if path is not None:
            result["file"] = str(path)
        results.append(result)
    counts = Counter(item["state"] for item in results)
    if args.json:
        print(json.dumps(dict(format="cybersnipe-check-1", summary=counts, results=results)))
    else:
        for result in results:
            _print(result)
        if len(results) > 1:
            print("  /  ".join(f"{state} {count}" for state, count in counts.items()))
    if counts["Invalid"]:
        return 2
    return int(args.strict and counts["Matched"] != len(results))


if __name__ == "__main__":
    raise SystemExit(main())
