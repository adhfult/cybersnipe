"""CyberSnipe local diagnostics, recovery and scheduled maintenance."""

import argparse
from datetime import datetime, timezone
from functools import partial
import json
from pathlib import Path
import sys

from . import __version__
from .core.diagnostics import INPUT_ERRORS, checkup, resolve_workspace, status
from .core.recovery import snapshot


def _parser(*, status_only=False):
    # argparse otherwise loads terminal-size and compression helpers even for a pipe.
    formatter = argparse.HelpFormatter
    if status_only and sys.stdout is not None and not sys.stdout.isatty():
        formatter = partial(argparse.HelpFormatter, width=80)
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False, formatter_class=formatter)
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)

    def command(name, help_text, *, workspace=True, output=True):
        sub = commands.add_parser(name, help=help_text, allow_abbrev=False, formatter_class=formatter)
        if workspace:
            sub.add_argument("--workspace", type=Path, help="existing directory or set BOUNTY_WORKSPACE")
        if output:
            sub.add_argument("--json", action="store_true")
        return sub

    if not status_only:
        command("doctor", "show local runtime capabilities", workspace=False)
    health = command("status", "read-only unless --record is supplied")
    health.add_argument("--record", action="store_true", help="save aggregate measurements locally")
    if status_only:
        return parser
    _report_commands(command)
    prune = command("prune", "preview removal of diagnostic samples only")
    prune.add_argument("--days", type=int, default=30)
    prune.add_argument("--apply", action="store_true")
    backup = command("backup", "create a verified new SQLite file", workspace=False)
    backup.add_argument("source", type=Path)
    backup.add_argument("destination", type=Path)
    check = command("checkup", "check health and rehearse restoring a private backup")
    recent = command("history", "read recent aggregate diagnostics")
    recent.add_argument("--limit", type=int, default=48)
    schedule = command("schedule", "record finite foreground maintenance jobs on POSIX")
    configure = command("configure", "preview or save a recurring local plan")
    configure.add_argument("--interactive", action="store_true")
    configure.add_argument("--apply", action="store_true")
    configure.add_argument("--replace", action="store_true")
    schedule.add_argument("--dry-run", action="store_true")
    schedule.add_argument("--runs", type=int, default=1)
    tick = command("tick", "run at most one due maintenance job")
    tick.add_argument("--dry-run", action="store_true")
    _job_options(schedule, configure, check)
    _security_commands(command)
    return parser


def _report_commands(command):
    browse = command("browse", "explore health and recent samples in a read-only terminal", output=False)
    browse.add_argument("--plain", "--no-color", "--screen-reader", action="store_true",
                        help="linear output without color or aligned columns")
    statement = command("statement", "show a UTC monthly spending statement")
    statement.add_argument("--month", required=True, help="YYYY-MM")
    statement.add_argument("--invoice", type=Path, help="monthly USD provider totals in CSV")
    statement.add_argument("--export", type=Path, help="write a new private CSV file")


def _security_commands(command):
    dashboard = command("dashboard", "serve a read-only local dashboard", output=False)
    dashboard.add_argument("--audit-head", help="last trusted checkpoint digest")
    dashboard.add_argument("--keyring", action="store_true", help="require Linux Secret Service")
    dashboard.add_argument("--port", type=int, default=0)
    dashboard.add_argument("--available-version", help="version from a trusted local release notice")
    audit = command("audit", "compare or record a private security checkpoint")
    audit.add_argument("--expect", help="previous externally retained head or empty")
    audit.add_argument("--record", action="store_true")
    audit.add_argument("--accept", help="reviewed snapshot digest required to record")
    reconcile = command("reconcile", "acknowledge a reviewed quarantined recovery")
    reconcile.add_argument("--expect", required=True)
    reconcile.add_argument("--accept", required=True)
    password = command("credential", "manage the dashboard password in Linux Secret Service")
    password.add_argument("action", choices=("set", "rotate", "forget", "terminate"))
    password.add_argument("--apply", action="store_true")


def _job_options(schedule, configure, check):
    for sub in (schedule, configure):
        sub.add_argument("--job", choices=["status", "backup", "checkup"], default="status")
        sub.add_argument("--interval", type=int, default=300, help="seconds between jobs, minimum 60")
        sub.add_argument("--backup-dir", type=Path)
        sub.add_argument("--retain-days", type=int, help="apply diagnostic retention after every job")
        sub.add_argument("--max-db-mib", type=int)
        sub.add_argument("--min-free-mib", type=int)
    for sub in (check, schedule, configure):
        sub.add_argument("--backup", required=sub is check, type=Path)
        sub.add_argument("--max-age-hours", required=sub is check, type=int)


def _plan(args):
    from dataclasses import fields
    from .core.routines import Schedule

    if getattr(args, "interactive", False):
        if not sys.stdin.isatty() or args.json:
            raise ValueError("interactive configuration needs a terminal")
        args.job = input("Job (status, checkup, backup) [status] ").strip() or "status"
        args.interval = int(input("Interval in seconds [3600] ").strip() or "3600")
        if args.job == "backup":
            args.backup_dir = Path(input("Absolute backup directory ").strip())
        elif args.job == "checkup":
            args.backup = Path(input("Absolute snapshot path ").strip())
            args.max_age_hours = int(input("Maximum age in hours [24] ").strip() or "24")
        if args.apply and input("Save this local plan? [y/N] ").lower() != "y":
            args.apply = False
    return Schedule(**{f.name: getattr(args, f.name, f.default) for f in fields(Schedule)})


def _doctor():
    from importlib.util import find_spec
    import os
    import platform
    import sqlite3

    return {
        "version": __version__, "python": platform.python_version(),
        "sqlite": sqlite3.sqlite_version, "system": platform.system(),
        "optional_yaml": find_spec("yaml") is not None,
        "posix_history": os.name == "posix",
        "native_scheduling": os.name == "posix" and find_spec("fcntl") is not None,
        "hard_link_api": hasattr(os, "link"),
    }


def _single(args, now):
    if args.command == "doctor":
        return _doctor()
    if args.command == "backup":
        return {"database_version": snapshot(args.source, args.destination)}
    workspace = resolve_workspace(args.workspace)
    if args.command == "statement":
        from .core.statements import run
        return run(workspace, args)
    if args.command == "reconcile":
        from .core.checkpoints import reconcile
        return reconcile(workspace, expect=args.expect, accept=args.accept)
    if args.command == "credential":
        from .core.credentials import manage
        return manage(workspace, args.action, apply=args.apply)
    if args.command == "audit":
        from .core import checkpoints
        if args.record:
            return checkpoints.record(workspace, now, expect=args.expect, accept=args.accept)
        if args.accept is not None:
            raise ValueError("unexpected acceptance")
        return checkpoints.inspect(workspace, expect=args.expect)
    if args.command in {"configure", "tick"}:
        from .core.plans import configure, inspect_plan, tick
        if args.command == "configure":
            return configure(workspace, _plan(args), now, apply=args.apply, replace=args.replace)
        return inspect_plan(workspace, now) if args.dry_run else tick(workspace, now)
    if args.command == "checkup":
        return checkup(workspace, args.backup, max_age_hours=args.max_age_hours, now=now)
    samples = workspace / "state/diagnostics.sqlite3"
    if args.command == "status":
        report = status(workspace)
        if args.record:
            from .core import history
            history.record(samples, report, now)
        return report

    from .core import history
    if args.command == "history":
        return history.recent(samples, args.limit)
    if args.command == "prune":
        return dict(history.prune(samples, args.days, now, apply=args.apply), preview=not args.apply)
    raise ValueError("invalid operation")


def _print(report, as_json):
    if as_json:
        print(json.dumps(report, sort_keys=True, allow_nan=False), flush=True)
    elif report.get("operation") == "statement" and "total" in report:
        from .core.statements import statement_lines
        for line in statement_lines(report):
            print(line)
    else:
        for key, value in report.items():
            print(f"{key:18} {json.dumps(value) if isinstance(value, (dict, list)) else value}", flush=True)


def _schedule(args):
    from .core.plans import describe
    from .core.routines import run_schedule

    root = resolve_workspace(args.workspace)
    plan = _plan(args)
    if args.dry_run:
        _print({"schema_version": 1, "operation": "schedule", "preview": True, "plan": describe(plan)}, args.json)
        return 0
    failed = False
    for report in run_schedule(root, plan):
        _print(report, args.json)
        failed |= not report["healthy"]
    return int(failed)


_BROWSE_COMMANDS = {
    "r": ("refresh", "Check workspace health again and leave history"),
    "h": ("history", "Open the last 100 saved workspace checks"),
    "t": ("desktop", "Read this user's opt-in desktop history"),
    "u": ("spend", "Show today's workspace usage and cost by router"),
    "#": ("detail NUMBER", "Show one record with measurements"),
    "/": ("search [text]", "Find records by time, job, result or event"),
    "d": ("runtime", "Show local versions and capabilities"),
}


def _recent_samples(ui, root, key):
    from .terminal import Pages

    if key == "t":
        from .core.desktop_history import read_history

        samples = read_history()
        if not samples:
            ui.say("No desktop events available. Desktop history is optional and local to this user.")
            return
    else:
        from .core import history

        try:
            samples = history.recent(resolve_workspace(root) / "state/diagnostics.sqlite3", 100)["samples"]
        except INPUT_ERRORS:
            ui.say("History unavailable. Saved samples require a private POSIX history file.")
            return
        if not samples:
            ui.say("No recorded samples. Browsing never records checks.")
            return
    return Pages(ui, samples)


def _sample_label(sample):
    if "kind" in sample:
        timestamp = sample["at"]
        label = f"{sample['kind']}  Session age {sample['age_s']} s"
    else:
        timestamp = sample["recorded"]
        health = "Healthy" if sample["healthy"] else "Needs attention"
        label = f"{sample['job']}  {health}  {sample['outcome']}  {sample['duration_ms']:.1f} ms"
    stamp = datetime.fromtimestamp(timestamp, timezone.utc)
    return f"{stamp:%Y-%m-%d %H:%M}  {label}"


def _sample_detail(ui, sample):
    if not sample:
        ui.say("Choose a listed record number. Type l to see the page.")
        return
    ui.say(_sample_label(sample) + "  UTC", heading=True)
    if "kind" in sample:
        metrics = sample["metrics"]
        if not metrics:
            ui.say("No performance measurements for this event.")
    else:
        metrics = {key: sample[key] for key in ("cpu_ms", "rss_kib", "db_bytes", "pending")}
    for label, value in metrics.items():
        if value is not None:
            ui.say(f"{label.replace('_', ' ')}  {value}")


def _sample_view(pages, key, arg):
    ui = pages.ui
    desktop = "kind" in next(iter(pages.rows.values()))
    title = "Desktop events" if desktop else "Workspace checks"
    if key == "#":
        _sample_detail(ui, pages.selected.get(arg))
        return
    if key == "s":
        from collections import Counter

        ui.say(f"{title}  /  Selected {len(pages.selected)} of {len(pages.rows)}", heading=True)
        field = "kind" if desktop else "outcome"
        for name, count in Counter(row[field] for row in pages.selected.values()).items():
            ui.say(f"{name}  {count}")
        return
    if key in {"/", "c"}:
        query = "" if key == "c" else arg
        pages.select(lambda row: query in _sample_label(row).casefold())
    ui.say("UTC, newest first. Number for details, n next, p previous, /text to search.")
    for number, sample in pages.page(title, key):
        label = f"Record {number}." if ui.linear else f"{number:>3}"
        ui.say(f"{label}  {_sample_label(sample)}")


def _health_view(ui, report):
    config, database = report["configuration"], report["database"]
    health = "Healthy" if report["healthy"] else "Needs attention"
    ui.say(f"{health}  /  {report['elapsed_ms']:.1f} ms", heading=True)
    ui.say(f"Configuration  {config['failures']} failures, {config['warnings']} warnings")
    ui.say("Database  " + database["state"].replace("_", " "))
    if "bytes" in database:
        ui.say(f"Size  {database['bytes']:,} bytes   Schema  {database['version']}")


def _browse(args):
    if not all(stream and stream.isatty() for stream in (sys.stdin, sys.stdout)):
        print("Browse needs an interactive terminal. Use status --json for redirected output.", file=sys.stderr)
        return 1
    from .terminal import Terminal

    root = resolve_workspace(args.workspace)
    ui = Terminal("Health", _BROWSE_COMMANDS, args.plain)
    ui.start("r refresh, h workspace history, t desktop history, u spend, d runtime.")
    report = status(root)
    _health_view(ui, report)
    pages = None
    for key, arg in ui.actions():
        if key == "d":
            for label, value in _doctor().items():
                ui.say(f"{label.replace('_', ' ')}  {value}")
        elif key == "u":
            from .core.spend import daily_report
            for line in daily_report(root)["text"].splitlines():
                if line:
                    ui.say(line)
        elif key == "r":
            pages = None
            report = status(root)
            _health_view(ui, report)
        elif key in {"h", "t"}:
            pages = _recent_samples(ui, root, key)
            if pages:
                _sample_view(pages, "l", "")
        elif pages:
            _sample_view(pages, key, arg)
        elif key in {"l", "s"}:
            _health_view(ui, report)
        else:
            ui.say("Open h for workspace history or t for desktop history first.")
    return int(not report["healthy"])


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else list(argv)
    # Frequent status checks only need the status subparser. Keep one flag definition.
    args = _parser(status_only=argv[:1] == ["status"]).parse_args(argv)
    now = datetime.now(timezone.utc)
    result = {"schema_version": 1, "operation": args.command, "at": now.isoformat()}
    try:
        if args.command == "browse":
            return _browse(args)
        if args.command == "dashboard":
            from .dashboard import serve
            serve(resolve_workspace(args.workspace), args.port, args.available_version,
                  keyring=args.keyring, audit_head=args.audit_head)
            return 0
        if args.command == "schedule":
            return _schedule(args)
        result.update(_single(args, now))
    except FileExistsError:
        result["error"] = "destination_exists"
    except BlockingIOError:
        result["error"] = "maintenance_busy"
    except (*INPUT_ERRORS, EOFError):
        result["error"] = "invalid_or_unavailable_input"
    except KeyboardInterrupt:
        return 130
    _print(result, getattr(args, "json", False))
    return int("error" in result or not result.get("healthy", True))


if __name__ == "__main__":
    sys.exit(main())
