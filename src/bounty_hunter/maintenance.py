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
    command("browse", "explore health and recent samples in a read-only terminal", output=False)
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
    dashboard = command("dashboard", "serve a read-only local dashboard", output=False)
    dashboard.add_argument("--audit-head", help="last trusted checkpoint digest")
    dashboard.add_argument("--keyring", action="store_true", help="require Linux Secret Service")
    _security_commands(command)
    dashboard.add_argument("--port", type=int, default=0)
    dashboard.add_argument("--available-version", help="version from a trusted local release notice")
    return parser


def _security_commands(command):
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


def _recent_samples(workspace):
    from .core import history

    try:
        samples = history.recent(resolve_workspace(workspace) / "state/diagnostics.sqlite3", 10)["samples"]
    except INPUT_ERRORS:
        print("History unavailable. Saved samples require a private POSIX history file.")
        return
    if not samples:
        print("No recorded samples. Browsing never records checks.")
        return
    print("Recent checks (UTC, newest first)")
    for sample in samples:
        stamp = datetime.fromtimestamp(sample["recorded"], timezone.utc)
        health = "Healthy" if sample["healthy"] else "Needs attention"
        print(f"{stamp:%Y-%m-%d %H:%M}  {sample['job']}  {health}  "
              f"{sample['outcome']}  {sample['duration_ms']:.1f} ms")


def _health_view(root):
    report = status(root)
    config, database = report["configuration"], report["database"]
    health = "Healthy" if report["healthy"] else "Needs attention"
    print(f"{health}  /  {report['elapsed_ms']:.1f} ms")
    print(f"Configuration  {config['failures']} failures, {config['warnings']} warnings")
    print("Database  " + database["state"].replace("_", " "))
    if "bytes" in database:
        print(f"Size  {database['bytes']:,} bytes   Schema  {database['version']}")
    return report["healthy"]


def _browse(workspace):
    if not all(stream and stream.isatty() for stream in (sys.stdin, sys.stdout)):
        print("Browse needs an interactive terminal. Use status --json for redirected output.", file=sys.stderr)
        return 1
    root = resolve_workspace(workspace)
    print("Workspace health (read-only). Press Enter after each command.")
    healthy = _health_view(root)
    while True:
        try:
            command = input("r refresh, h history, d runtime, q quit > ").strip().casefold()
        except EOFError:
            break
        if command == "r":
            healthy = _health_view(root)
        elif command == "h":
            _recent_samples(root)
        elif command == "d":
            _print(_doctor(), False)
        elif command == "q":
            break
        elif command != "?":
            print("Unknown command. Choose one of the following keys.")
    return int(not healthy)


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else list(argv)
    # Frequent status checks only need the status subparser. Keep one flag definition.
    args = _parser(status_only=argv[:1] == ["status"]).parse_args(argv)
    now = datetime.now(timezone.utc)
    result = {"schema_version": 1, "operation": args.command, "at": now.isoformat()}
    try:
        if args.command == "browse":
            return _browse(args.workspace)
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
