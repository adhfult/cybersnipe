"""Synthetic local diagnostics experiments. Use TMPDIR to select a scratch filesystem."""

import argparse
from contextlib import closing
from datetime import datetime, timedelta, timezone
import gc
import json
import os
from pathlib import Path
import platform
import shutil
import sqlite3
import statistics
import subprocess
import sys
import tempfile
from time import perf_counter
import tracemalloc
from unittest.mock import patch

from bounty_hunter.core import history
from bounty_hunter.core.diagnostics import checkup
from bounty_hunter.core.migrations import migrate
from bounty_hunter.core.recovery import snapshot
from bounty_hunter.core.routines import Schedule, run_schedule
from bounty_hunter.core.settings import load_maintenance_config


def _database(root):
    path = root / "state/pipeline.db"
    path.parent.mkdir()
    with closing(sqlite3.connect(path)) as db:
        migrate(db)
    return path


def large_backup(root, gib=1):
    if gib not in (1, 5, 10) or shutil.disk_usage(root).free < 4 * gib * 1024**3:
        raise ValueError("require four times the requested scratch size")
    source = _database(root)
    with closing(sqlite3.connect(source)) as db, db:
        db.execute("CREATE TABLE synthetic_pages (data BLOB)")
        db.executemany("INSERT INTO synthetic_pages VALUES (zeroblob(?))", [(4 * 1024**2,)] * (256 * gib + 4))
    backup = root / "private.db"
    start = perf_counter()
    snapshot(source, backup)
    saved = perf_counter() - start
    if backup.stat().st_size <= gib * 1024**3:
        raise RuntimeError("fixture too small")
    start = perf_counter()
    result = checkup(root, backup, max_age_hours=1, now=datetime.now(timezone.utc))
    elapsed = perf_counter() - start
    if not result["healthy"]:
        raise RuntimeError("restore verification failed: " + result["recovery"]["state"])
    return {"bytes": backup.stat().st_size, "snapshot_s": round(saved, 3), "checkup_s": round(elapsed, 3)}


def simulated_day(root):
    _database(root)
    instant = datetime(2026, 1, 1, tzinfo=timezone.utc)
    start = instant

    def advance(seconds):
        nonlocal instant
        instant += timedelta(seconds=seconds)

    elapsed = perf_counter()
    for report in run_schedule(root, Schedule(runs=289), clock=lambda: instant, wait=advance):
        if not report["healthy"]:
            raise RuntimeError("simulated schedule failed")
    rows = history.recent(root / "state/diagnostics.sqlite3", 300)["samples"]
    if len(rows) != 289 or instant - start != timedelta(days=1):
        raise RuntimeError("incorrect simulated cadence")
    return {"simulated_hours": 24, "checks": len(rows), "interval_s": 300,
            "real_seconds": round(perf_counter() - elapsed, 3)}


def recovery_week(root):
    """Use a simulated clock with real, private SQLite snapshots and restores."""
    live = _database(root)
    original = live.read_bytes()
    instant = datetime(2026, 1, 1, tzinfo=timezone.utc)
    start = perf_counter()
    verified = stale = 0

    def advance(seconds):
        nonlocal instant
        instant += timedelta(seconds=seconds)

    for day in range(7):
        backup = root / f"synthetic-{day}.db"
        with patch("bounty_hunter.core.provenance.time_ns", return_value=int(instant.timestamp() * 1e9)):
            snapshot(live, backup)
        saved = backup.read_bytes()
        timestamp = instant.timestamp()
        os.utime(backup, (timestamp, timestamp))
        plan = Schedule(job="checkup", backup=backup, max_age_hours=23,
                        runs=96, interval=900, retain_days=2)
        for report in run_schedule(root, plan, clock=lambda: instant, wait=advance):
            fresh = report["sequence"] <= 93
            if (report["healthy"] != fresh or
                    report["recovery"]["state"] != ("verified" if fresh else "stale")):
                raise RuntimeError("unexpected recovery decision")
            verified += int(fresh)
            stale += int(not fresh)
        if live.read_bytes() != original or backup.read_bytes() != saved:
            raise RuntimeError("database changed during recovery")
        advance(plan.interval)
    records = history.recent(root / "state/diagnostics.sqlite3", 500)
    if (verified, stale, len(records["samples"]), records["pruned"]) != (651, 21, 193, 479):
        raise RuntimeError("inconsistent recovery history")
    return {"simulated_days": 7, "verified": verified, "stale": stale,
            "retained": len(records["samples"]), "pruned": records["pruned"],
            "real_seconds": round(perf_counter() - start, 3)}


def reloads(root):
    directory = root / "config"
    directory.mkdir()
    file = directory / "pipeline.json"
    checkpoints = []
    tracemalloc.start()
    start = perf_counter()
    try:
        for i in range(10000):
            age = 1 + i // 100 % 24
            if i % 100 == 0:
                file.write_text(json.dumps({"pipeline": {"max_review_age_hours": age}}))
            if load_maintenance_config(root).pipeline["pipeline"]["max_review_age_hours"] != age:
                raise RuntimeError("stale configuration")
            if (i + 1) % 2000 == 0:
                gc.collect()
                checkpoints.append(tracemalloc.get_traced_memory()[0])
    finally:
        tracemalloc.stop()
    return {"reads": 10000, "edits": 100, "live_bytes_every_2000": checkpoints,
            "real_seconds": round(perf_counter() - start, 3)}


def imports(root):
    source = Path(__file__).resolve().parents[1] / "src"
    code = "import sys; sys.path.insert(0, sys.argv[1]); import bounty_hunter.maintenance"
    samples = {}
    for _ in range(7):
        result = subprocess.run([sys.executable, "-I", "-S", "-X", "importtime", "-c", code, source],
                                cwd=root, check=True, capture_output=True, text=True, timeout=15)
        for line in result.stderr.splitlines():
            if not line.startswith("import time:") or "|" not in line:
                continue
            own, _, name = line.removeprefix("import time:").split("|", 2)
            if own.strip().isdigit():
                samples.setdefault(name.strip(), []).append(int(own))
    times = {name: statistics.median(values) for name, values in samples.items() if len(values) == 7}
    if "bounty_hunter.maintenance" not in times:
        raise RuntimeError("missing import measurements")
    return {"runs": 7, "top_median_self_us": dict(sorted(times.items(), key=lambda p: -p[1])[:10])}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--recovery-week", action="store_true", help="simulate seven days of restore drills")
    parser.add_argument("--large", action="store_true", help="only run the 1 GiB recovery test")
    parser.add_argument("--gib", type=int, choices=(1, 5, 10), help="only run a large recovery experiment")
    args = parser.parse_args()
    results = {"python": platform.python_version(), "sqlite": sqlite3.sqlite_version}
    if args.recovery_week and (args.large or args.gib):
        parser.error("choose one recovery experiment")
    tasks = [large_backup] if args.large or args.gib else [imports, reloads, simulated_day]
    for task in ([recovery_week] if args.recovery_week else tasks):
        with tempfile.TemporaryDirectory() as tmp:
            results[task.__name__] = task(Path(tmp).resolve(), args.gib or 1) if task is large_backup else task(Path(tmp).resolve())
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
