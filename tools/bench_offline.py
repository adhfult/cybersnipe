"""Offline baseline for configuration, imports and synthetic local audit logging."""

import argparse
from collections import Counter
from contextlib import closing
from datetime import datetime, timezone
import json
import math
import platform
import resource
import sqlite3
from pathlib import Path
import statistics
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
import tracemalloc

from bounty_hunter.core.config import load_workspace_config, validate_loaded
from bounty_hunter.core.recovery import snapshot
from bounty_hunter.maintenance import checkup, status
from bounty_hunter.core.notifications import NotificationDispatcher, NotificationOutbox
from bounty_hunter.core.store import Store


def distribution(times):
    ordered = sorted(times)
    return {
        "n": len(times),
        "median_ms": round(statistics.median(times), 4),
        "p95_ms": round(ordered[math.ceil(0.95 * len(times)) - 1], 4),
        "max_ms": round(max(times), 4),
        "stdev_ms": round(statistics.pstdev(times), 4),
    }


def measure(call, runs):
    call()  # untimed warmup
    times = []
    for _ in range(runs):
        start = time.perf_counter_ns()
        call()
        times.append((time.perf_counter_ns() - start) / 1e6)
    return distribution(times)


def flush_sample(root, n, measure_memory=False):
    store = Store(root / "synthetic.db")
    try:
        outbox = NotificationOutbox(store)
        for i in range(n):
            outbox.enqueue("fixture", str(i), {"test": True})
        dispatcher = NotificationDispatcher(outbox, alerts_log=root / "attempts.jsonl")
        counts = Counter()

        def count(sql):
            counts[sql.split()[0]] += 1

        if measure_memory:
            store.conn.set_trace_callback(count)
            tracemalloc.start()
        start = time.perf_counter_ns()
        result = dispatcher.flush()
        elapsed = (time.perf_counter_ns() - start) / 1e6
        if result.delivered != n or result.failed:
            raise RuntimeError("unexpected delivery count")
        if measure_memory:
            peak = tracemalloc.get_traced_memory()[1]
            tracemalloc.stop()
            return {"sql": counts, "peak_python_bytes": peak}
        return elapsed
    finally:
        store.close()


BUDGETS = {"fresh_status": 250, "defaults_load": 10, "validation": 50}


def check_budgets(report):
    return [key for key, limit in BUDGETS.items() if report[key]["p95_ms"] > limit]


def compare(report, baseline):
    """Ignore tiny timing differences. Compare only the same runtime and fixture format."""
    for key in ("schema", "architecture", "python", "sqlite"):
        if baseline[key] != report[key]:
            raise ValueError("incompatible performance baseline")
    changes = {}
    for name, sample in report.items():
        if not isinstance(sample, dict) or "p95_ms" not in sample:
            continue
        previous = baseline[name]["p95_ms"]
        current = sample["p95_ms"]
        if not math.isfinite(previous) or previous < 0:
            raise ValueError("invalid baseline")
        changes[name] = {"delta_ms": round(current - previous, 4),
                         "review": current > max(previous + 5, previous * 1.25)}
    return changes


def recovery_sample(root: Path, rows: int, runs: int) -> dict:
    """Measure a full restore drill on a synthetic database with 1 KiB payloads."""
    database = root / "state/pipeline.db"
    backup = root / "snapshot.db"
    payload = json.dumps("x" * 1022)
    with closing(Store(database)) as store:
        with store.write_txn():
            store.conn.executemany(
                "INSERT INTO notifications_outbox(event_id,kind,fingerprint,payload_json,created_at) "
                "VALUES (?, 'sample', ?, ?, '2026-01-01T00:00:00Z')",
                ((str(i), str(i), payload) for i in range(rows)),
            )
    snapshot(database, backup)

    def drill():
        result = checkup(root, backup, max_age_hours=1, now=datetime.now(timezone.utc))
        if not result["healthy"] or result["database"]["notifications"]["pending"] != rows:
            raise RuntimeError("synthetic recovery drill failed")

    return {"rows": rows, "bytes": backup.stat().st_size, **measure(drill, runs)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, help="previous metrics JSON from the same host")
    parser.add_argument("--enforce", action="store_true", help="fail when provisional p95 limits are exceeded")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--recovery", action="store_true", help="only profile restore drills at several database sizes")
    mode.add_argument("--startup-runs", type=int, default=21, help="fresh status processes to time (default 21)")
    args = parser.parse_args()
    if args.startup_runs < 1:
        parser.error("--startup-runs must be positive")
    with TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        if args.recovery:
            print(json.dumps({
                "schema": 1, "python": platform.python_version(), "sqlite": sqlite3.sqlite_version,
                "architecture": platform.machine(), "recovery": [
                    recovery_sample(root / str(n), n, 11) for n in (0, 1024, 8192, 32768)
                ],
            }, indent=2))
            return
        Store(root / "state/pipeline.db").close()

        def startup():
            output = subprocess.check_output([
                sys.executable, "-m", "bounty_hunter.maintenance", "status",
                "--workspace", str(root), "--json",
            ], timeout=10)
            if not json.loads(output)["healthy"]:
                raise RuntimeError("unhealthy temporary workspace")

        def defaults():
            cfg = load_workspace_config(root, repo_root=root)
            flags = cfg.pipeline["pipeline"]
            if flags.get("cron_paused") is not True or flags.get("dispatch_enabled") is not False:
                raise RuntimeError("unsafe defaults")
            return cfg

        def validate():
            if any(item.level == "fail" for item in validate_loaded(defaults())):
                raise RuntimeError("configuration validation failed")

        def health():
            if status(root)["database"]["integrity"] != "ok":
                raise RuntimeError("integrity check failed")

        backup = root / "backup.db"
        snapshot(root / "state/pipeline.db", backup)

        def recovery():
            report = checkup(root, backup, max_age_hours=1, now=datetime.now(timezone.utc))
            if not report["healthy"]:
                raise RuntimeError("synthetic recovery drill failed")

        def close_store():
            db = Store(root / "state/pipeline.db")
            start = time.perf_counter_ns()
            db.close()
            return (time.perf_counter_ns() - start) / 1e6

        report = {
            "schema": 2, "python": platform.python_version(), "sqlite": sqlite3.sqlite_version,
            "architecture": platform.machine(),
            "fresh_status": measure(startup, args.startup_runs),
            "fresh_import": measure(lambda: subprocess.run(
                [sys.executable, "-c", "import bounty_hunter.core.notifications"],
                check=True, timeout=10), 11),
            "defaults_load": measure(defaults, 101),
            "validation": measure(validate, 101),
            "warm_status": measure(health, 101),
            "warm_checkup": measure(recovery, 31),
            "store_close": distribution([close_store() for _ in range(31)]),
        }
        for n in (1, 100):
            times = [flush_sample(root / f"{n}-{i}", n) for i in range(11)]
            report[f"local_events_{n}"] = {
                **distribution(times), **flush_sample(root / f"trace-{n}", n, True),
            }
        report["peak_rss_kib_linux"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        report["p95_limits_ms"] = BUDGETS
        report["over_budget"] = check_budgets(report)
        if args.baseline:
            report["comparison"] = compare(report, json.loads(args.baseline.read_bytes()))
        print(json.dumps(report, indent=2))
        if args.enforce and report["over_budget"]:
            raise SystemExit(1)


if __name__ == "__main__":
    main()
