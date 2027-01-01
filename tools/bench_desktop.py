"""Compare fresh desktop processes with temporary homes and synthetic page data."""

import argparse
import json
import math
import os
from pathlib import Path
import platform
import statistics
import subprocess
import sys
from tempfile import TemporaryDirectory
import time


# Apply the same source-build targets independently on each operating system.
TARGETS = {
    "startup_ms": ("p95", 2000),
    "first_cases_ms": ("median", 250),
    "first_health_ms": ("median", 250),
    "cases_ms": ("p95", 100),
    "health_ms": ("p95", 100),
    "peak_rss_mib": ("p95", 96),
}


def _targets(report):
    results = {}
    for key, (stat, limit) in TARGETS.items():
        value = report.get(key, {}).get(stat)
        results[key] = {"statistic": stat, "limit": limit,
                        "passed": value <= limit if value is not None else None}
    return results


def _environment(home):
    keep = (
        "PATH", "LANG", "LC_ALL", "DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY",
        "SYSTEMROOT", "WINDIR", "TCL_LIBRARY", "TK_LIBRARY", "CYBERSNIPE_REDUCED_MOTION",
    )
    env = {key: os.environ[key] for key in keep if key in os.environ}
    for key in ("HOME", "USERPROFILE", "LOCALAPPDATA", "APPDATA", "TMPDIR", "TEMP", "TMP"):
        env[key] = str(home)
    if "DISPLAY" in env and "XAUTHORITY" not in env:
        env["XAUTHORITY"] = str(Path.home() / ".Xauthority")
    return env


def _hover(root, surface):
    """Replay fixed animation phases, including buttons in both cached views."""
    pending = [root]
    count = 0
    while pending:
        widget = pending.pop()
        pending.extend(widget.winfo_children())
        if isinstance(widget, surface.Pill):
            count += 1
            for step in (*range(1, 11), *range(9, -1, -1)):
                widget.value = step / 10
                widget.paint()
                root.update_idletasks()
    if not count:
        raise RuntimeError("No buttons in the desktop fixture")
    return count


def _worker(rounds, idle_ms, settle_ms, exercise_hover=False):
    source = Path(__file__).resolve().parents[1]
    sys.path[:0] = [str(source / "standalone" / "native"), str(source / "src")]
    import desktop
    import surface

    # The welcome screen has no workspace. Both local pages use a fixed snapshot.
    class Window(desktop.Desktop):
        def _schedule_refresh(self):
            pass

        def _queue_snapshot(self, delay=50):
            pass

        def _initialized(self):
            return bool(self.status)

    surface.identify()
    root = desktop._load_tk().Tk(baseName="cybersnipe", className="CyberSnipe")
    errors = []
    root.report_callback_exception = lambda kind, exc, tb: errors.append(exc)

    def drain(page):
        root.update()
        if errors:
            raise errors[0]
        if app._drawn_page != page or not app.panel.winfo_viewable():
            raise RuntimeError(f"Expected a visible {page} page")

    def wait(milliseconds):
        root.after(milliseconds, root.quit)
        root.mainloop()
        if errors:
            raise errors[0]

    def sample_cpu():
        clock = time.perf_counter()
        cpu = time.process_time()
        wait(idle_ms)
        return 100 * (time.process_time() - cpu) / (time.perf_counter() - clock)

    with TemporaryDirectory() as fixture:
        try:
            app = Window(root, Path(fixture) / "example")
            drain("welcome")
            result = {"ready": time.perf_counter(), "motion": app.motion,
                      "tk": root.tk.call("info", "patchlevel"), "cases_ms": [], "health_ms": []}
            result["startup_cpu_ms"] = 1000 * time.process_time()
            result["welcome_peak_rss_mib"] = app.performance.snapshot().get("peak_rss_mib")
            app.status = {"initialized": True, "database": {"state": "Example"}}
            for index in range(rounds + 1):
                for page in ("cases", "health"):
                    started = time.perf_counter()
                    app._show_page(page)
                    drain(page)
                    duration = (time.perf_counter() - started) * 1000
                    if index == 0:
                        result["first_" + page + "_ms"] = duration
                    else:
                        result[page + "_ms"].append(duration)
            wait(settle_ms)
            phase = getattr(app, "flight_time", None)
            result["visible_cpu_percent"] = sample_cpu()
            result["animated"] = phase != getattr(app, "flight_time", None)
            app.flight_paused = True
            wait(100)
            result["paused_cpu_percent"] = sample_cpu()
            result["peak_rss_mib"] = app.performance.snapshot().get("peak_rss_mib")
            if exercise_hover:
                result["buttons"] = _hover(root, surface)
                result["hover_peak_rss_mib"] = app.performance.snapshot().get("peak_rss_mib")
            return result
        finally:
            root.destroy()


def _run(rounds, idle_ms, settle_ms, exercise_hover=False):
    with TemporaryDirectory() as home:
        command = [sys.executable, "-I", "-S", str(Path(__file__).resolve()),
                   "--worker", "--rounds", str(rounds), "--idle-ms", str(idle_ms), "--settle-ms", str(settle_ms)]
        if exercise_hover:
            command.append("--exercise-hover")
        env = _environment(home)
        started = time.perf_counter()
        raw = subprocess.check_output(command, cwd=home, env=env, timeout=60 + (2 * idle_ms + settle_ms) / 1000)
    row = json.loads(raw)
    # perf_counter uses a single clock across processes on supported Python versions.
    row["startup_ms"] = 1000 * (row.pop("ready") - started)
    return row


def _summary(samples):
    return {"count": len(samples), "median": round(statistics.median(samples), 2),
            "p95": round(sorted(samples)[math.ceil(.95 * len(samples)) - 1], 2),
            "max": round(max(samples), 2)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--processes", type=int, default=7)
    parser.add_argument("--rounds", type=int, default=10)
    parser.add_argument("--idle-ms", type=int, default=1000, help="duration of each CPU sample")
    parser.add_argument("--settle-ms", type=int, default=300, help="wait before sampling CPU")
    parser.add_argument("--exercise-hover", action="store_true", help="measure peak memory after button animations")
    parser.add_argument("--check-targets", action="store_true", help="exit 1 if a performance target fails or is missing")
    parser.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if min(args.processes, args.rounds, args.idle_ms, args.settle_ms) < 1:
        parser.error("all counts and delays must be positive")
    if args.worker:
        print(json.dumps(_worker(args.rounds, args.idle_ms, args.settle_ms, args.exercise_hover)))
        return
    rows = [_run(args.rounds, args.idle_ms, args.settle_ms, args.exercise_hover) for _ in range(args.processes)]
    report = {"python": platform.python_version(), "platform": sys.platform,
              "tk": rows[0]["tk"], "motion": rows[0]["motion"], "idle_ms": args.idle_ms, "settle_ms": args.settle_ms,
              "animated_processes": sum(row["animated"] for row in rows)}
    for key in ("startup_ms", "startup_cpu_ms", "first_cases_ms", "first_health_ms", "visible_cpu_percent", "paused_cpu_percent"):
        report[key] = _summary([row[key] for row in rows])
    for key in ("welcome_peak_rss_mib", "peak_rss_mib", "hover_peak_rss_mib", "buttons"):
        if all(row.get(key) is not None for row in rows):
            report[key] = _summary([row[key] for row in rows])
    for key in ("cases_ms", "health_ms"):
        report[key] = _summary([value for row in rows for value in row[key]])
    report["targets"] = _targets(report)
    print(json.dumps(report, indent=2))
    if args.check_targets and not all(result["passed"] for result in report["targets"].values()):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
