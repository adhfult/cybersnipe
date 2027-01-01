"""Desktop session measurements must stay bounded, local and independent of timing."""

from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from standalone.native import performance
from tools import bench_desktop


class EventQueue:
    visible = True

    def __init__(self):
        self.jobs = {}

    def winfo_viewable(self):
        return self.visible

    def after(self, delay, fn):
        token = object()
        self.jobs[token] = delay, fn
        return token

    def after_idle(self, fn):
        return self.after("idle", fn)

    def after_cancel(self, token):
        self.jobs.pop(token)

    def run(self, delay):
        token = next(k for k, (ms, _) in self.jobs.items() if ms == delay)
        self.jobs.pop(token)[1]()


class PerformanceTests(unittest.TestCase):
    def setUp(self):
        self.now = 1.0
        self.cpu = 0.0
        self.queue = EventQueue()
        for name, fake in (("perf_counter", lambda: self.now), ("process_time", lambda: self.cpu),
                           ("_peak_rss_mib", lambda: None)):
            mock = patch.object(performance, name, fake)
            mock.start()
            self.addCleanup(mock.stop)
        self.monitor = performance.Performance(self.queue, .75)
        self.monitor.ready()

    def test_deferred_sample_and_lifecycle(self):
        self.assertNotIn("startup_ms", self.monitor.snapshot())
        self.queue.run("idle")
        self.assertNotIn("startup_ms", self.monitor.snapshot())
        self.now += .125
        self.queue.run(0)
        self.cpu = .0625
        stats = self.monitor.snapshot()
        self.assertEqual(stats["startup_ms"], 375)
        self.assertEqual(stats["cpu_percent"], 50)
        self.assertNotIn("peak_rss_mib", stats)
        self.monitor.navigating()
        self.monitor.rendered(self.now)
        self.assertEqual(len(self.queue.jobs), 2)
        self.monitor.close()
        self.monitor.close()
        self.assertFalse(self.queue.jobs)

    def test_probe_skips_hidden_intervals(self):
        self.queue.run("idle")
        self.queue.run(0)
        for visible, delay in [(True, .375), (False, 30), (True, 10), (True, .28)]:
            self.queue.visible = visible
            self.now += delay
            self.queue.run(250)
        stats = self.monitor.snapshot()
        self.assertEqual(stats["stall_count"], 1)
        self.assertEqual(stats["max_lag_ms"], 125)
        self.assertEqual(len(self.queue.jobs), 1)

    def test_bounded_numeric_snapshot_and_nearest_rank(self):
        self.queue.run("idle")
        self.queue.run(0)
        for index in range(129):
            self.monitor.navigating()
            started = self.now
            self.now += 1 if index < 7 else .125
            self.monitor.rendered(started)
            self.queue.run("idle")
            self.now += .125
            self.queue.run(0)
        with patch.object(performance, "_peak_rss_mib", return_value=28.25):
            stats = self.monitor.snapshot()
        self.assertEqual(set(stats), set(performance.METRIC_KEYS) - {"previous_interruption"})
        self.assertTrue(all(type(value) in (float, int) for value in stats.values()))
        self.assertEqual(stats["render_samples"], 128)
        self.assertEqual(stats["navigation_samples"], 128)
        self.assertEqual(stats["render_p95_ms"], 125)
        self.assertEqual(stats["navigation_p95_ms"], 250)
        self.assertEqual(stats["peak_rss_mib"], 28.25)

    def test_worker_environment_ignores_personal_configuration(self):
        with patch.dict("os.environ", {"BOUNTY_WORKSPACE": "example", "HOME": "real",
                                       "PYTHONPATH": "custom", "API_KEY": "example"}):
            env = bench_desktop._environment(Path("temporary"))
        self.assertEqual(env["HOME"], "temporary")
        self.assertEqual(env["USERPROFILE"], "temporary")
        self.assertFalse({"BOUNTY_WORKSPACE", "PYTHONPATH", "API_KEY"}.intersection(env))
        self.assertEqual(bench_desktop._summary(list(range(20, 0, -1))),
                         {"count": 20, "median": 10.5, "p95": 19, "max": 20})


class ProcessMemoryTests(unittest.TestCase):
    def test_peak_memory_units_and_unavailable_sources(self):
        module = SimpleNamespace(RUSAGE_SELF=0, getrusage=lambda _: SimpleNamespace(ru_maxrss=2**20))
        with patch.dict(sys.modules, {"resource": module}):
            for platform, expected in (("linux", 1024), ("darwin", 1), ("other", None)):
                with self.subTest(platform=platform), patch.object(sys, "platform", platform):
                    self.assertEqual(performance._peak_rss_mib(), expected)
        with patch.dict(sys.modules, {"resource": None}), patch.object(sys, "platform", "linux"):
            self.assertIsNone(performance._peak_rss_mib())


class DesktopIntegrationTests(unittest.TestCase):
    def test_real_desktop_records_layout_and_removes_timers(self):
        try:
            import tkinter as tk
        except ImportError:
            self.skipTest("Tk is unavailable")
        try:
            root = tk.Tk()
        except tk.TclError:
            self.skipTest("A graphical display is required")
        self.addCleanup(root.destroy)
        source = Path(__file__).resolve().parents[1]
        if str(source / "src") not in sys.path:
            sys.path.insert(0, str(source / "src"))
            self.addCleanup(sys.path.remove, str(source / "src"))
        with TemporaryDirectory() as home:
            from standalone.native.desktop import Desktop

            app = Desktop(root, Path(home), mode="demo")
            root.update()
            app.navigate("cases")
            root.update()
            data = app.performance.snapshot()
            self.assertIn("startup_ms", data)
            self.assertEqual(data["navigation_samples"], 1)
            self.assertGreaterEqual(data["render_samples"], 2)
            job = app.performance._probe
            self.assertIn(job, root.tk.call("after", "info"))
            app.panel.destroy()
            self.assertNotIn(job, root.tk.call("after", "info"))
