"""Desktop session measurements must stay bounded, local and independent of timing."""

import json
import os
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
        self.assertEqual(set(stats), {"startup_ms", "navigation_p95_ms", "render_p95_ms", "navigation_samples",
                                     "render_samples", "stall_count", "max_lag_ms", "cpu_percent", "peak_rss_mib"})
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


class TimelineTests(unittest.TestCase):
    def setUp(self):
        home = self.enterContext(TemporaryDirectory())
        self.enterContext(patch.dict(os.environ, {"HOME": home, "USERPROFILE": home}))
        source = Path(__file__).resolve().parents[1]
        for path in (source / "src", source / "standalone" / "native"):
            if str(path) not in sys.path:
                sys.path.insert(0, str(path))
                self.addCleanup(sys.path.remove, str(path))
        from bounty_hunter.core import desktop_history
        self.history = desktop_history
        self.path = desktop_history.history_path()
        self.assertEqual(self.path.parent.parent, Path(home))
        self.monitor = self.window()
        self.timeline = self.monitor.history

    def window(self):
        monitor = performance.Performance(EventQueue(), performance.perf_counter())
        self.addCleanup(monitor.close)
        return monitor

    def test_opt_in_and_disable_persist_without_storing_content(self):
        self.monitor.ready(history=True)
        self.monitor.root.run(1200)
        self.assertFalse(self.timeline.active)
        self.assertEqual(self.history.read_history(), ())
        self.assertFalse(self.path.parent.exists())
        with patch.object(self.monitor, "snapshot", return_value={
                "startup_ms": 84.6, "unknown": 42, "render_p95_ms": "PRIVATE", "cpu_percent": True,
                "previous_interruption": 1, "max_lag_ms": float("inf"), "stall_count": -23}):
            self.timeline.enable()
            self.timeline.sample()
        rows = self.history.read_history()
        self.assertEqual([r["kind"] for r in rows], ["sample", "enabled"])
        self.assertEqual(rows[0]["metrics"], {"startup_ms": 84.6})
        self.assertEqual(rows[0]["at"] % 60, 0)
        self.assertNotIn("PRIVATE", self.path.read_text())
        if os.name == "posix":
            self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.timeline.disable()
        self.monitor.close()
        self.assertFalse(self.path.exists())
        other = self.window()
        other.history.restore()
        self.assertFalse(other.history.active)

    def test_exclusive_writer_exit_interruption_and_clear(self):
        self.timeline.enable()
        before = self.path.read_bytes()
        other = self.window()
        other.history.restore()
        self.assertTrue(other.history.unavailable)
        with self.assertRaises(ValueError):
            other.history.clear()
        other.close()
        self.assertEqual(self.path.read_bytes(), before)
        self.monitor.close()
        self.assertEqual(self.history.read_history()[0]["kind"], "closed")
        fresh = self.window()
        fresh.history.restore()
        self.assertEqual(self.history.read_history()[0]["kind"], "opened")
        os.close(fresh.history.lock.file)  # Simulate termination without clean-up.
        fresh.history.lock.file = None
        restarted = self.window()
        restarted.history.restore()
        self.assertEqual(self.history.read_history()[0]["kind"], "interrupted")
        restarted.history.clear()
        restarted.close()
        self.assertEqual(self.history.load_history(), ())
        self.assertTrue(self.path.is_file())
        self.assertIn("opened", self._next_session_kinds())

    def _next_session_kinds(self):
        window = self.window()
        window.history.restore()
        return [row["kind"] for row in self.history.read_history()]

    @unittest.skipUnless(os.name == "posix", "POSIX permits replacing an open lock")
    def test_replaced_lock_disowns_original_writer(self):
        self.timeline.enable()
        marker = self.path.with_suffix(".lock")
        marker.unlink()
        current = self.window()
        current.history.restore()
        self.assertTrue(current.history.active)
        before = self.path.read_bytes()
        for stale_action in (self.timeline.sample, self.timeline.clear, self.timeline.disable):
            with self.assertRaises(ValueError):
                stale_action()
        self.monitor.close()
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(marker.read_bytes(), b"1")
        current.history.clear()
        current.history.disable()
        self.assertFalse(self.path.exists())

    def test_failed_restore_does_not_erase_interruption(self):
        import workspace_ui
        self.timeline.enable()
        os.close(self.timeline.lock.file)
        self.timeline.lock.file = None
        failed = self.window()
        with patch.object(workspace_ui, "_atomic_write_private", side_effect=OSError):
            failed.history.restore()
        self.assertTrue(failed.history.unavailable)
        self.assertFalse(failed.history.active)
        self.assertEqual(self._next_session_kinds(), ["interrupted", "enabled"])

    def test_failed_clear_keeps_history_and_does_not_disable_saving(self):
        import workspace_ui
        self.timeline.enable()
        before = self.path.read_bytes()
        with patch.object(workspace_ui, "_atomic_write_private", side_effect=OSError):
            with self.assertRaises(OSError):
                self.timeline.clear()
        self.assertEqual(self.path.read_bytes(), before)
        self.monitor.close()
        self.assertEqual([e["kind"] for e in self.history.read_history()], ["closed", "enabled"])

    def test_retention_and_non_mutating_reads(self):
        self.timeline.enable()
        for _ in range(self.history.MAX_EVENTS + 2):
            self.timeline.sample()
        self.assertEqual(len(self.history.read_history()), self.history.MAX_EVENTS)
        before = self.path.read_bytes()
        self.assertLessEqual(len(before), self.history.MAX_BYTES)
        expiry = self.history.read_history()[0]["at"] + self.history.DAYS * 86400
        with patch("time.time", return_value=expiry):
            self.assertEqual(self.history.read_history(), ())
            self.assertEqual(self.path.read_bytes(), before)
            self.timeline.sample()
            self.assertEqual(len(json.loads(self.path.read_bytes())["events"]), 1)

    def test_unsafe_or_corrupt_history_refuses_read_and_write(self):
        self.timeline.enable()
        row = self.history.read_history()[0]
        self.monitor.close()
        bad = json.dumps({"format": self.history.FORMAT, "events": [dict(row, workspace="PRIVATE")]})
        duplicate = '{"format":"cybersnipe-desktop-history-1","events":[{}],"events":[]}'
        for content in (bad, duplicate, "{}", "{", "a" * (self.history.MAX_BYTES + 1)):
            self.path.write_text(content)
            self.assertEqual(self.history.read_history(), ())
            self.assertEqual(self._next_session_kinds(), [])
            self.assertEqual(self.path.read_text(), content)
        if os.name == "posix":
            valid = self.history.encode((row,))
            self.path.write_bytes(valid)
            original = self.path.with_suffix(".private")
            self.path.rename(original)
            self.path.hardlink_to(original)
            self.assertEqual(self._next_session_kinds(), [])
            self.assertTrue(self.path.samefile(original))
            self.path.unlink()
            self.path.symlink_to(original)
            self.assertEqual(self._next_session_kinds(), [])
            self.assertTrue(self.path.is_symlink())
            self.assertEqual(original.read_bytes(), valid)
