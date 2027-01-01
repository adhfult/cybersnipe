"""Session-only measurements of desktop responsiveness. No page names or content."""

from collections import deque
import math
import sys
from time import perf_counter, process_time


METRIC_KEYS = (
    "startup_ms", "navigation_p95_ms", "render_p95_ms", "navigation_samples",
    "render_samples", "stall_count", "max_lag_ms", "cpu_percent", "peak_rss_mib", "previous_interruption",
)
_PROBE_MS = 250
_STALL_MS = 100
_WINDOW = 128


def _peak_rss_mib():
    """Process high-water mark. Unsupported hosts omit the measurement."""
    try:
        if sys.platform == "win32":
            import ctypes as c
            from ctypes import wintypes

            class Counters(c.Structure):
                _fields_ = [("cb", wintypes.DWORD), ("faults", wintypes.DWORD),
                            ("peak_working_set", c.c_size_t), ("rest", c.c_size_t * 7)]

            current = c.WinDLL("kernel32").GetCurrentProcess
            current.restype = wintypes.HANDLE
            counters = Counters()
            counters.cb = c.sizeof(counters)
            if c.windll.psapi.GetProcessMemoryInfo(
                    wintypes.HANDLE(current()), c.byref(counters), counters.cb):
                return counters.peak_working_set / (1024 ** 2)
        elif sys.platform in ("linux", "darwin"):
            import resource
            peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
            return peak / (1024 ** 2 if sys.platform == "darwin" else 1024)
    except (ImportError, AttributeError, OSError):
        pass
    return None


class Performance:
    """Sample the Tk thread only. Each event-loop probe schedules its successor."""

    def __init__(self, root, started):
        self.root = root
        self.session = SessionMarker()
        self.started = started
        self._cpu_start = perf_counter()
        self._cpu = process_time()
        self._startup = self._navigating = None
        self._probe = self._completion = None
        self._lag = self._stalls = 0
        self._navigation = deque(maxlen=_WINDOW)
        self._render = deque(maxlen=_WINDOW)

    def ready(self):
        self._completion = self.root.after_idle(self._after_layout)

    def navigating(self):
        self._navigating = perf_counter()

    def rendered(self, started):
        self._render.append((perf_counter() - started) * 1000)
        if self._navigating is not None and self._completion is None:
            self._completion = self.root.after_idle(self._after_layout)

    def _after_layout(self):
        # Run after Tk's pending idle layout work, without pumping a nested event loop.
        self._completion = self.root.after(0, self._interactive)

    def _interactive(self):
        self._completion = None
        now = perf_counter()
        if self._startup is None:
            self._startup = (now - self.started) * 1000
            self._schedule_probe()
        if self._navigating is not None:
            self._navigation.append((now - self._navigating) * 1000)
            self._navigating = None

    def _schedule_probe(self):
        self._visible = self.root.winfo_viewable()
        self._due = perf_counter() + _PROBE_MS / 1000
        self._probe = self.root.after(_PROBE_MS, self._tick)

    def _tick(self):
        lag = (perf_counter() - self._due) * 1000
        if self._visible and self.root.winfo_viewable():
            self._lag = max(self._lag, lag)
            self._stalls += int(lag >= _STALL_MS)
        self._schedule_probe()

    def snapshot(self):
        data = {"stall_count": self._stalls, "max_lag_ms": round(self._lag, 2)}
        if self.session.interrupted is not None:
            data["previous_interruption"] = int(self.session.interrupted)
        if self._startup is not None:
            data["startup_ms"] = round(self._startup, 2)
        for name, samples in (("navigation", self._navigation), ("render", self._render)):
            data[name + "_samples"] = len(samples)
            if samples:
                p95 = sorted(samples)[math.ceil(len(samples) * .95) - 1]
                data[name + "_p95_ms"] = round(p95, 2)
        elapsed = perf_counter() - self._cpu_start
        if elapsed > 0:
            data["cpu_percent"] = round((process_time() - self._cpu) * 100 / elapsed, 2)
        peak = _peak_rss_mib()
        if peak is not None:
            data["peak_rss_mib"] = round(peak, 2)
        return data

    def close(self):
        self.session.close()
        for job in (self._completion, self._probe):
            if job is not None:
                self.root.after_cancel(job)
        self._completion = self._probe = None


class SessionMarker:
    """Opt-in one-byte clean-exit marker. Only the desktop holding the lock updates it."""

    def __init__(self):
        self.file = None
        self.interrupted = None

    def start(self):
        if self.file is not None:
            return
        import os
        import stat
        import workspace_ui

        fd = None
        try:
            directory = workspace_ui._pref_dir()
            workspace_ui._ensure_private_dir(directory)
            path = directory / "desktop-session"
            if path.is_symlink():
                return
            flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
            fd = os.open(path, flags, 0o600)
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 1
                    or not workspace_ui._same_open_file(path.lstat(), info)):
                return
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            prior = os.read(fd, 2)
            if prior not in (b"", b"0", b"1"):
                return
            os.lseek(fd, 0, os.SEEK_SET)
            os.write(fd, b"1")
            self.file, fd = fd, None
            self.interrupted = prior == b"1" if prior else None
        except (ImportError, OSError, ValueError):
            pass  # Another window may own the marker. Never block launch.
        finally:
            if fd is not None:
                os.close(fd)

    def close(self):
        if self.file is None:
            return
        import os
        fd, self.file = self.file, None
        self.interrupted = None
        try:
            os.lseek(fd, 0, os.SEEK_SET)
            os.write(fd, b"0")
        except OSError:
            pass
        finally:
            os.close(fd)
