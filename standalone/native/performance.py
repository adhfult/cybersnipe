"""Desktop responsiveness and optional local history. No page names or content."""

from collections import deque
import math
import sys
from time import perf_counter, process_time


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
        self.history = Timeline(self)
        self._resume = None
        self.started = started
        self._cpu_start = perf_counter()
        self._cpu = process_time()
        self._startup = self._navigating = None
        self._probe = self._completion = None
        self._lag = self._stalls = 0
        self._navigation = deque(maxlen=_WINDOW)
        self._render = deque(maxlen=_WINDOW)

    def ready(self, *, history=False):
        if history:
            # Keep any opted-in file access off the startup path.
            self._resume = self.root.after(1200, self._restore_history)
        self._completion = self.root.after_idle(self._after_layout)

    def _restore_history(self):
        self._resume = None
        self.history.restore()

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

    def age(self):
        return max(0, int(perf_counter() - self.started))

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
        self.history.finish()
        self.session.close()
        for job in (self._completion, self._probe, self._resume):
            if job is not None:
                self.root.after_cancel(job)
        self._completion = self._probe = self._resume = None


class SessionMarker:
    """Opt-in one-byte clean-exit marker. Only the desktop holding the lock updates it."""

    def __init__(self, *, history=False):
        self.name = "desktop-history.lock" if history else "desktop-session"
        self.file = None
        self.interrupted = None

    def _current_file(self, fd):
        import os
        import stat
        import workspace_ui

        info = os.fstat(fd)
        path = workspace_ui._pref_dir() / self.name
        return (stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= 1
                and workspace_ui._same_open_file(path.lstat(), info))

    def start(self):
        if self.file is not None:
            return
        import os
        import workspace_ui

        fd = None
        try:
            directory = workspace_ui._pref_dir()
            workspace_ui._ensure_private_dir(directory)
            path = directory / self.name
            if path.is_symlink():
                return
            flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
            fd = os.open(path, flags | getattr(os, "O_BINARY", 0), 0o600)
            if not self._current_file(fd):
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

    def owns_lock(self):
        # An unlinked POSIX file can remain locked while another window opens
        # a replacement at the same name. Only the current owner may persist.
        return self.file is not None and self._current_file(self.file)

    def close(self, *, rollback=False):
        if self.file is None:
            return
        import os
        fd, self.file = self.file, None
        keep_interruption = rollback and self.interrupted
        self.interrupted = None
        try:
            if not keep_interruption and self._current_file(fd):
                os.lseek(fd, 0, os.SEEK_SET)
                os.write(fd, b"0")
        except (AttributeError, ImportError, OSError, RuntimeError, ValueError):
            pass
        finally:
            os.close(fd)


class Timeline:
    """A single desktop window owns the opt-in history until it closes."""

    def __init__(self, monitor):
        self.monitor = monitor
        self.lock = SessionMarker(history=True)
        self.checked = self.unavailable = False
        self._cleared = False

    @property
    def active(self):
        return self.lock.file is not None

    def restore(self):
        if self.checked:
            return
        self.checked = True
        try:
            from bounty_hunter.core.desktop_history import load_history
            if load_history() is not None:
                self._begin(enabling=False)
        except (ImportError, AttributeError, OSError, ValueError, RuntimeError):
            self.unavailable = True  # Keep the desktop usable on inaccessible storage.

    def enable(self):
        self.checked = True
        if not self.active:
            self._begin(enabling=True)

    def _begin(self, *, enabling):
        from bounty_hunter.core.desktop_history import load_history

        self.lock.start()
        if not self.active:
            raise ValueError("History unavailable")
        try:
            rows = load_history()
            if (rows is None) != enabling:
                raise ValueError("History state changed")
            kind = "enabled" if enabling else "opened"
            if rows and self.lock.interrupted and rows[0]["kind"] != "closed":
                kind = "interrupted"
            self._append(kind, rows or ())
            self.unavailable = False
        except Exception:
            # A failed append never acknowledged the prior interrupted session.
            self.lock.close(rollback=True)
            raise

    def _current(self):
        from bounty_hunter.core.desktop_history import load_history
        if not self.lock.owns_lock():
            raise ValueError("History unavailable")
        rows = load_history()
        if rows is None:
            raise ValueError("History unavailable")
        return rows

    def _write(self, rows):
        from bounty_hunter.core.desktop_history import encode, history_path
        import workspace_ui
        if not self.lock.owns_lock():
            raise ValueError("History unavailable")
        workspace_ui._atomic_write_private(history_path(), encode(rows))
        self._cleared = not rows

    def _append(self, kind, rows):
        from bounty_hunter.core.desktop_history import measurements
        from time import time
        data = measurements(self.monitor.snapshot())
        data.pop("previous_interruption", None)  # The separate one-byte check has its own consent.
        row = {"at": int(time()) // 60 * 60, "kind": kind,
               "age_s": self.monitor.age(), "metrics": data}
        self._write((row, *rows))

    def sample(self):
        self._append("sample", self._current())

    def clear(self):
        self._current()
        self._write(())

    def disable(self):
        from bounty_hunter.core.desktop_history import history_path
        self._current()
        history_path().unlink()
        self.lock.close()

    def finish(self):
        if self.active:
            try:
                if not self._cleared:
                    self._append("closed", self._current())
            except (ImportError, AttributeError, OSError, ValueError, RuntimeError):
                pass  # An optional history write must never prevent shutdown.
            finally:
                self.lock.close()
