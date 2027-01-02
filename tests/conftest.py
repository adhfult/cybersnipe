"""Shared pytest fixtures and safety cleanup for the test suite."""

from __future__ import annotations

import gc
import sys
from pathlib import Path

import pytest


def _uses_tkinter_source(path: Path) -> bool:
    try:
        source = path.read_text(encoding="utf-8")
    except OSError:
        return False
    return "tkinter" in source or "tk.Tk" in source or "_load_tk(" in source


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    """Tag Tk-using test modules so their Tk cycles are collected on the main thread."""
    cache: dict[Path, bool] = {}
    for item in items:
        path = Path(str(item.path))
        needs_gc = cache.get(path)
        if needs_gc is None:
            needs_gc = cache[path] = _uses_tkinter_source(path)
        item._needs_tk_gc = needs_gc


@pytest.fixture(autouse=True)
def _collect_tk_garbage_after_test(request: pytest.FixtureRequest) -> None:
    """Collect Tk object cycles on the main thread after Tk-using tests.

    Tkinter finalizers call into Tcl and are only safe on the thread that
    created the interpreter. Unreachable Tk widgets, images, and variables
    otherwise may be finalized by cyclic GC while an unrelated background
    thread is allocating objects (for example a loopback HTTP test server),
    which raises unraisable exceptions or deadlocks. Collecting here runs after
    the test and its cleanups on the main thread, so Tk objects created by
    earlier tests are released before the next test starts background work.
    """
    yield
    if getattr(request.node, "_needs_tk_gc", False) and "tkinter" in sys.modules:
        gc.collect()
