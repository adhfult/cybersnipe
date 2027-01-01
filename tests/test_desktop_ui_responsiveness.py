"""Responsiveness regressions for desktop auto-refresh and in-place updates."""

from importlib.util import find_spec
import json
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

ROOT = Path(__file__).resolve().parents[1]


def test_read_status_skips_redundant_example_routing_check(tmp_path, monkeypatch):
    from standalone.native.desktop import Desktop

    calls = []
    module = SimpleNamespace(
        workspace_status=lambda _: {
            "providers": [{"name": "deepseek"}],
            "ready": False,
            "sample_routing": True,
        },
        uses_example_routing=lambda workspace: calls.append(workspace) or False,
    )
    monkeypatch.setitem(sys.modules, "workspace_ui", module)
    status = Desktop._read_status(tmp_path)
    assert status["sample_routing"] is True
    assert calls == []

    module.workspace_status = lambda _: {"providers": [{"name": "deepseek"}], "ready": False}
    status = Desktop._read_status(tmp_path)
    assert status["sample_routing"] is False
    assert calls == [tmp_path]


def test_auto_refresh_backs_off_hidden_modal_and_slow_reads(monkeypatch):
    from standalone.native.desktop import Desktop

    app = Desktop.__new__(Desktop)
    state = {"viewable": True, "grab": None}
    app.root = SimpleNamespace(
        winfo_exists=lambda: True,
        winfo_viewable=lambda: state["viewable"],
        grab_current=lambda: state["grab"],
    )
    app.mode = "live"
    app.destroyed = False
    app.page_name = "autonomy"
    app._drawn_page = "autonomy"
    app._auto_refresh_id = None
    app._poll_id = None
    app._sync_threads = lambda: None
    app._schedule_refresh = lambda: None
    app._request_snapshot = Mock()

    state["viewable"] = False
    app._auto_refresh()
    app._request_snapshot.assert_not_called()
    assert app._next_refresh_delay == 3000

    state["viewable"] = True
    state["grab"] = object()
    app._auto_refresh()
    app._request_snapshot.assert_not_called()
    assert app._next_refresh_delay == 3000
    state["grab"] = None

    app.page_name = "setup"
    app._auto_refresh()
    app._request_snapshot.assert_not_called()
    assert app._next_refresh_delay == 2500
    app.page_name = "autonomy"

    app._poll_id = 42
    app._snapshot_started_at = time.monotonic() - 2.5
    app._auto_refresh()
    app._request_snapshot.assert_not_called()
    assert app._next_refresh_delay >= 2000

    app._poll_id = None
    app._last_snapshot_duration = 2.0
    app._auto_refresh()
    app._request_snapshot.assert_called_once()
    assert app._next_refresh_delay == 4000

    app._request_snapshot.reset_mock()
    app._last_snapshot_duration = 0.05
    app._auto_refresh()
    app._request_snapshot.assert_called_once()
    assert app._next_refresh_delay == 1500


def test_snapshot_collect_backs_off_and_updates_in_place_without_redraw(tmp_path, monkeypatch):
    from standalone.native.desktop import Desktop

    callbacks = []
    delays = []

    def after(delay, callback):
        delays.append(delay)
        callbacks.append(callback)
        return len(delays)

    app = Desktop.__new__(Desktop)
    app.root = SimpleNamespace(after=after, grab_current=lambda: None)
    app.scroll = SimpleNamespace(job=None)
    app.workspace, app.page_name = tmp_path, "autonomy"
    app.mode, app.destroyed = "live", False
    app._poll_id, app._revision, app._snapshot_requested = None, 0, False
    app._last_status_sig = None
    app.status = {
        "workspace": str(tmp_path),
        "campaign": {"running": True, "active_phase": "syncing"},
        "log_tail": ["first"],
    }
    app._update_autonomy_in_place = Mock(return_value=True)
    app.draw = Mock()
    started, release, done = threading.Event(), threading.Event(), threading.Event()
    workers = []

    def delayed(workspace):
        workers.append(threading.get_ident())
        started.set()
        release.wait(3)
        done.set()
        return {
            "workspace": str(workspace),
            "campaign": {"running": True, "active_phase": "discovering"},
            "log_tail": ["first", "second"],
        }

    monkeypatch.setattr(Desktop, "_read_status", staticmethod(delayed))
    app._request_snapshot()
    assert started.wait(2)
    try:
        app._request_snapshot()
        assert len(workers) == 1 and workers[0] != threading.get_ident()
        assert len(callbacks) == 1
        callbacks.pop(0)()
        callbacks.pop(0)()
        assert delays[1:3] == [32, 64]
        assert len(workers) == 1
    finally:
        release.set()
    assert done.wait(2)
    deadline = time.monotonic() + 3
    while callbacks and time.monotonic() < deadline:
        callbacks.pop(0)()
        time.sleep(0.002)
    assert app._poll_id is None
    assert app.status["campaign"]["active_phase"] == "discovering"
    app._update_autonomy_in_place.assert_called_once()
    app.draw.assert_not_called()

    # When in-place update is not possible (for example after readiness changes),
    # the snapshot path falls back to a full draw.
    app.status = {"workspace": str(tmp_path), "ready": False}
    app._last_status_sig = "different"
    app._update_autonomy_in_place = Mock(return_value=False)
    monkeypatch.setattr(
        Desktop,
        "_read_status",
        staticmethod(lambda workspace: {
            "workspace": str(workspace),
            "ready": False,
            "error": "blocked",
        }),
    )
    callbacks.clear()
    app._request_snapshot()
    deadline = time.monotonic() + 3
    while callbacks and time.monotonic() < deadline:
        callbacks.pop(0)()
        time.sleep(0.002)
    app.draw.assert_called_once()


def _visibility_status(workspace):
    return {
        "workspace": str(workspace),
        "initialized": True,
        "ready": True,
        "healthy": True,
        "config": {"failures": 0, "warnings": 0},
        "diagnostics": [],
        "providers": [
            {
                "name": "deepseek",
                "local": False,
                "configured": True,
                "referenced": True,
                "api_key_env": "DEEPSEEK_API_KEY",
            }
        ],
        "roles": {"scout": {"provider": "deepseek", "model": "deepseek-chat"}},
        "missing_env": [],
        "controls": {
            "dispatch": "Enabled", "scheduled": "Paused", "testing": "Disabled",
            "dispatch_enabled": True, "cron_paused": True, "allow_active_testing_default": False,
        },
        "dispatch_gate": "Enabled",
        "dispatch_marker": "Present",
        "tasks_by_status": {"queued": 1, "running": 1, "done": 4, "blocked": 1, "failed": 1},
        "tasks_total": 8,
        "cases_total": 3,
        "leads_total": 5,
        "programs_total": 11,
        "programs_cash_paying": 4,
        "daily_spend_usd": 1.25,
        "recent_tasks": [
            {"role": "scout", "status": "failed", "case_id": "case-123", "last_error": "timeout"}
        ],
        "findings": [],
        "campaign": {
            "running": True,
            "cycle": 6,
            "active_cycle": 7,
            "active_phase": "syncing",
            "active_started_at": "2026-01-01T00:00:00+00:00",
            "updated_at": "2026-01-01T00:00:01+00:00",
            "stop_requested": False,
            "last_cycle": {
                "cycle": 6,
                "programs_synced": 12,
                "diffs_detected": 3,
                "leads_generated": 4,
                "leads_qualified": 2,
                "leads_enqueued": 1,
                "leads_skipped": 3,
                "errors": ["sync warning"],
                "rejected": [{"program_key": "acme", "reason": "scope cooldown active"}],
            },
        },
        "log_tail": ["line one"],
    }


def _collect_texts(widget, tk):
    texts = []
    if isinstance(widget, tk.Label):
        texts.append(str(widget.cget("text")))
    elif isinstance(widget, tk.Text):
        texts.append(widget.get("1.0", "end-1c"))
    for child in widget.winfo_children():
        texts.extend(_collect_texts(child, tk))
    return texts


@pytest.mark.skipif(find_spec("tkinter") is None, reason="host has no Tk module")
def test_autonomy_in_place_update_keeps_widgets_scroll_and_skips_unchanged_work(
    tmp_path, monkeypatch
):
    import tkinter as tk

    try:
        root = tk.Tk()
    except tk.TclError as exc:
        pytest.skip(f"Tk display unavailable: {exc}")

    monkeypatch.syspath_prepend(str(ROOT / "standalone/native"))
    import desktop
    from standalone.native import workspace_ui

    monkeypatch.setitem(sys.modules, "workspace_ui", workspace_ui)
    workspace = tmp_path / "workspace"
    initial = _visibility_status(workspace)
    current = {"status": initial}
    monkeypatch.setattr(workspace_ui, "workspace_status", lambda _: current["status"])
    monkeypatch.setattr(workspace_ui, "workspace_initialized", lambda _: True)
    monkeypatch.setattr(desktop.Desktop, "_schedule_refresh", lambda self: None)
    monkeypatch.setattr(desktop.Desktop, "_queue_snapshot", lambda self, delay=50: None)
    monkeypatch.setenv("CYBERSNIPE_REDUCED_MOTION", "1")
    errors = []
    root.report_callback_exception = lambda *args: errors.append(args)

    try:
        app = desktop.Desktop(root, workspace, mode="live")
        app.status = initial
        app.draw()
        root.update()
        root.update_idletasks()
        root.geometry("1000x620")
        root.update()
        app.draw()
        root.update()
        root.update_idletasks()

        widgets = app._autonomy_widgets
        canvas = app.scroll.canvas
        banner = widgets["banner"]
        progress_body = widgets["progress_body"]
        log_widget = widgets["log"]
        tasks_text = widgets["tasks_text"]
        cycle_metric = widgets["metrics"]["Cycle"]
        assert all(
            widget.winfo_exists()
            for widget in (banner, progress_body, log_widget, tasks_text, cycle_metric)
        )
        canvas.configure(scrollregion=(0, 0, 900, 4000))
        canvas.yview_moveto(0.45)
        root.update_idletasks()
        top_before = canvas.canvasy(0)
        assert top_before > 0

        updated = json.loads(json.dumps(initial))
        updated["campaign"]["active_phase"] = "discovering"
        updated["campaign"]["updated_at"] = "2026-01-01T00:00:02+00:00"
        updated["campaign"]["last_cycle"]["leads_enqueued"] = 2
        updated["campaign"]["last_cycle"]["errors"] = ["sync warning", "second warning"]
        updated["campaign"]["last_cycle"]["rejected"].append(
            {"program_key": "beta", "reason": "scope expired"}
        )
        updated["tasks_by_status"]["failed"] = 2
        updated["tasks_by_status"]["blocked"] = 0
        updated["tasks_total"] = 9
        updated["programs_total"] = 13
        updated["log_tail"] = ["line one", "line two"]
        updated["recent_tasks"][0]["last_error"] = "different timeout"
        updated["findings"] = [{"severity": "high", "title": "New finding", "case_id": "case-9"}]
        current["status"] = updated

        original_draw = app.draw
        app.draw = Mock(side_effect=original_draw)
        app._request_snapshot()
        deadline = time.monotonic() + 4
        while app._poll_id is not None and time.monotonic() < deadline:
            root.update()
            time.sleep(0.005)
        root.update_idletasks()

        assert app.draw.call_count == 0
        assert app.scroll.canvas is canvas
        assert widgets["banner"] is banner and banner.winfo_exists()
        assert widgets["progress_body"] is progress_body and progress_body.winfo_exists()
        assert widgets["log"] is log_widget and log_widget.winfo_exists()
        assert widgets["tasks_text"] is tasks_text and tasks_text.winfo_exists()
        assert widgets["metrics"]["Cycle"] is cycle_metric
        rendered = "\n".join(_collect_texts(root, tk))
        assert "Discovering leads" in rendered
        assert "second warning" in rendered
        assert "beta: scope expired" in rendered
        assert "2 failed" in rendered
        assert "different timeout" in rendered
        assert "line two" in rendered
        assert "New finding" in rendered
        assert str(cycle_metric.cget("text")) == "7"
        assert str(widgets["tasks_total"].cget("text")) == "9 total"
        assert abs(canvas.canvasy(0) - top_before) < 2

        # A repeat refresh with identical content skips even the text replacement.
        log_widget.configure(state="normal")
        log_widget.delete("1.0", "end")
        log_widget.insert("1.0", "sentinel")
        log_widget.configure(state="disabled")
        assert app._update_autonomy_in_place() is True
        assert log_widget.get("1.0", "end-1c") == "sentinel"

        # Readiness changes must not be forced through the in-place fast path.
        structural = json.loads(json.dumps(updated))
        structural["ready"] = False
        structural["providers"] = []
        app.status = structural
        assert app._update_autonomy_in_place() is False

        # Navigation also invalidates the in-place target.
        app.status = json.loads(json.dumps(updated))
        app.page_name = "health"
        assert app._update_autonomy_in_place() is False
        assert not errors
    finally:
        root.destroy()
