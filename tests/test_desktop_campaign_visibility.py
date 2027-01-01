"""Visibility tests for desktop campaign progress, phases and task failures."""

from importlib.util import find_spec
import json
import sys
from pathlib import Path

import pytest

from standalone.native import autonomy_view


FAKE_KEY = "fake-routerplus-key"
ROOT = Path(__file__).resolve().parents[1]


def test_active_phase_labels_known_and_humanized_fallback():
    assert autonomy_view.phase_label("syncing") == "Syncing programs"
    assert autonomy_view.phase_label("scope_sync") == "Syncing programs"
    assert autonomy_view.phase_label("qualify_enqueue") == "Qualifying and enqueuing leads"
    assert autonomy_view.phase_label("discovering") == "Discovering leads"
    assert autonomy_view.phase_label("qualifying") == "Qualifying leads"
    assert autonomy_view.phase_label("draining") == "Draining tasks"
    assert autonomy_view.phase_label("finalizing") == "Finalizing cycle"
    assert autonomy_view.phase_label("custom_stage") == "Custom stage"
    assert autonomy_view.phase_label("network-verify") == "Network verify"
    assert autonomy_view.phase_label("") == ""
    assert autonomy_view.phase_label(None) == ""
    assert autonomy_view.phase_label(True) == ""
    long_value = "x" * 200
    assert len(autonomy_view.phase_label(long_value, limit=20)) == 20
    assert autonomy_view.phase_label(long_value, limit=20).endswith("…")

    status = {"campaign": {"active_cycle": 7, "active_phase": "syncing"}}
    assert autonomy_view.active_phase(status) == "Syncing programs"
    assert autonomy_view.active_cycle(status) == 7
    assert autonomy_view.active_phase({"active_phase": "draining"}) == "Draining tasks"
    assert autonomy_view.active_phase({}) == ""
    assert autonomy_view.active_cycle({}) is None


def test_last_cycle_counts_and_summary_accept_partial_and_nested_payloads():
    assert autonomy_view.last_cycle({}) == {}
    assert autonomy_view.last_cycle_counts({}) == {
        "programs_synced": 0,
        "diffs_detected": 0,
        "leads_generated": 0,
        "leads_qualified": 0,
        "leads_enqueued": 0,
        "leads_skipped": 0,
        "errors": 0,
        "rejected": 0,
    }
    assert autonomy_view.last_cycle_summary({}) == ""

    partial = {
        "campaign": {
            "last_cycle": {
                "cycle": 4,
                "programs_synced": "9",
                "diffs_detected": None,
                "leads_generated": "garbage",
                "leads_qualified": 2,
                "leads_enqueued": 1,
                "leads_skipped": 3,
                "errors": ["first", "second"],
                "rejected": [{"reason": "cooldown"}],
            }
        }
    }
    counts = autonomy_view.last_cycle_counts(partial)
    assert counts["programs_synced"] == 9
    assert counts["diffs_detected"] == 0
    assert counts["leads_generated"] == 0
    assert counts["leads_qualified"] == 2
    assert counts["leads_enqueued"] == 1
    assert counts["leads_skipped"] == 3
    assert counts["errors"] == 2
    assert counts["rejected"] == 1
    summary = autonomy_view.last_cycle_summary(partial)
    assert summary.startswith("Cycle 4:")
    assert "9 programs synced" in summary
    assert "0 diffs" in summary
    assert "leads 0 generated / 2 qualified / 1 enqueued / 3 skipped" in summary
    assert "2 errors" in summary and "1 rejected" in summary

    top_level = {
        "last_cycle": {
            "cycle": 2,
            "programs_synced": 3,
            "errors": "single error",
            "rejected": [{"program_key": "acme", "reason": "scope expired"}],
        }
    }
    assert autonomy_view.last_cycle_counts(top_level)["errors"] == 1
    assert autonomy_view.last_cycle_counts(top_level)["rejected"] == 1
    long_summary = autonomy_view.last_cycle_summary(partial, limit=40)
    assert len(long_summary) == 40 and long_summary.endswith("…")


def test_rejected_reasons_and_cycle_errors_are_bounded_and_safe():
    status = {
        "campaign": {
            "last_cycle": {
                "leads_skipped": 4,
                "rejected": [
                    {"program_key": "acme", "reason": "scope cooldown active"},
                    {"program_key": "acme", "reason": "scope cooldown active"},
                    "plain rejection",
                ],
                "errors": ["first " + "x" * 300, "second"],
            }
        }
    }
    reasons = autonomy_view.rejected_reasons(status, limit=5, reason_limit=80)
    assert reasons[0] == "acme: scope cooldown active"
    assert reasons[1] == "plain rejection"
    assert len(reasons) == 3
    assert "more lead(s) skipped" in reasons[2]
    assert all(len(item) <= 80 for item in reasons)
    assert autonomy_view.rejected_reasons(status, limit=1) == ["acme: scope cooldown active"]
    assert autonomy_view.rejected_reasons(status, limit=0) == []
    assert autonomy_view.rejected_reasons({}, limit=4) == []

    errors = autonomy_view.cycle_errors(status, limit=2, error_limit=30)
    assert len(errors) == 2
    assert all(len(item) <= 30 for item in errors)
    assert errors[0].startswith("first ")
    assert autonomy_view.cycle_errors({}) == []


def test_task_counts_include_failed_and_task_errors_use_last_error():
    status = {
        "tasks_by_status": {"queued": 1, "running": 2, "done": 3, "blocked": 1, "failed": 4},
    }
    counts = autonomy_view.task_counts(status)
    assert counts == {"queued": 1, "running": 2, "done": 3, "blocked": 1, "failed": 4}
    assert autonomy_view.failed_task_count(status) == 4
    summary = autonomy_view.task_summary(status)
    assert "4 failed" in summary and "1 blocked" in summary
    assert autonomy_view.task_counts({"tasks_by_status": {"failed": "bad"}})["failed"] == 0
    assert autonomy_view.task_counts({})["failed"] == 0
    # Campaign-nested and last-cycle fallbacks are consumed defensively.
    assert autonomy_view.task_counts({"campaign": {"tasks_by_status": {"failed": 2}}})["failed"] == 2
    assert autonomy_view.task_counts(
        {"last_cycle": {"remaining": {"tasks_by_status": {"failed": 3}}}}
    )["failed"] == 3

    row = autonomy_view.task_row(
        {"role": "scout", "status": "failed", "case_id": "case-1", "last_error": "line1\nline2"}
    )
    assert row["error"] == "line1 line2"
    assert autonomy_view.task_row({"reason": "blocked by scope"})["error"] == "blocked by scope"
    assert autonomy_view.task_row({})["status"] == "unknown"


def test_blocked_and_no_progress_reasons_explain_scout_and_empty_cycles():
    assert autonomy_view.no_progress_reasons({}) == [
        "Workspace status is unavailable. Refresh or reopen the workspace."
    ]

    blocked_status = {
        "ready": False,
        "config": {"failures": 0, "warnings": 0},
        "providers": [],
        "roles": {},
        "initialized": True,
        "dispatch_gate": "Blocked",
        "dispatch_marker": "Absent",
        "campaign": {"running": False, "last_error": "dispatch is Blocked"},
        "tasks_by_status": {"failed": 2, "blocked": 1},
    }
    reasons = autonomy_view.blocked_reasons(blocked_status)
    joined = "\n".join(reasons)
    assert "Add at least one model provider" in joined
    assert "Scout dispatch is blocked" in joined
    assert "dispatch is Blocked" in joined
    assert "2 task(s) failed" in joined
    assert "1 task(s) are blocked" in joined

    no_leads = {
        "ready": True,
        "campaign": {
            "running": False,
            "last_cycle": {
                "cycle": 3,
                "programs_synced": 5,
                "diffs_detected": 0,
                "leads_generated": 0,
                "leads_qualified": 0,
                "leads_enqueued": 0,
                "leads_skipped": 0,
                "errors": [],
                "rejected": [],
            },
        },
    }
    notes = autonomy_view.no_progress_reasons(no_leads, ready=True)
    assert any("found no new leads" in note for note in notes)

    rejected_only = {
        "ready": True,
        "campaign": {
            "running": False,
            "last_cycle": {
                "leads_generated": 2,
                "leads_qualified": 0,
                "leads_enqueued": 0,
                "leads_skipped": 2,
                "rejected": [{"program_key": "acme", "reason": "cooldown"}],
            },
        },
    }
    notes = autonomy_view.no_progress_reasons(rejected_only, ready=True)
    assert any("none qualified" in note for note in notes)

    idle_ready = {"ready": True, "campaign": {"running": False}}
    notes = autonomy_view.no_progress_reasons(idle_ready, ready=True)
    assert any("No campaign cycle has run yet" in note for note in notes)
    assert len(autonomy_view.no_progress_reasons(blocked_status, limit=2)) == 2
    assert autonomy_view.no_progress_reasons(blocked_status, limit=0) == []


def test_readiness_ready_has_no_blockers_and_unavailable_status_is_specific():
    valid = {
        "initialized": True,
        "ready": True,
        "config": {"failures": 0, "warnings": 0},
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
    }
    result = autonomy_view.readiness(valid)
    assert result == {"ready": True, "blockers": [], "notes": []}

    unavailable = {
        **valid,
        "ready": False,
        "fallback": True,
        "error": "campaign status unavailable",
    }
    result = autonomy_view.readiness(unavailable)
    assert result["ready"] is False
    assert result["blockers"] == [
        "Live campaign status is unavailable: campaign status unavailable. Refresh the workspace status."
    ]
    assert not any("Resolve setup diagnostics" in line for line in result["blockers"] + result["notes"])


def test_status_signature_tracks_phase_last_cycle_and_task_reasons_but_health_ignores_them():
    from standalone.native.desktop import Desktop

    app = Desktop.__new__(Desktop)
    app.page_name = "autonomy"
    base_status = {
        "diagnostics": [{"message": "one"}],
        "campaign": {
            "running": True,
            "cycle": 4,
            "active_cycle": 5,
            "active_phase": "syncing",
            "active_started_at": "2026-01-01T00:00:00+00:00",
            "updated_at": "2026-01-01T00:00:01+00:00",
            "stop_requested": False,
            "last_cycle": {
                "cycle": 4,
                "leads_enqueued": 0,
                "rejected": [{"program_key": "acme", "reason": "cooldown"}],
            },
        },
        "tasks_by_status": {"failed": 1},
        "recent_tasks": [{"role": "scout", "status": "failed", "last_error": "timeout"}],
    }
    app.status = base_status
    first = app._status_signature()
    assert first is not None

    app.status = json.loads(json.dumps(base_status))
    app.status["campaign"]["active_phase"] = "discovering"
    phase = app._status_signature()
    assert phase != first

    app.status = json.loads(json.dumps(base_status))
    app.status["campaign"]["last_cycle"]["rejected"][0]["reason"] = "scope expired"
    rejected = app._status_signature()
    assert rejected != first

    app.status = json.loads(json.dumps(base_status))
    app.status["recent_tasks"][0]["last_error"] = "different timeout"
    task_error = app._status_signature()
    assert task_error != first

    app.page_name = "health"
    app.status = json.loads(json.dumps(base_status))
    health_first = app._status_signature()
    app.status["campaign"]["active_phase"] = "draining"
    app.status["campaign"]["active_cycle"] = 6
    app.status["campaign"]["last_cycle"]["cycle"] = 5
    app.status["last_cycle"] = {"cycle": 5}
    app.status["recent_tasks"] = []
    app.status["tasks_by_status"] = {}
    assert app._status_signature() == health_first
    app.status["campaign"]["running"] = False
    assert app._status_signature() != health_first


@pytest.mark.skipif(find_spec("tkinter") is None, reason="host has no Tk module")
def test_autonomy_page_renders_phase_counts_rejections_and_failed_tasks(tmp_path, monkeypatch):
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
    status = {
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
        "tasks_by_status": {"queued": 1, "running": 1, "done": 4, "blocked": 1, "failed": 2},
        "tasks_total": 9,
        "cases_total": 3,
        "leads_total": 5,
        "programs_total": 11,
        "programs_cash_paying": 4,
        "daily_spend_usd": 1.25,
        "recent_tasks": [
            {
                "role": "scout",
                "status": "failed",
                "case_id": "case-123",
                "last_error": f"scout failed api_key={FAKE_KEY}",
            }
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
        "log_tail": ["activity line"],
    }
    monkeypatch.setattr(workspace_ui, "workspace_status", lambda _: status)
    monkeypatch.setattr(workspace_ui, "workspace_initialized", lambda _: True)
    monkeypatch.setattr(desktop.Desktop, "_schedule_refresh", lambda self: None)
    monkeypatch.setattr(desktop.Desktop, "_queue_snapshot", lambda self, delay=50: None)
    monkeypatch.setenv("CYBERSNIPE_REDUCED_MOTION", "1")
    errors = []
    root.report_callback_exception = lambda *args: errors.append(args)

    def collect(widget):
        texts = []
        if isinstance(widget, tk.Label):
            texts.append(str(widget.cget("text")))
        elif isinstance(widget, tk.Text):
            texts.append(widget.get("1.0", "end-1c"))
        for child in widget.winfo_children():
            texts.extend(collect(child))
        return texts

    try:
        app = desktop.Desktop(root, workspace, mode="live")
        app.status = status
        app.draw()
        root.update()
        rendered = "\n".join(collect(root))
        assert "Cycle 7" in rendered
        assert "Syncing programs" in rendered
        assert "12 programs synced" in rendered
        assert "4 generated / 2 qualified / 1 enqueued / 3 skipped" in rendered
        assert "acme: scope cooldown active" in rendered
        assert "sync warning" in rendered
        assert "2 failed" in rendered and "1 blocked" in rendered
        assert "scout" in rendered and "scout failed" in rendered
        assert FAKE_KEY not in rendered
        assert "<redacted>" in rendered
        assert not errors
    finally:
        root.destroy()
