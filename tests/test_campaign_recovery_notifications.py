"""Regression tests for stale campaign recovery, stop persistence and lifecycle alerts."""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import threading

from bounty_hunter import campaign, cli
from bounty_hunter.core.models import TaskStatus
from bounty_hunter.core.notifications import NotificationDispatcher, NotificationOutbox
from bounty_hunter.core.store import Store

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "platforms"
PINS_BLOCK = (
    '  # Optional operator-pinned refs: map source asset URL to exact tag/commit\n'
    '  # pinned_refs:\n'
    '  #   https://github.com/org/repo: v1.2.3\n'
)
PINS_CONFIG = (
    '  pinned_refs:\n'
    '    "https://github.com/ml-org/inference": "v1.4.2"\n'
    '    "https://github.com/eubank/psd2-gateway": "v1.4.2"\n'
)


def _setup_workspace(tmp_path: Path, *, pins: bool = False) -> Path:
    ws = tmp_path / "workspace"
    with contextlib.redirect_stdout(io.StringIO()):
        rc = cli.main(["setup", "--workspace", str(ws), "--json"])
    assert rc == 0
    if pins:
        path = ws / "config" / "pipeline.yaml"
        text = path.read_text(encoding="utf-8")
        assert PINS_BLOCK in text
        path.write_text(text.replace(PINS_BLOCK, PINS_CONFIG), encoding="utf-8")
    return ws


def _dead_pid() -> int:
    for pid in range(4_000_000, 4_000_200):
        if not campaign._pid_alive(pid):
            return pid
    raise AssertionError("could not find an unused PID")


def _registry():
    return cli._build_registry(fixtures_dir=FIXTURES)


async def _done_runner(_task):
    return TaskStatus.DONE


def _clear_webhook_env(monkeypatch) -> None:
    monkeypatch.delenv("BOUNTY_ALERT_WEBHOOK_URL", raising=False)
    monkeypatch.delenv("BOUNTY_ALERT_WEBHOOK_TOKEN", raising=False)


def test_dead_campaign_pid_is_reconciled_read_only_then_persisted(tmp_path: Path) -> None:
    ws = _setup_workspace(tmp_path)
    dead = _dead_pid()
    campaign._write_campaign_state(
        ws,
        {
            "running": True,
            "pid": dead,
            "cycle": 9,
            "active_cycle": 10,
            "active_phase": "drain",
            "active_started_at": "2026-01-01T00:00:00+00:00",
        },
    )
    before = campaign.campaign_state_path(ws).read_text(encoding="utf-8")

    loaded = campaign.load_campaign_state(ws)
    assert loaded["running"] is False
    assert loaded["stale_running"] is True
    assert loaded["active_cycle"] is None
    assert loaded["active_phase"] is None
    assert loaded["active_started_at"] is None

    status = campaign.campaign_status(ws)
    assert status["campaign"]["running"] is False
    assert status["campaign"]["stale_running"] is True
    assert status["campaign"]["active_phase"] is None
    assert campaign.campaign_state_path(ws).read_text(encoding="utf-8") == before

    persisted = campaign.reconcile_campaign_state(ws)
    assert persisted["running"] is False
    on_disk = json.loads(campaign.campaign_state_path(ws).read_text(encoding="utf-8"))
    assert on_disk["running"] is False
    assert on_disk["active_cycle"] is None
    assert on_disk["active_phase"] is None
    log_text = campaign.campaign_log_path(ws).read_text(encoding="utf-8")
    assert "cleared stale campaign running state" in log_text


def test_live_campaign_pid_stays_running(tmp_path: Path) -> None:
    ws = _setup_workspace(tmp_path)
    campaign._write_campaign_state(
        ws, {"running": True, "pid": os.getpid(), "cycle": 2}
    )
    assert campaign.load_campaign_state(ws)["running"] is True
    assert campaign.campaign_status(ws)["campaign"]["running"] is True


def test_desktop_stop_and_thread_exit_keep_dispatch_enabled(tmp_path: Path) -> None:
    ws = _setup_workspace(tmp_path)
    assert campaign.set_dispatch(ws, True)["ok"] is True
    campaign._write_campaign_state(
        ws, {"running": True, "pid": _dead_pid(), "cycle": 3}
    )

    from standalone.native.desktop import Desktop

    app = Desktop.__new__(Desktop)
    app.workspace = ws
    app._campaign_workspace = ws
    app.stop_event = None
    app._stop_requested = False
    app.campaign_thread = None
    app._worker_error = None
    app._cycle_thread = None
    app._cycle_workspace = None
    app._cycle_error = None
    app.status = {}
    app._note_text = ""
    app._set_note = lambda text: setattr(app, "_note_text", text)
    app._fetch_status = lambda: app.status
    app.draw = lambda: None

    app._stop_campaign()

    assert campaign.load_campaign_state(ws)["running"] is False
    assert campaign.campaign_stop_path(ws).is_file()
    status = campaign.campaign_status(ws)
    assert status["dispatch_gate"] == "Enabled"
    assert status["dispatch_marker"] == "Enabled"
    assert (ws / "state" / "scout_dispatch.enabled").read_text(encoding="utf-8").strip() == "enabled"

    class _DeadThread:
        def is_alive(self) -> bool:
            return False

    app.campaign_thread = _DeadThread()
    app._campaign_workspace = ws
    app._worker_error = "Campaign stopped with an error: boom"
    app._sync_threads()
    assert app.campaign_thread is None
    status = campaign.campaign_status(ws)
    assert status["dispatch_gate"] == "Enabled"
    assert status["dispatch_marker"] == "Enabled"
    assert (ws / "state" / "scout_dispatch.enabled").is_file()


def test_desktop_thread_exit_clears_same_process_stale_running_state(tmp_path: Path) -> None:
    ws = _setup_workspace(tmp_path)
    assert campaign.set_dispatch(ws, True)["ok"] is True
    campaign._write_campaign_state(
        ws, {"running": True, "pid": os.getpid(), "cycle": 5}
    )

    from standalone.native.desktop import Desktop

    app = Desktop.__new__(Desktop)
    app.workspace = ws
    app._campaign_workspace = ws
    app.stop_event = None
    app._stop_requested = False
    app._worker_error = None
    app._cycle_thread = None
    app._cycle_workspace = None
    app._cycle_error = None
    app._note_text = ""
    app._set_note = lambda text: setattr(app, "_note_text", text)

    class _DeadThread:
        def is_alive(self) -> bool:
            return False

    app.campaign_thread = _DeadThread()
    app._sync_threads()

    assert app.campaign_thread is None
    assert campaign.load_campaign_state(ws)["running"] is False
    assert campaign.load_campaign_state(ws)["stale_running"] is True
    status = campaign.campaign_status(ws)
    assert status["campaign"]["running"] is False
    assert status["dispatch_gate"] == "Enabled"
    assert status["dispatch_marker"] == "Enabled"
    assert (ws / "state" / "scout_dispatch.enabled").is_file()


def test_desktop_campaign_running_ignores_dead_pid_status(tmp_path: Path) -> None:
    ws = _setup_workspace(tmp_path)
    campaign._write_campaign_state(
        ws, {"running": True, "pid": _dead_pid(), "cycle": 4}
    )
    from standalone.native.desktop import Desktop

    app = Desktop.__new__(Desktop)
    app.campaign_thread = None
    app.status = campaign.campaign_status(ws)
    assert app._campaign_running() is False


def test_run_cycle_emits_completed_failed_and_stopped_notifications(
    tmp_path: Path, monkeypatch
) -> None:
    _clear_webhook_env(monkeypatch)
    ws = _setup_workspace(tmp_path, pins=True)
    assert campaign.set_dispatch(ws, True)["ok"] is True

    completed = campaign.run_cycle(
        ws,
        fixtures_dir=FIXTURES,
        registry=_registry(),
        task_runner=_done_runner,
        max_leads=1,
    )
    assert completed["status"] == "completed"

    def _boom(*_args, **_kwargs):
        raise RuntimeError("synthetic discovery failure")

    monkeypatch.setattr(campaign, "_scope_recon_leads", _boom)
    failed = campaign.run_cycle(
        ws,
        fixtures_dir=FIXTURES,
        registry=_registry(),
        task_runner=_done_runner,
        max_leads=1,
    )
    assert failed["status"] == "failed"

    stop_event = threading.Event()
    stop_event.set()
    stopped = campaign.run_cycle(
        ws,
        fixtures_dir=FIXTURES,
        registry=_registry(),
        task_runner=_done_runner,
        max_leads=1,
        stop_event=stop_event,
    )
    assert stopped["status"] == "stopped"

    store = Store(ws / "state" / "pipeline.db")
    try:
        events = store.list_notifications()
        kinds = [event.kind for event in events]
        assert "campaign_completed" in kinds
        assert "campaign_failed" in kinds
        assert "campaign_stopped" in kinds
        for event in events:
            if event.kind.startswith("campaign_"):
                assert event.status == "acked"
    finally:
        store.close()

    records = [
        json.loads(line)
        for line in (ws / "state" / "alerts.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    public = {record.get("kind"): record for record in records if record.get("kind")}
    assert "completed" in public["campaign_completed"]["summary"]
    assert "failed" in public["campaign_failed"]["summary"]
    assert "stopped" in public["campaign_stopped"]["summary"]
    assert "synthetic discovery failure" not in json.dumps(records)


def test_run_campaign_once_blocked_and_continuous_stop_notifications(
    tmp_path: Path, monkeypatch
) -> None:
    _clear_webhook_env(monkeypatch)
    ws = _setup_workspace(tmp_path, pins=True)

    blocked = campaign.run_campaign(
        ws,
        once=True,
        fixtures_dir=FIXTURES,
        registry=_registry(),
        task_runner=_done_runner,
        max_leads=1,
    )
    assert blocked["status"] == "blocked"

    assert campaign.set_dispatch(ws, True)["ok"] is True
    stop_event = threading.Event()

    def _stop_after_cycle(_report):
        stop_event.set()

    result = campaign.run_campaign(
        ws,
        fixtures_dir=FIXTURES,
        registry=_registry(),
        task_runner=_done_runner,
        interval=0.01,
        max_leads=1,
        stop_event=stop_event,
        on_cycle=_stop_after_cycle,
    )
    assert result["status"] == "stopped"

    store = Store(ws / "state" / "pipeline.db")
    try:
        kinds = [event.kind for event in store.list_notifications()]
        assert "campaign_blocked" in kinds
        assert "campaign_stopped" in kinds
    finally:
        store.close()


def test_allowlisted_campaign_receipt_excludes_private_error_payload(tmp_path: Path) -> None:
    store = Store(tmp_path / "pipeline.db")
    try:
        outbox = NotificationOutbox(store)
        outbox.enqueue(
            "campaign_failed",
            "campaign_failed:test",
            {
                "status": "failed",
                "cycle": 7,
                "error": "private-canary-error",
                "programs_synced": 4,
            },
        )
        log = tmp_path / "alerts.jsonl"
        sent: list[dict] = []
        dispatcher = NotificationDispatcher(
            outbox,
            alerts_log=log,
            webhook_url="https://example.invalid/hook",
            webhook_sender=lambda _url, record: sent.append(record) is None,
        )
        assert dispatcher.flush().delivered == 1
        text = log.read_text(encoding="utf-8") + json.dumps(sent)
        assert "private-canary-error" not in text
        record = json.loads(log.read_text(encoding="utf-8").splitlines()[0])
        assert record["kind"] == "campaign_failed"
        assert "cycle 7 failed" in record["summary"]
        assert "programs=4" in record["summary"]
    finally:
        store.close()
