"""Offline tests for cooperative campaign stop/cancellation."""

from __future__ import annotations

import asyncio
import contextlib
import io
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

from bounty_hunter import campaign, cli
from bounty_hunter.core.models import (
    CaseRecord,
    ProgramDetail,
    ProgramSummary,
    Role,
    TaskRecord,
    TaskStatus,
)
from bounty_hunter.core.orchestrator import Orchestrator
from bounty_hunter.core.state_machine import StateMachine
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


def _registry():
    return cli._build_registry(fixtures_dir=FIXTURES)


def _start_cycle_in_thread(ws: Path, stop_event: threading.Event, runner):
    result: dict = {}

    def _target() -> None:
        try:
            result["report"] = campaign.run_cycle(
                ws,
                fixtures_dir=FIXTURES,
                registry=_registry(),
                task_runner=runner,
                max_leads=1,
                stop_event=stop_event,
            )
        except BaseException as exc:  # pragma: no cover - surfaced in assertions
            result["exception"] = exc

    thread = threading.Thread(target=_target, daemon=True)
    thread.start()
    return thread, result


def _assert_stopped_report(ws: Path, report: dict) -> None:
    assert report["ok"] is True, report["errors"]
    assert report["status"] == "stopped"
    assert report["errors"] == []
    assert report["last_cycle"]["status"] == "stopped"
    state = campaign.load_campaign_state(ws)
    assert state["active_cycle"] is None
    assert state["active_phase"] is None
    assert state["active_started_at"] is None
    assert state["last_status"] == "stopped"
    assert state["last_cycle"]["status"] == "stopped"
    log_lines = campaign.campaign_log_path(ws).read_text(encoding="utf-8").splitlines()
    assert any("status=stopped" in line for line in log_lines), log_lines


def test_run_cycle_stop_event_cancels_slow_drain_promptly(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.delenv("BOUNTY_ALERT_WEBHOOK_URL", raising=False)
    monkeypatch.delenv("BOUNTY_ALERT_WEBHOOK_TOKEN", raising=False)
    ws = _setup_workspace(tmp_path, pins=True)
    assert campaign.set_dispatch(ws, True)["ok"] is True

    stop_event = threading.Event()
    runner_started = threading.Event()

    async def _slow_runner(task: TaskRecord) -> TaskStatus:
        runner_started.set()
        await asyncio.sleep(30)
        return TaskStatus.DONE

    thread, result = _start_cycle_in_thread(ws, stop_event, _slow_runner)
    try:
        assert runner_started.wait(10), "runner never started"
        started_at = time.monotonic()
        stop_event.set()
        thread.join(3)
        elapsed = time.monotonic() - started_at
        assert not thread.is_alive(), "run_cycle did not stop promptly"
        assert elapsed < 3.0, elapsed
    finally:
        stop_event.set()
        thread.join(3)

    assert "exception" not in result, result.get("exception")
    report = result["report"]
    _assert_stopped_report(ws, report)

    store = Store(ws / "state" / "pipeline.db")
    try:
        tasks = store.list_tasks()
        assert len(tasks) == 1
        task = tasks[0]
        assert task.status == TaskStatus.FAILED
        assert "cancelled: campaign stop requested" in (task.last_error or "")
    finally:
        store.close()


def test_run_cycle_stop_marker_cancels_slow_drain_promptly(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.delenv("BOUNTY_ALERT_WEBHOOK_URL", raising=False)
    monkeypatch.delenv("BOUNTY_ALERT_WEBHOOK_TOKEN", raising=False)
    ws = _setup_workspace(tmp_path, pins=True)
    assert campaign.set_dispatch(ws, True)["ok"] is True

    stop_event = threading.Event()
    runner_started = threading.Event()

    async def _slow_runner(task: TaskRecord) -> TaskStatus:
        runner_started.set()
        await asyncio.sleep(30)
        return TaskStatus.DONE

    thread, result = _start_cycle_in_thread(ws, stop_event, _slow_runner)
    try:
        assert runner_started.wait(10), "runner never started"
        started_at = time.monotonic()
        campaign.campaign_stop_path(ws).write_text("stop\n", encoding="utf-8")
        thread.join(3)
        elapsed = time.monotonic() - started_at
        assert not thread.is_alive(), "run_cycle did not honor stop marker promptly"
        assert elapsed < 3.0, elapsed
    finally:
        thread.join(3)

    assert "exception" not in result, result.get("exception")
    report = result["report"]
    _assert_stopped_report(ws, report)
    assert campaign.load_campaign_state(ws)["stop_requested"] is True

    store = Store(ws / "state" / "pipeline.db")
    try:
        task = store.list_tasks()[0]
        assert task.status == TaskStatus.FAILED
        assert "cancelled: campaign stop requested" in (task.last_error or "")
    finally:
        store.close()


def test_run_cycle_stop_during_sync_skips_remaining_adapters_and_handles(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.delenv("BOUNTY_ALERT_WEBHOOK_URL", raising=False)
    monkeypatch.delenv("BOUNTY_ALERT_WEBHOOK_TOKEN", raising=False)
    ws = _setup_workspace(tmp_path)
    assert campaign.set_dispatch(ws, True)["ok"] is True

    stop_event = threading.Event()
    detail = _registry().get_adapter("huntr").fetch_program_detail("ml-inference")

    class _FakeAdapter:
        def __init__(self, platform_id: str, handles: list[str], trigger_stop: bool = False):
            self.platform_id = platform_id
            self.handles = handles
            self.trigger_stop = trigger_stop
            self.synced = 0
            self.fetched: list[str] = []

        def sync_catalog(self, limit: int = 50):
            self.synced += 1
            return [SimpleNamespace(handle=handle) for handle in self.handles]

        def fetch_program_detail(self, handle: str, allow_mirror_fallback: bool = False):
            self.fetched.append(handle)
            if self.trigger_stop:
                stop_event.set()
            return detail

    first = _FakeAdapter("first", ["h1", "h2"], trigger_stop=True)
    second = _FakeAdapter("second", ["h3"])
    fake_registry = SimpleNamespace(
        enabled_adapters=lambda: {"first": first, "second": second}
    )

    started_at = time.monotonic()
    report = campaign.run_cycle(
        ws,
        fixtures_dir=FIXTURES,
        registry=fake_registry,
        task_runner=lambda _task: None,
        max_leads=1,
        stop_event=stop_event,
    )
    elapsed = time.monotonic() - started_at
    assert elapsed < 3.0, elapsed
    _assert_stopped_report(ws, report)
    assert first.fetched == ["h1"]
    assert second.synced == 0
    assert second.fetched == []
    assert report["programs_synced"] == 0


def test_run_campaign_stops_mid_drain_and_reports_stopped(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.delenv("BOUNTY_ALERT_WEBHOOK_URL", raising=False)
    monkeypatch.delenv("BOUNTY_ALERT_WEBHOOK_TOKEN", raising=False)
    ws = _setup_workspace(tmp_path, pins=True)
    assert campaign.set_dispatch(ws, True)["ok"] is True

    stop_event = threading.Event()
    runner_started = threading.Event()

    async def _slow_runner(task: TaskRecord) -> TaskStatus:
        runner_started.set()
        await asyncio.sleep(30)
        return TaskStatus.DONE

    result: dict = {}

    def _target() -> None:
        try:
            result["result"] = campaign.run_campaign(
                ws,
                fixtures_dir=FIXTURES,
                registry=_registry(),
                task_runner=_slow_runner,
                interval=0.01,
                max_leads=1,
                stop_event=stop_event,
            )
        except BaseException as exc:  # pragma: no cover - surfaced in assertions
            result["exception"] = exc

    thread = threading.Thread(target=_target, daemon=True)
    thread.start()
    try:
        assert runner_started.wait(10), "runner never started"
        started_at = time.monotonic()
        stop_event.set()
        thread.join(3)
        elapsed = time.monotonic() - started_at
        assert not thread.is_alive(), "run_campaign did not stop promptly"
        assert elapsed < 3.0, elapsed
    finally:
        stop_event.set()
        thread.join(3)

    assert "exception" not in result, result.get("exception")
    outcome = result["result"]
    assert outcome["ok"] is True
    assert outcome["status"] == "stopped"
    assert outcome["cycles"] == 1
    assert outcome["last_cycle"]["status"] == "stopped"
    state = campaign.load_campaign_state(ws)
    assert state["running"] is False
    assert state["active_cycle"] is None
    assert state["active_phase"] is None
    assert state["active_started_at"] is None
    assert state["stop_requested"] is True
    log_lines = campaign.campaign_log_path(ws).read_text(encoding="utf-8").splitlines()
    assert any("status=stopped" in line for line in log_lines), log_lines


def _seed_orchestrator_store(store: Store) -> StateMachine:
    store.upsert_program(
        ProgramDetail(
            summary=ProgramSummary(
                platform="hackerone",
                handle="acme",
                name="Acme",
                program_url="https://hackerone.com/acme",
                policy_url="https://hackerone.com/acme",
                submission_state="open",
                offers_bounties=True,
                resolved_report_count=50,
            ),
            policy_text="We pay USD $1000",
            policy_evidence="We pay USD $1000",
            cash_paying=True,
            cash_bounty_verified=True,
            allow_active_testing=False,
            verified_at=datetime.now(timezone.utc),
            scope_hash="sh-1",
        )
    )
    fsm = StateMachine(store)
    workspace = str(Path(store.db_path).parent / "cases")
    for task_id, priority in (("t-1", 10), ("t-2", 1)):
        case_id = f"case-{task_id}"
        store.upsert_case(
            CaseRecord(
                case_id=case_id,
                program_key="hackerone:acme",
                workspace_path=workspace,
                scope_hash="sh-1",
                status="active",
            )
        )
        fsm.create_task(
            task_id=task_id,
            case_id=case_id,
            role=Role.SCOUT,
            workspace_path=workspace,
            priority=priority,
        )
        fsm.transition(task_id, TaskStatus.QUEUED)
    return fsm


def test_orchestrator_run_until_empty_stop_check_cancels_active_and_keeps_queued(
    tmp_path: Path,
) -> None:
    store = Store(tmp_path / "pipeline.db")
    try:
        fsm = _seed_orchestrator_store(store)
        stop_flag = {"stop": False}
        dispatched: list[str] = []
        started = asyncio.Event()

        async def _slow_runner(task: TaskRecord) -> TaskStatus:
            dispatched.append(task.task_id)
            started.set()
            await asyncio.sleep(30)
            return TaskStatus.DONE

        async def _scenario() -> None:
            orch = Orchestrator(store, fsm, runner=_slow_runner, max_workers=1)

            async def _trigger_stop() -> None:
                await started.wait()
                stop_flag["stop"] = True

            trigger = asyncio.create_task(_trigger_stop())
            started_at = time.monotonic()
            await asyncio.wait_for(
                orch.run_until_empty(stop_check=lambda: stop_flag["stop"]),
                timeout=3,
            )
            elapsed = time.monotonic() - started_at
            await trigger
            assert elapsed < 1.5, elapsed

        asyncio.run(_scenario())
        assert dispatched == ["t-1"]
        first = store.get_task("t-1")
        assert first is not None
        assert first.status == TaskStatus.FAILED
        assert "cancelled: campaign stop requested" in (first.last_error or "")
        second = store.get_task("t-2")
        assert second is not None
        assert second.status == TaskStatus.QUEUED
    finally:
        store.close()


def test_orchestrator_run_until_empty_skips_start_when_already_stopped(
    tmp_path: Path,
) -> None:
    store = Store(tmp_path / "pipeline.db")
    try:
        fsm = _seed_orchestrator_store(store)
        dispatched: list[str] = []

        async def _runner(task: TaskRecord) -> TaskStatus:
            dispatched.append(task.task_id)
            return TaskStatus.DONE

        async def _scenario() -> None:
            orch = Orchestrator(store, fsm, runner=_runner, max_workers=1)
            await asyncio.wait_for(orch.run_until_empty(stop_check=lambda: True), timeout=2)

        asyncio.run(_scenario())
        assert dispatched == []
        assert store.get_task("t-1").status == TaskStatus.QUEUED
        assert store.get_task("t-2").status == TaskStatus.QUEUED
    finally:
        store.close()
