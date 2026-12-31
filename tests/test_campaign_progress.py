"""Offline regression tests for campaign progress state/logs and stale-case dedupe."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path

import pytest

from bounty_hunter import campaign, cli
from bounty_hunter.core.locking import WorkspaceLock
from bounty_hunter.core.models import (
    CaseRecord,
    Role,
    TaskRecord,
    TaskStatus,
    utc_now,
)
from bounty_hunter.core.store import Store
from bounty_hunter.discovery.lead_queue import DiscoveryLead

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


async def _done_runner(_task):
    return TaskStatus.DONE


def _fixture_detail():
    adapter = _registry().get_adapter("huntr")
    assert adapter is not None
    return adapter.fetch_program_detail("ml-inference")


def _create_case(
    store: Store,
    ws: Path,
    *,
    case_id: str,
    program_key: str,
    target: str,
    task_status: TaskStatus | None,
    role: Role = Role.SCOUT,
    finding_packet: bool = False,
) -> Path:
    case_dir = ws / "cases" / case_id
    case_dir.mkdir(parents=True, exist_ok=True)
    if finding_packet:
        finding_dir = case_dir / "findings" / "F-001"
        finding_dir.mkdir(parents=True, exist_ok=True)
        (finding_dir / "finding.json").write_text(
            json.dumps(
                {
                    "id": "F-001",
                    "case_id": case_id,
                    "title": "Confirmed finding",
                    "severity": "high",
                    "asset": target,
                }
            ),
            encoding="utf-8",
        )
    store.upsert_case(
        CaseRecord(
            case_id=case_id,
            program_key=program_key,
            workspace_path=str(case_dir),
            scope_hash="scope-hash",
            status="active",
            metadata={"target_asset": target, "program_key": program_key},
        )
    )
    if task_status is not None:
        store.insert_task(
            TaskRecord(
                task_id=f"task-{case_id}",
                case_id=case_id,
                role=role,
                status=task_status,
                assignee="bounty-scout",
                idempotency_key=f"lead:{case_id}",
                workspace_kind="dir",
                workspace_path=str(case_dir),
            )
        )
    return case_dir


def test_run_cycle_writes_progress_heartbeat_and_clears_active_phase(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.delenv("BOUNTY_ALERT_WEBHOOK_URL", raising=False)
    monkeypatch.delenv("BOUNTY_ALERT_WEBHOOK_TOKEN", raising=False)
    ws = _setup_workspace(tmp_path, pins=True)
    assert campaign.set_dispatch(ws, True)["ok"] is True

    state_writes: list[dict] = []
    real_write = campaign._write_json_private

    def _spy_write(path, data, mode=0o600):
        if Path(path) == campaign.campaign_state_path(ws):
            state_writes.append(dict(data))
        return real_write(path, data, mode)

    monkeypatch.setattr(campaign, "_write_json_private", _spy_write)

    mid_cycle: list[tuple[dict, list[str]]] = []
    real_recon = campaign._scope_recon_leads

    def _spy_recon(*args, **kwargs):
        state = campaign.load_campaign_state(ws)
        log_lines = (
            (ws / "state" / "campaign.log").read_text(encoding="utf-8").splitlines()
        )
        mid_cycle.append((state, log_lines))
        return real_recon(*args, **kwargs)

    monkeypatch.setattr(campaign, "_scope_recon_leads", _spy_recon)

    report = campaign.run_cycle(
        ws,
        fixtures_dir=FIXTURES,
        registry=_registry(),
        task_runner=_done_runner,
        max_leads=1,
    )
    assert report["ok"] is True, report["errors"]
    assert report["cycle"] == 1

    assert mid_cycle, "expected to observe progress during discovery"
    mid_state, mid_lines = mid_cycle[0]
    assert mid_state["active_cycle"] == 1
    assert mid_state["active_phase"] == "discovery"
    assert mid_state["active_started_at"]
    assert mid_state["updated_at"]
    assert any("cycle=1 started" in line for line in mid_lines)
    assert any(
        "cycle=1" in line and "phase=discovery" in line for line in mid_lines
    )

    observed_phases = [
        write.get("active_phase")
        for write in state_writes
        if write.get("active_cycle") == 1
    ]
    for expected in campaign.CYCLE_PHASES:
        assert expected in observed_phases, observed_phases

    final_state = campaign.load_campaign_state(ws)
    assert final_state["active_cycle"] is None
    assert final_state["active_phase"] is None
    assert final_state["active_started_at"] is None
    assert final_state["last_cycle"]["cycle"] == 1
    assert final_state["last_cycle"]["ok"] is True
    assert final_state["last_status"] == "completed"
    assert final_state["last_error"] is None

    log_lines = (ws / "state" / "campaign.log").read_text(encoding="utf-8").splitlines()
    assert any("cycle=1 started" in line for line in log_lines)
    assert any(
        "cycle=1" in line and "status=completed" in line for line in log_lines
    )
    for phase in campaign.CYCLE_PHASES:
        assert any(
            f"cycle=1" in line and f"phase={phase}" in line for line in log_lines
        ), (phase, log_lines)

    status = campaign.campaign_status(ws)
    campaign_dict = status["campaign"]
    assert campaign_dict["active_cycle"] is None
    assert campaign_dict["active_phase"] is None
    assert campaign_dict["active_started_at"] is None
    assert campaign_dict["last_cycle"]["cycle"] == 1
    assert campaign_dict["last_status"] == "completed"
    assert campaign_dict["heartbeat_age_seconds"] is not None


def test_campaign_status_exposes_active_progress_fields(tmp_path: Path) -> None:
    ws = tmp_path / "workspace"
    ws.mkdir(parents=True)
    started = utc_now()
    last_cycle = {
        "ok": True,
        "status": "completed",
        "cycle": 4,
        "started_at": started.isoformat(),
        "finished_at": started.isoformat(),
    }
    campaign._write_campaign_state(
        ws,
        {
            "running": True,
            "cycle": 4,
            "started_at": started.isoformat(),
            "updated_at": started.isoformat(),
            "last_cycle": last_cycle,
            "last_status": "completed",
            "last_error": None,
            "active_cycle": 5,
            "active_phase": "drain",
            "active_started_at": started.isoformat(),
        },
    )

    loaded = campaign.load_campaign_state(ws)
    assert loaded["active_cycle"] == 5
    assert loaded["active_phase"] == "drain"
    assert loaded["active_started_at"] == started.isoformat()

    status = campaign.campaign_status(ws)
    campaign_dict = status["campaign"]
    assert campaign_dict["running"] is True
    assert campaign_dict["cycle"] == 4
    assert campaign_dict["active_cycle"] == 5
    assert campaign_dict["active_phase"] == "drain"
    assert campaign_dict["active_started_at"] == started.isoformat()
    assert campaign_dict["last_cycle"]["cycle"] == 4
    assert campaign_dict["last_status"] == "completed"
    assert campaign_dict["heartbeat_age_seconds"] is not None


def test_run_cycle_exception_clears_active_progress_and_records_error(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.delenv("BOUNTY_ALERT_WEBHOOK_URL", raising=False)
    monkeypatch.delenv("BOUNTY_ALERT_WEBHOOK_TOKEN", raising=False)
    ws = _setup_workspace(tmp_path, pins=True)
    assert campaign.set_dispatch(ws, True)["ok"] is True

    def _boom(*_args, **_kwargs):
        raise RuntimeError("boom api_key=supersecret123")

    monkeypatch.setattr(campaign, "_build_registry", _boom)
    with pytest.raises(RuntimeError):
        campaign.run_cycle(ws, fixtures_dir=FIXTURES, max_leads=1)

    state = campaign.load_campaign_state(ws)
    assert state["active_cycle"] is None
    assert state["active_phase"] is None
    assert state["active_started_at"] is None
    assert state["last_status"] == "failed"
    assert "cycle failed" in state["last_error"]
    assert "RuntimeError" in state["last_error"]
    assert "supersecret123" not in state["last_error"]
    assert "<redacted>" in state["last_error"]

    log_text = (ws / "state" / "campaign.log").read_text(encoding="utf-8")
    assert "cycle=1" in log_text
    assert "status=failed" in log_text


def test_run_cycle_handled_stage_error_returns_report_and_clears_active(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.delenv("BOUNTY_ALERT_WEBHOOK_URL", raising=False)
    monkeypatch.delenv("BOUNTY_ALERT_WEBHOOK_TOKEN", raising=False)
    ws = _setup_workspace(tmp_path, pins=True)
    assert campaign.set_dispatch(ws, True)["ok"] is True

    def _recon_fail(*_args, **_kwargs):
        raise ValueError("lane failure")

    monkeypatch.setattr(campaign, "_scope_recon_leads", _recon_fail)
    report = campaign.run_cycle(
        ws,
        fixtures_dir=FIXTURES,
        registry=_registry(),
        task_runner=_done_runner,
        max_leads=1,
    )
    assert report["ok"] is False
    assert report["status"] == "failed"
    assert report["errors"]
    assert report["last_cycle"]["errors"] == report["errors"]
    assert report["last_cycle"]["status"] == "failed"

    state = campaign.load_campaign_state(ws)
    assert state["active_cycle"] is None
    assert state["active_phase"] is None
    assert state["active_started_at"] is None
    assert state["last_status"] == "failed"
    assert state["last_error"] == report["errors"][0]
    assert state["last_cycle"]["errors"] == report["errors"]
    assert state["last_cycle"]["status"] == "failed"

    log_text = (ws / "state" / "campaign.log").read_text(encoding="utf-8")
    assert any(
        "cycle=1" in line and "status=failed" in line
        for line in log_text.splitlines()
    )


def test_run_cycle_busy_lock_updates_state_and_log_without_disturbing_progress(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.delenv("BOUNTY_ALERT_WEBHOOK_URL", raising=False)
    monkeypatch.delenv("BOUNTY_ALERT_WEBHOOK_TOKEN", raising=False)
    ws = _setup_workspace(tmp_path, pins=True)
    assert campaign.set_dispatch(ws, True)["ok"] is True
    started = utc_now().isoformat()
    last_cycle = {
        "ok": True,
        "status": "completed",
        "cycle": 4,
        "started_at": started,
        "finished_at": started,
    }
    campaign._write_campaign_state(
        ws,
        {
            "running": True,
            "cycle": 4,
            "started_at": started,
            "updated_at": started,
            "last_cycle": last_cycle,
            "last_status": "completed",
            "last_error": None,
            "active_cycle": 5,
            "active_phase": "drain",
            "active_started_at": started,
        },
    )

    lock = WorkspaceLock(ws, "campaign")
    assert lock.acquire() is True
    try:
        report = campaign.run_cycle(
            ws,
            fixtures_dir=FIXTURES,
            registry=_registry(),
            task_runner=_done_runner,
            max_leads=1,
        )
    finally:
        lock.release()

    assert report["ok"] is False
    assert report["status"] == "busy"
    assert report["cycle"] == 4
    assert report["last_cycle"] == last_cycle

    state = campaign.load_campaign_state(ws)
    assert state["last_status"] == "busy"
    assert "busy" in state["last_error"].lower()
    assert "lock" in state["last_error"].lower()
    assert state["running"] is True
    assert state["cycle"] == 4
    assert state["last_cycle"] == last_cycle
    assert state["active_cycle"] is None
    assert state["active_phase"] is None
    assert state["active_started_at"] is None

    log_lines = (ws / "state" / "campaign.log").read_text(encoding="utf-8").splitlines()
    assert any(
        "cycle=5" in line and "status=busy" in line and "lock" in line
        for line in log_lines
    ), log_lines


def test_run_cycle_blocked_records_state_and_log_but_not_uninitialized_workspace(
    tmp_path: Path,
) -> None:
    ws = _setup_workspace(tmp_path)
    started = utc_now().isoformat()
    last_cycle = {
        "ok": True,
        "status": "completed",
        "cycle": 2,
        "started_at": started,
        "finished_at": started,
    }
    campaign._write_campaign_state(
        ws,
        {
            "running": False,
            "cycle": 2,
            "started_at": started,
            "updated_at": started,
            "last_cycle": last_cycle,
            "last_status": "completed",
            "last_error": None,
            "active_cycle": 3,
            "active_phase": "discovery",
            "active_started_at": started,
        },
    )

    with pytest.raises(campaign.CampaignBlocked) as excinfo:
        campaign.run_cycle(ws, fixtures_dir=FIXTURES)
    assert "dispatch is Disabled" in str(excinfo.value)

    state = campaign.load_campaign_state(ws)
    assert state["last_status"] == "blocked"
    assert state["last_error"] == "dispatch is Disabled"
    assert state["cycle"] == 2
    assert state["last_cycle"] == last_cycle
    assert state["running"] is False
    assert state["active_cycle"] is None
    assert state["active_phase"] is None
    assert state["active_started_at"] is None

    log_lines = (ws / "state" / "campaign.log").read_text(encoding="utf-8").splitlines()
    assert any(
        "cycle=2" in line
        and "status=blocked" in line
        and "dispatch is Disabled" in line
        for line in log_lines
    ), log_lines

    # Malformed configuration also records a blocked reason on initialized workspaces.
    (ws / "config" / "pipeline.yaml").write_text("pipeline: [unclosed\n", encoding="utf-8")
    with pytest.raises(campaign.CampaignBlocked):
        campaign.run_cycle(ws, fixtures_dir=FIXTURES)
    state = campaign.load_campaign_state(ws)
    assert state["last_status"] == "blocked"
    assert state["last_error"] == "configuration unavailable"

    # An uninitialized workspace stays untouched and still fails closed.
    empty = tmp_path / "empty"
    with pytest.raises(campaign.CampaignBlocked):
        campaign.run_cycle(empty, fixtures_dir=FIXTURES)
    assert not empty.exists()


def test_run_campaign_once_blocked_reports_state_reason(tmp_path: Path) -> None:
    ws = _setup_workspace(tmp_path)
    result = campaign.run_campaign(ws, once=True, fixtures_dir=FIXTURES)
    assert result["ok"] is False
    assert result["status"] == "blocked"
    state = campaign.load_campaign_state(ws)
    assert state["last_status"] == "blocked"
    assert state["last_error"] == "dispatch is Disabled"


def test_active_case_targets_ignores_stale_scout_and_keeps_inflight_or_finding(
    tmp_path: Path,
) -> None:
    ws = _setup_workspace(tmp_path)
    detail = _fixture_detail()
    store = Store(ws / "state" / "pipeline.db")
    try:
        store.upsert_program(detail)

        stale_target = "https://example.test/stale-scout"
        _create_case(
            store,
            ws,
            case_id="case-stale",
            program_key=detail.program_key,
            target=stale_target,
            task_status=TaskStatus.DONE,
        )
        targets = campaign._active_case_targets(store, root=ws)
        assert stale_target not in targets

        in_flight_statuses = (
            TaskStatus.PENDING,
            TaskStatus.QUEUED,
            TaskStatus.PROVISIONING,
            TaskStatus.READY,
            TaskStatus.RUNNING,
            TaskStatus.VALIDATING,
            TaskStatus.TRIAGE,
            TaskStatus.NEEDS_PIVOT,
        )
        in_flight_targets = {}
        for status_value in in_flight_statuses:
            target = f"https://example.test/inflight-{status_value.value}"
            in_flight_targets[status_value] = target
            _create_case(
                store,
                ws,
                case_id=f"case-{status_value.value}",
                program_key=detail.program_key,
                target=target,
                task_status=status_value,
            )

        finding_target = "https://example.test/finding"
        _create_case(
            store,
            ws,
            case_id="case-finding",
            program_key=detail.program_key,
            target=finding_target,
            task_status=TaskStatus.DONE,
            finding_packet=True,
        )

        targets = campaign._active_case_targets(store, root=ws)
        assert stale_target not in targets
        for target in in_flight_targets.values():
            assert target in targets
        assert finding_target in targets
    finally:
        store.close()


def test_stale_scout_case_does_not_block_new_lead_on_same_target(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.delenv("BOUNTY_ALERT_WEBHOOK_URL", raising=False)
    monkeypatch.delenv("BOUNTY_ALERT_WEBHOOK_TOKEN", raising=False)
    ws = _setup_workspace(tmp_path, pins=True)
    pipeline_path = ws / "config" / "pipeline.yaml"
    pipeline_text = pipeline_path.read_text(encoding="utf-8")
    assert "day0_scope_diff: true" in pipeline_text
    pipeline_path.write_text(
        pipeline_text.replace("day0_scope_diff: true", "day0_scope_diff: false"),
        encoding="utf-8",
    )
    assert campaign.set_dispatch(ws, True)["ok"] is True

    detail = _fixture_detail()
    target = "https://github.com/ml-org/inference"
    store = Store(ws / "state" / "pipeline.db")
    try:
        store.upsert_program(detail)
        _create_case(
            store,
            ws,
            case_id="case-stuck-scout",
            program_key=detail.program_key,
            target=target,
            task_status=TaskStatus.DONE,
        )
    finally:
        store.close()

    fresh_lead = DiscoveryLead(
        lead_id="fresh-pinned-lead",
        program_key=detail.program_key,
        lane="scope_recon",
        title="Fresh pinned scope recon",
        trigger_summary="fresh pinned source lead on same target",
        target_asset=target,
        asset_type="source",
        ev_score=8.0,
        freshness_score=0.5,
        fixability_score=1.0,
        priority=70,
        evidence={"pinned_ref": "v1.4.2", "pinned_refs": {target: "v1.4.2"}},
        metadata={"pinned_ref": "v1.4.2", "pinned_refs": {target: "v1.4.2"}},
        created_at=utc_now(),
    )
    monkeypatch.setattr(
        campaign,
        "_scope_recon_leads",
        lambda *_args, **_kwargs: [fresh_lead],
    )

    report = campaign.run_cycle(
        ws,
        fixtures_dir=FIXTURES,
        registry=_registry(),
        task_runner=_done_runner,
        drain=False,
        max_leads=1,
    )
    assert report["ok"] is True, report["errors"]
    assert report["leads_enqueued"] == 1
    assert [item["lead_id"] for item in report["enqueued"]] == ["fresh-pinned-lead"]
