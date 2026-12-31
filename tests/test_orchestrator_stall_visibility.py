"""Visibility tests for barrier-rejected queued tasks and plain-text campaign status."""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
from datetime import datetime, timezone

from bounty_hunter import cli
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


def _seed_program(store: Store) -> None:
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


def test_barrier_rejected_queued_task_is_blocked_visibly_and_valid_task_runs(tmp_path) -> None:
    store = Store(tmp_path / "pipeline.db")
    try:
        fsm = StateMachine(store)
        _seed_program(store)
        workspace = str(tmp_path / "ws")

        store.upsert_case(
            CaseRecord(
                case_id="case-bad",
                program_key="hackerone:acme",
                workspace_path=workspace,
                scope_hash="mismatched-hash",
                status="active",
            )
        )
        store.upsert_case(
            CaseRecord(
                case_id="case-good",
                program_key="hackerone:acme",
                workspace_path=workspace,
                scope_hash="sh-1",
                status="active",
            )
        )
        fsm.create_task(
            task_id="t-bad",
            case_id="case-bad",
            role=Role.SCOUT,
            workspace_path=workspace,
        )
        fsm.transition("t-bad", TaskStatus.QUEUED)
        fsm.create_task(
            task_id="t-good",
            case_id="case-good",
            role=Role.SCOUT,
            workspace_path=workspace,
        )
        fsm.transition("t-good", TaskStatus.QUEUED)

        dispatched: list[str] = []

        async def runner(task: TaskRecord) -> TaskStatus:
            dispatched.append(task.task_id)
            return TaskStatus.DONE

        orchestrator = Orchestrator(store, fsm, runner=runner, max_workers=1)
        asyncio.run(orchestrator.run_until_empty())

        rejected = store.get_task("t-bad")
        assert rejected is not None
        assert rejected.status == TaskStatus.BLOCKED
        assert "pre-dispatch barrier" in (rejected.last_error or "")
        assert "scope_hash" in (rejected.last_error or "")

        valid = store.get_task("t-good")
        assert valid is not None
        assert valid.status == TaskStatus.DONE
        assert dispatched == ["t-good"]

        # A second drain is a deterministic no-op and must not crash on the blocked task.
        asyncio.run(orchestrator.run_until_empty())
        assert store.get_task("t-bad").status == TaskStatus.BLOCKED
        assert dispatched == ["t-good"]
    finally:
        store.close()


def test_format_campaign_status_includes_diagnostics_and_redacts_secrets() -> None:
    payload = {
        "workspace": "/tmp/fake-workspace",
        "ready": True,
        "dispatch_gate": "Enabled",
        "tasks_total": 3,
        "findings": [],
        "campaign": {
            "running": True,
            "cycle": 4,
            "active_cycle": 5,
            "active_phase": "qualify_enqueue",
            "last_status": "completed",
            "last_error": "previous failure\napi_key=supersecret123 sk-abcdefghijkl",
            "last_cycle": {
                "status": "completed",
                "cycle": 4,
                "programs_synced": 2,
                "diffs_detected": 1,
                "leads_generated": 5,
                "leads_qualified": 2,
                "leads_enqueued": 1,
                "leads_skipped": 4,
                "tasks_queued": 1,
                "errors": ["cycle error token=tok_secret_value", "second", "third", "fourth"],
                "rejected": [
                    {"lead_id": "l1", "reason": "cooldown active"},
                    {"lead_id": "l2", "reason": "cooldown active"},
                    {"lead_id": "l3", "reason": "low_fixability"},
                    {"lead_id": "l4", "reason": "other reason"},
                    {"lead_id": "l5", "reason": "zed reason"},
                ],
            },
        },
    }

    text = cli._format_campaign_status(payload)
    lines = text.splitlines()

    assert lines[0].startswith(
        "Workspace: /tmp/fake-workspace | Ready: True | Dispatch: Enabled | Running: True | Tasks: 3 | Findings: 0"
    )
    assert "Active cycle: 5" in text
    assert "Active phase: qualify_enqueue" in text
    assert "Last status: completed" in text
    assert "leads_generated=5" in text
    assert "leads_enqueued=1" in text
    assert "tasks_queued=1" in text
    assert "Rejected: cooldown active (x2); low_fixability (x1); other reason (x1); +1 more" in text
    assert "Last cycle errors: cycle error token=<redacted>; second; third; +1 more" in text

    assert "supersecret123" not in text
    assert "abcdefghijkl" not in text
    assert "tok_secret_value" not in text
    assert "api_key=<redacted>" in text


def test_format_campaign_status_is_defensive_for_missing_fields() -> None:
    minimal = cli._format_campaign_status({"workspace": "/tmp/ws"})
    assert minimal.startswith("Workspace: /tmp/ws | Ready: None | Dispatch: None")
    assert cli._format_campaign_status({}).startswith("Workspace: None")


def test_campaign_status_cli_plain_and_json_shapes(tmp_path) -> None:
    missing = tmp_path / "missing"

    out_json = io.StringIO()
    with contextlib.redirect_stdout(out_json):
        rc = cli.main(["campaign-status", "--workspace", str(missing), "--json"])
    assert rc == 0
    payload = json.loads(out_json.getvalue())
    assert payload["initialized"] is False
    assert payload["ready"] is False
    assert payload["workspace"] == str(missing)
    assert isinstance(payload["campaign"], dict)
    assert payload["campaign"]["running"] is False
    assert not missing.exists()

    out_text = io.StringIO()
    with contextlib.redirect_stdout(out_text):
        rc = cli.main(["campaign-status", "--workspace", str(missing)])
    assert rc == 0
    plain = out_text.getvalue()
    assert plain.startswith(f"Workspace: {missing} | Ready: False | Dispatch:")
    assert "Running: False" in plain
    assert "Tasks: 0" in plain
    assert "Findings: 0" in plain
