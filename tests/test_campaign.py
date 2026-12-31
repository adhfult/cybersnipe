"""Offline tests for the autonomous campaign and discovery engine."""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import os
import stat
import threading
from pathlib import Path

import pytest

from bounty_hunter import campaign, cli
from bounty_hunter.core.models import TaskStatus
from bounty_hunter.core.settings import load_workspace_config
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


def _write_sample_routing(ws: Path) -> None:
    (ws / "config" / "routing.yaml").write_text(
        "providers:\n"
        "  openrouter:\n"
        "    type: openai_compat\n"
        "    base_url: https://openrouter.ai/api/v1\n"
        "    api_key_env: OPENROUTER_API_KEY\n"
        "    family: openrouter\n"
        "    local: false\n"
        "  deepseek:\n"
        "    type: openai_compat\n"
        "    base_url: https://api.deepseek.com/v1\n"
        "    api_key_env: DEEPSEEK_API_KEY\n"
        "    family: deepseek\n"
        "    local: false\n"
        "  anthropic:\n"
        "    type: anthropic\n"
        "    base_url: https://api.anthropic.com\n"
        "    api_key_env: ANTHROPIC_API_KEY\n"
        "    family: anthropic\n"
        "    local: false\n"
        "  gemini:\n"
        "    type: gemini\n"
        "    base_url: https://generativelanguage.googleapis.com\n"
        "    api_key_env: GEMINI_API_KEY\n"
        "    family: gemini\n"
        "    local: false\n"
        "roles:\n"
        "  scout:\n"
        "    provider: openrouter\n"
        "    model: qwen/qwen3-coder\n"
        "  planner:\n"
        "    provider: deepseek\n"
        "    model: deepseek-reasoner\n"
        "  reviewer:\n"
        "    provider: gemini\n"
        "    model: gemini-2.5-pro\n"
        "  researcher:\n"
        "    provider: anthropic\n"
        "    model: claude-sonnet-4\n"
        "  second_opinion:\n"
        "    candidates:\n"
        "      - provider: deepseek\n"
        "        model: deepseek-reasoner\n"
        "      - provider: openrouter\n"
        "        model: qwen/qwen3-coder\n"
        "    min_distinct_families: 2\n",
        encoding="utf-8",
    )


async def _done_runner(_task):
    return TaskStatus.DONE


def _registry():
    return cli._build_registry(fixtures_dir=FIXTURES)


def test_constants_and_paths(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    assert campaign.STATE_FILE == "state/campaign.json"
    assert campaign.LOG_FILE == "state/campaign.log"
    assert campaign.STOP_FILE == "state/campaign.stop"
    assert campaign.CAMPAIGN_JOB == "autonomous_campaign"
    assert campaign.campaign_state_path(ws) == ws / "state" / "campaign.json"
    assert campaign.campaign_log_path(ws) == ws / "state" / "campaign.log"
    assert campaign.campaign_stop_path(ws) == ws / "state" / "campaign.stop"
    assert issubclass(campaign.CampaignBlocked, RuntimeError)
    state = campaign.load_campaign_state(ws)
    assert state["running"] is False
    assert state["cycle"] == 0
    assert state["stop_requested"] is False


def test_set_dispatch_enable_disable_preserves_other_controls(tmp_path: Path) -> None:
    ws = _setup_workspace(tmp_path)
    pipeline_path = ws / "config" / "pipeline.yaml"
    original = pipeline_path.read_text(encoding="utf-8")

    enabled = campaign.set_dispatch(ws, True)
    assert enabled["ok"] is True
    assert enabled["dispatch_enabled"] is True
    assert enabled["dispatch_gate"] == "Enabled"
    assert enabled["marker"] == "Enabled"

    text = pipeline_path.read_text(encoding="utf-8")
    assert "# Pipeline runtime" in text
    assert "dispatch_enabled: true" in text
    cfg = load_workspace_config(ws, allow_example_fallback=False)
    pipe = cfg.pipeline["pipeline"]
    assert pipe["dispatch_enabled"] is True
    assert pipe["cron_paused"] is True
    assert pipe["allow_active_testing_default"] is False
    marker = ws / "state" / "scout_dispatch.enabled"
    assert marker.read_text(encoding="utf-8") == "enabled\n"
    assert stat.S_IMODE(os.lstat(marker).st_mode) == 0o600
    assert stat.S_IMODE(os.lstat(ws / "state").st_mode) == 0o700
    assert stat.S_IMODE(os.lstat(pipeline_path).st_mode) == 0o600
    assert original != text

    disabled = campaign.set_dispatch(ws, False)
    assert disabled["ok"] is True
    assert disabled["dispatch_enabled"] is False
    assert disabled["dispatch_gate"] == "Disabled"
    assert not marker.exists()
    cfg = load_workspace_config(ws, allow_example_fallback=False)
    pipe = cfg.pipeline["pipeline"]
    assert pipe["dispatch_enabled"] is False
    assert pipe["cron_paused"] is True
    assert pipe["allow_active_testing_default"] is False


def test_set_dispatch_refuses_uninitialized_and_symlinks(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    result = campaign.set_dispatch(empty, True)
    assert result["ok"] is False
    assert not (empty / "state").exists()

    ws = _setup_workspace(tmp_path)
    outside = tmp_path / "outside.yaml"
    outside.write_text("pipeline:\n  dispatch_enabled: false\n", encoding="utf-8")
    pipeline_path = ws / "config" / "pipeline.yaml"
    pipeline_path.unlink()
    os.symlink(outside, pipeline_path)
    result = campaign.set_dispatch(ws, True)
    assert result["ok"] is False
    assert outside.read_text(encoding="utf-8") == "pipeline:\n  dispatch_enabled: false\n"

    ws2 = _setup_workspace(tmp_path / "second")
    outside_dir = tmp_path / "outside-state"
    outside_dir.mkdir()
    os.symlink(outside_dir, ws2 / "state")
    result = campaign.set_dispatch(ws2, True)
    assert result["ok"] is False
    assert list(outside_dir.iterdir()) == []
    cfg = load_workspace_config(ws2, allow_example_fallback=False)
    assert cfg.pipeline["pipeline"]["dispatch_enabled"] is False


def test_run_cycle_raises_campaign_blocked_when_dispatch_disabled(tmp_path: Path) -> None:
    ws = _setup_workspace(tmp_path)
    with pytest.raises(campaign.CampaignBlocked):
        campaign.run_cycle(ws, fixtures_dir=FIXTURES)


def test_campaign_status_is_read_only_on_empty_workspace(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    status = campaign.campaign_status(empty)
    assert status["initialized"] is False
    assert status["ready"] is False
    assert status["dispatch_gate"] == "Blocked"
    assert status["tasks_total"] == 0
    assert status["cases_total"] == 0
    assert status["programs_total"] == 0
    assert status["findings"] == []
    assert status["log_tail"] == []
    assert status["campaign"]["running"] is False
    assert not empty.exists()


def test_campaign_status_reports_config_and_providers_without_secrets(tmp_path: Path) -> None:
    ws = _setup_workspace(tmp_path)
    _write_sample_routing(ws)
    (ws / ".env").write_text(
        "DEEPSEEK_API_KEY=fake-deepseek-value\n"
        "OPENROUTER_API_KEY=fake-openrouter-value\n"
        "ANTHROPIC_API_KEY=fake-anthropic-value\n"
        "GEMINI_API_KEY=fake-gemini-value\n"
        "H1_API_TOKEN=fake-h1-value\n"
        "BUGCROWD_API_TOKEN=fake-bugcrowd-value\n"
        "INTIGRITI_PAT=fake-intigriti-value\n"
        "YESWEHACK_PAT=fake-yeswehack-value\n",
        encoding="utf-8",
    )
    os.chmod(ws / ".env", 0o600)
    status = campaign.campaign_status(ws)
    assert status["initialized"] is True
    assert status["config"]["failures"] == 0
    assert status["ready"] is True
    assert status["controls"]["dispatch_enabled"] is False
    assert status["controls"]["cron_paused"] is True
    assert status["controls"]["allow_active_testing_default"] is False
    assert status["controls"]["dispatch"] == "Disabled"
    assert status["dispatch_gate"] == "Disabled"
    assert status["dispatch_marker"] == "Absent"
    assert status["missing_env"] == []
    providers = {p["name"]: p for p in status["providers"]}
    assert providers["deepseek"]["configured"] is True
    assert providers["deepseek"]["api_key_env"] == "DEEPSEEK_API_KEY"
    assert "fake-deepseek-value" not in json.dumps(status)
    assert "local_llama_server" not in providers
    assert all("referenced" in provider for provider in status["providers"])
    for name in ("openrouter", "deepseek", "anthropic", "gemini"):
        assert name in providers
        assert providers[name]["local"] is False
        assert providers[name]["configured"] is True
        assert providers[name]["referenced"] is True
    assert "scout" in status["roles"]
    assert "huntr" in status["platforms_enabled"]


def test_campaign_status_unreferenced_providers_do_not_block_readiness(
    tmp_path: Path, monkeypatch
) -> None:
    ws = _setup_workspace(tmp_path)
    _write_sample_routing(ws)
    (ws / ".env").write_text(
        "DEEPSEEK_API_KEY=fake-deepseek-value\n"
        "OPENROUTER_API_KEY=fake-openrouter-value\n"
        "ANTHROPIC_API_KEY=fake-anthropic-value\n"
        "GEMINI_API_KEY=fake-gemini-value\n"
        "H1_API_TOKEN=fake-h1-value\n"
        "BUGCROWD_API_TOKEN=fake-bugcrowd-value\n"
        "INTIGRITI_PAT=fake-intigriti-value\n"
        "YESWEHACK_PAT=fake-yeswehack-value\n",
        encoding="utf-8",
    )
    os.chmod(ws / ".env", 0o600)
    monkeypatch.delenv("UNUSED_CLOUD_API_KEY", raising=False)
    routing_path = ws / "config" / "routing.yaml"
    text = routing_path.read_text(encoding="utf-8")
    assert "\nroles:\n" in text
    extra_providers = (
        "  unused_cloud:\n"
        "    type: openai_compat\n"
        "    base_url: https://unused.example.test/v1\n"
        "    api_key_env: UNUSED_CLOUD_API_KEY\n"
        "    family: custom\n"
        "    local: false\n"
        "    timeout_seconds: 120\n"
        "\n"
        "  local_llama_server:\n"
        "    type: openai_compat\n"
        "    base_url: http://127.0.0.1:8080/v1\n"
        "    health_url: http://127.0.0.1:8080/health\n"
        "    api_key_env: \"\"\n"
        "    family: llama_cpp\n"
        "    local: true\n"
        "    timeout_seconds: 120\n"
        "\n"
    )
    routing_path.write_text(
        text.replace("\nroles:\n", "\n" + extra_providers + "roles:\n", 1),
        encoding="utf-8",
    )

    status = campaign.campaign_status(ws)
    assert status["ready"] is True
    assert status["config"]["failures"] == 0
    assert status["missing_env"] == []
    providers = {p["name"]: p for p in status["providers"]}
    assert all("referenced" in provider for provider in status["providers"])
    assert providers["unused_cloud"]["referenced"] is False
    assert providers["unused_cloud"]["configured"] is False
    assert providers["unused_cloud"]["local"] is False
    assert providers["local_llama_server"]["referenced"] is False
    assert providers["local_llama_server"]["local"] is True
    assert providers["local_llama_server"]["configured"] is True
    for name in ("openrouter", "deepseek", "anthropic", "gemini"):
        assert providers[name]["referenced"] is True
    assert "UNUSED_CLOUD_API_KEY" not in status["missing_env"]


def test_campaign_status_platform_tokens_are_optional_with_free_sources(
    tmp_path: Path, monkeypatch
) -> None:
    for env_name in ("H1_API_TOKEN", "BUGCROWD_API_TOKEN", "INTIGRITI_PAT", "YESWEHACK_PAT"):
        monkeypatch.delenv(env_name, raising=False)
    ws = _setup_workspace(tmp_path)
    _write_sample_routing(ws)
    (ws / ".env").write_text(
        "DEEPSEEK_API_KEY=fake-deepseek-value\n"
        "OPENROUTER_API_KEY=fake-openrouter-value\n"
        "ANTHROPIC_API_KEY=fake-anthropic-value\n"
        "GEMINI_API_KEY=fake-gemini-value\n",
        encoding="utf-8",
    )
    os.chmod(ws / ".env", 0o600)
    status = campaign.campaign_status(ws)
    assert status["ready"] is True
    assert status["config"]["failures"] == 0
    assert status["missing_env"] == []

    platforms_path = ws / "config" / "platforms.yaml"
    text = platforms_path.read_text(encoding="utf-8")
    text = text.replace(
        "free_sources: [graphql_anon, format_json, sitemap, bounty_targets_data, lightpanda]",
        "free_sources: []",
    )
    text = text.replace(
        "  bugcrowd:\n"
        "    enabled: true\n"
        "    free_sources: [engagements_json, bounty_targets_data, lightpanda]",
        "  bugcrowd:\n"
        "    enabled: false\n"
        "    free_sources: []",
    )
    platforms_path.write_text(text, encoding="utf-8")

    status = campaign.campaign_status(ws)
    assert "H1_API_TOKEN" in status["missing_env"]
    assert "BUGCROWD_API_TOKEN" not in status["missing_env"]
    assert "INTIGRITI_PAT" not in status["missing_env"]
    assert "YESWEHACK_PAT" not in status["missing_env"]
    assert "bugcrowd" not in status["platforms_enabled"]


def test_campaign_status_scans_findings_safely(tmp_path: Path) -> None:
    ws = _setup_workspace(tmp_path)
    finding_dir = ws / "cases" / "case-1" / "findings" / "F-001"
    finding_dir.mkdir(parents=True)
    (finding_dir / "finding.json").write_text(
        json.dumps(
            {
                "id": "F-001",
                "case_id": "case-1",
                "program_key": "huntr:ml-inference",
                "title": "Path traversal in loader",
                "severity": "high",
                "asset": "https://github.com/ml-org/inference",
            }
        ),
        encoding="utf-8",
    )
    (finding_dir / "report.md").write_text("# Report\n", encoding="utf-8")
    (finding_dir / "review.json").write_text(
        json.dumps({"verdict": "pass", "decision": "pass"}), encoding="utf-8"
    )
    (finding_dir / "approval.json").write_text(
        json.dumps({"approved": True, "consumed": False}), encoding="utf-8"
    )
    (finding_dir / "submission_draft.json").write_text("{}", encoding="utf-8")
    (finding_dir / "submission.json").write_text("{}", encoding="utf-8")
    (ws / "cases" / "case-1" / "second-opinion.json").write_text(
        json.dumps({"opinions": [{"verdict": "concur"}]}), encoding="utf-8"
    )
    # Malformed finding metadata must be skipped without raising.
    bad_dir = ws / "cases" / "case-1" / "findings" / "F-BAD"
    bad_dir.mkdir(parents=True)
    (bad_dir / "finding.json").write_text("{not json", encoding="utf-8")

    status = campaign.campaign_status(ws)
    assert len(status["findings"]) == 1
    finding = status["findings"][0]
    assert finding["finding_id"] == "F-001"
    assert finding["case_id"] == "case-1"
    assert finding["title"] == "Path traversal in loader"
    assert finding["severity"] == "high"
    assert finding["asset"] == "https://github.com/ml-org/inference"
    assert finding["report_ready"] is True
    assert finding["review_verdict"] == "pass"
    assert finding["second_opinion"] == "concurring"
    assert finding["approval_required"] is True
    assert finding["approval_status"] == "approved"
    assert finding["submission_draft_present"] is True
    assert finding["submission_present"] is True
    assert finding["submission_status"] == "submitted"


def test_campaign_status_fails_closed_on_malformed_config_and_state(tmp_path: Path) -> None:
    ws = _setup_workspace(tmp_path)
    (ws / "config" / "pipeline.yaml").write_text("pipeline: [unclosed\n", encoding="utf-8")
    (ws / "state").mkdir(parents=True)
    (ws / "state" / "campaign.json").write_text("{broken", encoding="utf-8")
    status = campaign.campaign_status(ws)
    assert status["ready"] is False
    assert status["config"]["failures"] >= 1
    assert status["errors"]
    assert status["dispatch_gate"] == "Blocked"
    assert status["campaign"]["running"] is False


def test_offline_cycle_syncs_enqueues_dedupes_and_updates_status(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("BOUNTY_ALERT_WEBHOOK_URL", raising=False)
    monkeypatch.delenv("BOUNTY_ALERT_WEBHOOK_TOKEN", raising=False)
    ws = _setup_workspace(tmp_path, pins=True)
    assert campaign.set_dispatch(ws, True)["ok"] is True

    registry = _registry()
    first = campaign.run_cycle(
        ws,
        fixtures_dir=FIXTURES,
        registry=registry,
        task_runner=_done_runner,
        max_leads=5,
    )
    assert first["ok"] is True, first["errors"]
    assert first["status"] == "completed"
    assert first["cycle"] == 1
    assert first["programs_synced"] >= 2
    assert first["diffs_detected"] >= 2
    assert first["leads_generated"] >= 2
    assert first["leads_qualified"] == first["leads_enqueued"] >= 1
    assert first["tasks_queued"] == first["leads_enqueued"]
    assert first["remaining"]["done"] == first["leads_enqueued"]
    assert first["errors"] == []
    programs = {item["program_key"] for item in first["enqueued"]}
    assert "huntr:ml-inference" in programs
    assert "intigriti:eu-bank" in programs

    snapshot = json.loads((ws / "state" / "catalog_snapshot.json").read_text(encoding="utf-8"))
    assert snapshot["programs"]
    assert snapshot["assets"]

    store = Store(ws / "state" / "pipeline.db")
    try:
        tasks = store.list_tasks()
        assert len(tasks) == first["leads_enqueued"]
        assert all(t.status == TaskStatus.DONE for t in tasks)
        assert all(t.idempotency_key.startswith("lead:") for t in tasks)
        cases = [store.get_case(t.case_id) for t in tasks]
        assert all(case is not None for case in cases)
        by_program = {case.program_key: case for case in cases if case is not None}
        assert "pinned_refs" in by_program["huntr:ml-inference"].metadata
        assert (
            by_program["huntr:ml-inference"].metadata["pinned_refs"][
                "https://github.com/ml-org/inference"
            ]
            == "v1.4.2"
        )
    finally:
        store.close()

    second = campaign.run_cycle(
        ws,
        fixtures_dir=FIXTURES,
        registry=registry,
        task_runner=_done_runner,
        max_leads=5,
    )
    assert second["ok"] is True, second["errors"]
    assert second["cycle"] == 2
    # Completed Scout-only cases without findings are stale and no longer block
    # new recon leads on the same target.
    assert second["leads_enqueued"] >= 1
    assert second["tasks_queued"] == second["leads_enqueued"]
    assert second["leads_skipped"] == 0
    store = Store(ws / "state" / "pipeline.db")
    try:
        assert len(store.list_tasks()) == (
            first["leads_enqueued"] + second["leads_enqueued"]
        )
    finally:
        store.close()

    state = campaign.load_campaign_state(ws)
    assert state["cycle"] == 2
    assert state["running"] is False
    assert state["last_cycle"]["cycle"] == 2
    log_text = (ws / "state" / "campaign.log").read_text(encoding="utf-8")
    log_lines = log_text.splitlines()
    assert any("cycle=1 started" in line for line in log_lines)
    assert any("cycle=2 started" in line for line in log_lines)
    assert any("cycle=1" in line and "status=completed" in line for line in log_lines)
    assert any("cycle=2" in line and "status=completed" in line for line in log_lines)
    assert any("cycle=1" in line and "phase=discovery" in line for line in log_lines)
    assert any("cycle=2" in line and "phase=discovery" in line for line in log_lines)

    status = campaign.campaign_status(ws)
    assert status["initialized"] is True
    total_enqueued = first["leads_enqueued"] + second["leads_enqueued"]
    assert status["tasks_total"] == total_enqueued
    assert status["tasks_by_status"].get("done") == total_enqueued
    assert status["cases_total"] == total_enqueued
    assert status["programs_total"] >= 2
    assert status["programs_cash_paying"] >= 2
    assert status["recent_tasks"]
    assert status["campaign"]["cycle"] == 2
    assert status["campaign"]["running"] is False
    assert len(status["log_tail"]) == len(log_lines)
    assert status["dispatch_gate"] == "Enabled"


def test_run_cycle_without_drain_leaves_queued_task(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("BOUNTY_ALERT_WEBHOOK_URL", raising=False)
    ws = _setup_workspace(tmp_path, pins=True)
    campaign.set_dispatch(ws, True)
    report = campaign.run_cycle(
        ws,
        fixtures_dir=FIXTURES,
        registry=_registry(),
        drain=False,
        max_leads=1,
    )
    assert report["ok"] is True, report["errors"]
    assert report["leads_enqueued"] == 1
    assert report["remaining"]["queued"] == 1
    store = Store(ws / "state" / "pipeline.db")
    try:
        tasks = store.list_tasks()
        assert len(tasks) == 1
        assert tasks[0].status == TaskStatus.QUEUED
        assert tasks[0].role.value == "scout"
    finally:
        store.close()


def test_run_campaign_once_and_blocked(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("BOUNTY_ALERT_WEBHOOK_URL", raising=False)
    ws = _setup_workspace(tmp_path, pins=True)
    blocked = campaign.run_campaign(ws, once=True, fixtures_dir=FIXTURES)
    assert blocked["ok"] is False
    assert blocked["status"] == "blocked"

    result = campaign.run_campaign(
        ws,
        once=True,
        enable=True,
        fixtures_dir=FIXTURES,
        registry=_registry(),
        task_runner=_done_runner,
        max_leads=1,
    )
    assert result["ok"] is True, result
    assert result["status"] == "completed"
    assert result["cycles"] == 1
    assert result["last_cycle"]["cycle"] == 1
    assert result["last_cycle"]["leads_enqueued"] >= 1
    cfg = load_workspace_config(ws, allow_example_fallback=False)
    assert cfg.pipeline["pipeline"]["dispatch_enabled"] is True
    assert campaign.load_campaign_state(ws)["running"] is False

    disabled = campaign.run_campaign(ws, disable=True)
    assert disabled["ok"] is True
    assert disabled["status"] == "disabled"
    cfg = load_workspace_config(ws, allow_example_fallback=False)
    assert cfg.pipeline["pipeline"]["dispatch_enabled"] is False
    assert not (ws / "state" / "scout_dispatch.enabled").exists()


def test_run_campaign_continuous_stop_event_and_stop_marker(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.delenv("BOUNTY_ALERT_WEBHOOK_URL", raising=False)
    ws = _setup_workspace(tmp_path, pins=True)
    campaign.set_dispatch(ws, True)

    stop_event = threading.Event()
    seen: list[int] = []

    def on_cycle(report):
        seen.append(report["cycle"])
        stop_event.set()

    result = campaign.run_campaign(
        ws,
        fixtures_dir=FIXTURES,
        registry=_registry(),
        task_runner=_done_runner,
        interval=0.01,
        max_leads=1,
        stop_event=stop_event,
        on_cycle=on_cycle,
    )
    assert result["ok"] is True
    assert result["status"] == "stopped"
    assert result["cycles"] >= 1
    assert seen and seen[0] == 1
    state = campaign.load_campaign_state(ws)
    assert state["running"] is False

    # Stale stop marker is removed at startup; a fresh marker stops the loop.
    campaign.campaign_stop_path(ws).write_text("stale\n", encoding="utf-8")
    marker_seen: list[int] = []

    def on_cycle_marker(report):
        marker_seen.append(report["cycle"])
        campaign.campaign_stop_path(ws).write_text("stop\n", encoding="utf-8")

    result2 = campaign.run_campaign(
        ws,
        fixtures_dir=FIXTURES,
        registry=_registry(),
        task_runner=_done_runner,
        interval=0.01,
        max_leads=1,
        on_cycle=on_cycle_marker,
    )
    assert result2["ok"] is True
    assert result2["status"] == "stopped"
    assert result2["cycles"] >= 1
    assert marker_seen and marker_seen[0] >= 2
    state2 = campaign.load_campaign_state(ws)
    assert state2["running"] is False
    assert state2["stop_requested"] is True
