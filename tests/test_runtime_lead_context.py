"""Regression tests for lead context, repo materialization, and planner handoff."""

from __future__ import annotations

import asyncio
import json
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from bounty_hunter import campaign, runtime as runtime_module
from bounty_hunter.core.config import LoadedConfig
from bounty_hunter.core.models import (
    CaseRecord,
    ProgramDetail,
    ProgramSummary,
    Role,
    ScopeAsset,
    TaskStatus,
    utc_now,
)
from bounty_hunter.core.state_machine import StateMachine
from bounty_hunter.core.store import Store
from bounty_hunter.discovery.source_pins import SourcePinResolver
from bounty_hunter.llm.router import LLMRouter
from bounty_hunter.platforms.registry import ProgramRegistry

ASSET = "https://github.com/acme/auth"
PROGRAM_KEY = "hackerone:acme"
CASE_ID = "case-runtime-lead-context"


def _program() -> ProgramDetail:
    return ProgramDetail(
        summary=ProgramSummary(
            platform="hackerone",
            handle="acme",
            name="Acme",
            program_url="https://hackerone.com/acme",
            policy_url="https://hackerone.com/acme",
            submission_state="open",
            offers_bounties=True,
            resolved_report_count=12,
            max_payout=50000,
            payout_currency="USD",
            has_source=True,
        ),
        policy_text="We award cash bounties up to $50,000.",
        policy_evidence="We award cash bounties up to $50,000",
        cash_paying=True,
        cash_bounty_verified=True,
        allow_active_testing=False,
        assets=(
            ScopeAsset(
                platform="hackerone",
                program_handle="acme",
                asset_type="source",
                identifier=ASSET,
                ref="v1.0.0",
                bounty_eligible=True,
            ),
        ),
        verified_at=utc_now(),
        scope_hash="scope-hash-acme",
    )


def _config(ws: Path) -> LoadedConfig:
    return LoadedConfig(
        workspace=ws,
        config_dir=ws / "config",
        pipeline={},
        routing={},
        platforms={},
    )


def _init_repo(path: Path, files: dict[str, str]) -> str:
    path.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        target = path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    env = {
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.test",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.test",
        "PATH": "/usr/bin:/bin:/usr/local/bin",
    }
    subprocess.run(["git", "init", "-q", str(path)], check=True, env=env)
    subprocess.run(["git", "-C", str(path), "add", "."], check=True, env=env)
    subprocess.run(
        ["git", "-C", str(path), "commit", "-q", "-m", "initial"],
        check=True,
        env=env,
    )
    return subprocess.run(
        ["git", "-C", str(path), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
        env=env,
    ).stdout.strip()


class _CapturingRunner:
    def __init__(self, result) -> None:
        self.result = result
        self.calls: list[tuple[tuple, dict]] = []

    async def run(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        return self.result


class _Harness:
    def __init__(self, tmp_path: Path, *, pipeline, metadata: dict, repo_files: dict | None = None) -> None:
        self.ws = tmp_path / "ws"
        self.ws.mkdir(parents=True)
        self.case_dir = self.ws / "cases" / CASE_ID
        self.case_dir.mkdir(parents=True)
        self.store = Store(self.ws / "state" / "pipeline.db")
        self.fsm = StateMachine(self.store, scope_age=timedelta(hours=12))
        self.store.upsert_program(_program())
        meta = dict(metadata)
        if repo_files is not None:
            cache_repo = self.ws / "state" / "repo-cache" / "acme__auth"
            sha = _init_repo(cache_repo, repo_files)
            meta["pinned_ref"] = sha
            meta.setdefault("pinned_refs", {ASSET: sha})
        self.store.upsert_case(
            CaseRecord(
                case_id=CASE_ID,
                program_key=PROGRAM_KEY,
                workspace_path=str(self.case_dir),
                scope_hash="scope-hash-acme",
                status="active",
                metadata=meta,
            )
        )
        with mock.patch.object(runtime_module, "PipelineRunner", return_value=pipeline):
            self.runner = runtime_module._build_task_runner(
                self.ws,
                self.store,
                self.fsm,
                _config(self.ws),
                router=LLMRouter({}, {}),
                registry=ProgramRegistry(),
                proxy_mod=object(),
            )

    def create_running_task(self, role: Role, task_id: str) -> object:
        task = self.fsm.create_task(
            task_id=task_id,
            case_id=CASE_ID,
            role=role,
            workspace_path=str(self.case_dir),
            idempotency_key=f"test:{task_id}",
        )
        return self._start(task)

    def start_queued(self, role: Role) -> object:
        task = next(
            t for t in self.store.list_tasks(case_id=CASE_ID) if t.role == role
        )
        return self._start(task)

    def _start(self, task):
        for status, kwargs in (
            (TaskStatus.QUEUED, {}),
            (TaskStatus.PROVISIONING, {}),
            (TaskStatus.READY, {}),
            (TaskStatus.RUNNING, {"worker_pid": 1}),
        ):
            if task.status == status:
                continue
            task = self.fsm.transition(task.task_id, status, **kwargs)
        return task

    def close(self) -> None:
        self.store.close()


def _base_metadata() -> dict:
    return {
        "program_key": PROGRAM_KEY,
        "lead_id": "lead-context",
        "lane": "ast_sweep",
        "title": "Unsafe sink in handler",
        "trigger_summary": "sink call at pkg/handler.py:5",
        "target_asset": ASSET,
        "asset_type": "source",
        "pinned_ref": "v1.0.0",
        "evidence": {
            "repo": "acme/auth",
            "file": "pkg/handler.py",
            "line": 66,
            "snippet": "return eval(user_input)",
            "unified_diff": "--- a/pkg/handler.py\n+++ b/pkg/handler.py\n@@ -1 +1 @@\n-a\n+b\n",
            "changed_files": ["pkg/handler.py"],
            "changed_symbols": ["handle"],
            "sibling_callers": [
                {
                    "symbol": "route",
                    "file": "pkg/routes.py",
                    "line": 12,
                    "snippet": "handle(request.args['q'])",
                }
            ],
        },
    }


def test_fix_bypass_preserves_diff_evidence_and_uses_cached_repo(tmp_path: Path, monkeypatch) -> None:
    cache_dir = tmp_path / "repo-cache"
    cached = cache_dir / "acme__auth"
    cached.mkdir(parents=True)

    captured: dict = {}

    class _FakeMiner:
        def mine_repo(self, slug, **kwargs):
            captured["slug"] = slug
            captured["kwargs"] = kwargs
            return [
                SimpleNamespace(
                    repo="acme/auth",
                    forge="github",
                    sha="abc123def456",
                    url="https://github.com/acme/auth/commit/abc123def456",
                    date="2026-01-01T00:00:00Z",
                    message="fix: validate input",
                    changed_files=["pkg/handler.py"],
                    changed_symbols=["handle"],
                    unified_diff="--- a/pkg/handler.py\n+++ b/pkg/handler.py\n",
                    sibling_callers=[
                        {"symbol": "route", "file": "pkg/routes.py", "line": 12, "snippet": "handle(x)"}
                    ],
                )
            ]

    monkeypatch.setattr(
        "bounty_hunter.discovery.advisory_miner.DiffEnrichedAdvisoryMiner",
        _FakeMiner,
    )
    program = _program()
    resolver = SourcePinResolver(pinned_refs={ASSET: "v1.0.0"})
    errors: list[str] = []
    leads = campaign._fix_bypass_leads(
        {program.program_key: program},
        max_repos=1,
        now=datetime.now(timezone.utc),
        errors=errors,
        resolver=resolver,
        repo_cache_dir=cache_dir,
    )
    assert not errors
    assert len(leads) == 1
    assert captured["kwargs"]["local_repo_path"] == cached.resolve()
    evidence = leads[0].evidence
    assert evidence["unified_diff"].startswith("--- a/pkg/handler.py")
    assert evidence["changed_symbols"] == ["handle"]
    assert evidence["sibling_callers"][0]["symbol"] == "route"


def test_lead_analysis_materializes_repo_and_passes_context_to_planner(tmp_path: Path) -> None:
    observe: dict = {}

    async def _analyze_lead(lead, **kwargs):
        observe["lead"] = lead
        observe["lead_kwargs"] = kwargs
        assert (tmp_path / "ws" / "cases" / CASE_ID / "repo" / "pkg" / "handler.py").is_file()
        return SimpleNamespace(
            accepted=True,
            reachable=True,
            confidence=0.8,
            severity="high",
            adjusted_ev=6.0,
            entry_point="route",
            sink="eval",
            caller_chain=("route", "handle"),
            brief="Lead brief with concrete sink and callers.",
            disqualified_reason="",
        )

    async def _plan(case_dir, **kwargs):
        observe["plan_args"] = (Path(case_dir), kwargs)
        assert (Path(case_dir) / "repo" / "pkg" / "handler.py").is_file()

    async def _research(_case_id, case_dir, **_kwargs):
        observe["researcher_saw_repo"] = (
            Path(case_dir) / "repo" / "pkg" / "handler.py"
        ).is_file()
        return SimpleNamespace(
            finding_confirmed=False,
            status="failed",
            error="no finding in this fixture",
        )

    pipeline = SimpleNamespace(
        lead_analyst=SimpleNamespace(analyze_lead=_analyze_lead),
        planner=SimpleNamespace(plan=_plan, cache_dir=None),
        researcher=SimpleNamespace(run=_research),
    )
    h = _Harness(
        tmp_path,
        pipeline=pipeline,
        metadata=_base_metadata(),
        repo_files={
            "README.md": "# Auth service\nHandles untrusted requests.\n",
            # Push the sink well beyond the old 3500-character read window.
            "pkg/handler.py": (
                "".join(f"# padding {i:02d} {'x' * 80}\n" for i in range(60))
                + "def route(req):\n"
                "    return handle(req)\n\n\n"
                "def handle(x):\n"
                "    return eval(x)\n"
            ),
            "pkg/routes.py": "from .handler import handle\n\ndef route(req):\n    return handle(req.args['q'])\n",
        },
    )
    try:
        h.fsm.create_task(
            task_id=f"task-{CASE_ID}-scout",
            case_id=CASE_ID,
            role=Role.SCOUT,
            workspace_path=str(h.case_dir),
            idempotency_key="scout:parent",
        )
        lead_task = h.create_running_task(Role.LEAD_ANALYST, "task-context-lead")
        outcome = asyncio.run(h.runner(lead_task))
        assert outcome == TaskStatus.DONE

        repo_dir = h.case_dir / "repo"
        assert (repo_dir / "pkg" / "handler.py").is_file()
        assert not (repo_dir / ".git").exists()
        assert not (repo_dir / "pkg" / "handler.py").is_symlink()

        lead_kwargs = observe["lead_kwargs"]
        code_context = lead_kwargs["code_context"]
        assert "Unified diff from security fix commit" in code_context
        assert "return eval(x)" in code_context
        assert "Repository top-level" in code_context
        assert "README.md" in code_context
        assert "route" in lead_kwargs["caller_context"]
        assert "handle(request.args['q'])" in lead_kwargs["caller_context"]

        saved = json.loads((h.case_dir / "lead_analysis.json").read_text(encoding="utf-8"))
        assert saved["accepted"] is True
        assert saved["brief"] == "Lead brief with concrete sink and callers."
        assert saved["has_repo_checkout"] is True
        saved_tasks = {t.role: t for t in h.store.list_tasks(case_id=CASE_ID)}
        assert saved_tasks[Role.PLANNER].status == TaskStatus.QUEUED

        planner_task = h.start_queued(Role.PLANNER)
        outcome = asyncio.run(h.runner(planner_task))
        assert outcome == TaskStatus.DONE
        planner_case_dir, plan_kwargs = observe["plan_args"]
        assert planner_case_dir == h.case_dir
        assert plan_kwargs["lead"].lead_id == "lead-context"
        assert plan_kwargs["lead_brief"] == "Lead brief with concrete sink and callers."
        assert any("pinned_ref:" in fact for fact in plan_kwargs["environment_facts"])
        assert any("repo/" in fact for fact in plan_kwargs["environment_facts"])

        saved_tasks = {t.role: t for t in h.store.list_tasks(case_id=CASE_ID)}
        assert saved_tasks[Role.RESEARCHER].status == TaskStatus.QUEUED
        researcher_task = h.start_queued(Role.RESEARCHER)
        asyncio.run(h.runner(researcher_task))
        assert observe["researcher_saw_repo"] is True
    finally:
        h.close()


def test_planner_blocks_clearly_when_pinned_source_repo_unavailable(tmp_path: Path) -> None:
    async def _must_not_plan(*_args, **_kwargs):
        raise AssertionError("planner must not call the LLM without a pinned checkout")

    pipeline = SimpleNamespace(
        planner=SimpleNamespace(plan=_must_not_plan, cache_dir=None)
    )
    metadata = _base_metadata()
    metadata["target_asset"] = "https://example.test/unresolvable"
    metadata["evidence"] = {"repo": ""}
    h = _Harness(tmp_path, pipeline=pipeline, metadata=metadata)
    try:
        task = h.create_running_task(Role.PLANNER, "task-planner-blocked")
        outcome = asyncio.run(h.runner(task))
        stored = h.store.get_task(task.task_id)
        assert outcome == TaskStatus.BLOCKED
        assert stored is not None
        assert stored.status == TaskStatus.BLOCKED
        error = stored.last_error or ""
        assert "planner blocked" in error
        assert "pinned source repository checkout unavailable" in error
        assert not (h.case_dir / "repo").exists()
    finally:
        h.close()
