"""Offline tests for automatic remediation queue wiring in the runtime."""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from bounty_hunter import runtime as runtime_module  # noqa: E402
from bounty_hunter.core.config import LoadedConfig  # noqa: E402
from bounty_hunter.core.models import (  # noqa: E402
    CaseRecord,
    ProgramDetail,
    ProgramSummary,
    Role,
    ScopeAsset,
    TaskStatus,
    utc_now,
)
from bounty_hunter.core.state_machine import StateMachine  # noqa: E402
from bounty_hunter.core.store import Store  # noqa: E402
from bounty_hunter.llm.router import LLMRouter  # noqa: E402
from bounty_hunter.platforms.registry import ProgramRegistry  # noqa: E402
from bounty_hunter.roles import finding_packet  # noqa: E402
from bounty_hunter.sandboxes.base import (  # noqa: E402
    CommandResult,
    ExecutionSandbox,
    PreflightResult,
    SandboxSpec,
)
from bounty_hunter.security import remediation, remediation_queue  # noqa: E402
from bounty_hunter.security.remediation import RemediationError  # noqa: E402

_BASE_REMEDIATION_WORKFLOW = remediation.RemediationWorkflow
from bounty_hunter.security.remediation_queue import (  # noqa: E402
    RemediationQueue,
    RemediationQueueError,
    apply_opt_in_from_config,
    build_request_for_finding,
    find_matching_grant,
)

TEST_COMMAND = "python3 -m unittest discover -s fix-test -p 'test_*.py'"
PATCH = """--- a/src/auth.py
+++ b/src/auth.py
@@ -1,2 +1,2 @@
 def allow(user):
-    return True
+    return user == "admin"
"""
ASSET = "https://github.com/acme/auth"
PROGRAM_KEY = "hackerone:acme"
CASE_ID = "case-remediation-runtime"


class _LocalSandbox(ExecutionSandbox):
    """Test-only sandbox that runs one command in the workspace directory."""

    def __init__(self, spec: SandboxSpec) -> None:
        self._spec = spec

    @property
    def spec(self) -> SandboxSpec:
        return self._spec

    @property
    def is_isolated(self) -> bool:
        return True

    def preflight(self) -> PreflightResult:
        return PreflightResult(ok=True, netns="mock-netns", details="ok")

    def execute(self, command: str, *, cwd=None, timeout=None, stdin_data=None) -> CommandResult:
        target = Path(self._spec.workspace or ".")
        proc = subprocess.run(
            ["/bin/sh", "-lc", command],
            cwd=str(target),
            input=stdin_data,
            capture_output=True,
            text=True,
            timeout=timeout or 30,
        )
        return CommandResult(returncode=proc.returncode, output=proc.stdout + proc.stderr)

    def cleanup(self) -> None:
        return None


def _run_git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _make_source(root: Path) -> tuple[Path, Path, str]:
    work = root / "source"
    work.mkdir()
    _run_git(work, "init", "-q")
    _run_git(work, "config", "user.name", "Test")
    _run_git(work, "config", "user.email", "test@example.invalid")
    (work / "src").mkdir()
    (work / "src" / "__init__.py").write_text("", encoding="utf-8")
    (work / "src" / "auth.py").write_text(
        "def allow(user):\n    return True\n", encoding="utf-8"
    )
    (work / "README.md").write_text("demo\n", encoding="utf-8")
    _run_git(work, "add", ".")
    _run_git(work, "commit", "-q", "-m", "initial vulnerable code")
    _run_git(work, "tag", "v1.0")
    sha = _run_git(work, "rev-parse", "HEAD")
    origin = root / "origin.git"
    _run_git(root, "clone", "--bare", "-q", str(work), str(origin))
    return origin, work, sha


def _write_fix_packet(
    finding_dir: Path,
    *,
    finding_id: str = "F-001",
    patch: str = PATCH,
    test_code: str | None = None,
    files_changed: list[str] | None = None,
    test_command: str = TEST_COMMAND,
) -> None:
    finding_dir.mkdir(parents=True, exist_ok=True)
    test_code = test_code or (
        "import unittest\n"
        "from src.auth import allow\n\n"
        "class AuthTest(unittest.TestCase):\n"
        "    def test_guest_denied(self):\n"
        "        self.assertFalse(allow('guest'))\n"
    )
    test_dir = finding_dir / "fix-test"
    test_dir.mkdir(exist_ok=True)
    (test_dir / "test_auth.py").write_text(test_code, encoding="utf-8")
    (finding_dir / "fix.patch").write_text(patch, encoding="utf-8")
    (finding_dir / "fix.json").write_text(
        json.dumps(
            {
                "finding_id": finding_id,
                "pinned_ref": "v1.0",
                "files_changed": files_changed if files_changed is not None else ["src/auth.py"],
                "rationale": "Authorization returned true for every user; require the admin role instead.",
                "before": {"exit_code": 1, "output": "FAIL"},
                "after": {"exit_code": 0, "output": "PASS"},
                "test_command": test_command,
            }
        ),
        encoding="utf-8",
    )


def _grant(origin: Path, sha: str, **overrides) -> dict:
    expires = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
    data = {
        "schema": 1,
        "finding_id": "F-001",
        "owner_approved": True,
        "repo_url": origin.resolve().as_uri(),
        "pinned_commit": sha,
        "base_branch": "main",
        "head_branch": "cybersnipe/fix/F-001",
        "allowed_paths": ["src", "fix-test"],
        "allowed_test_commands": [TEST_COMMAND],
        "test_target_dir": "fix-test",
        "sandbox_profile": "source_python",
        "expires_at": expires,
        "allow_push": False,
        "allow_open_pr": False,
    }
    data.update(overrides)
    return data


def _write_grant(path: Path, data: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def _make_case(tmp: str) -> tuple[Path, Path, Path]:
    root = Path(tmp)
    ws = root / "ws"
    case_dir = ws / "cases" / CASE_ID
    fdir = case_dir / "findings" / "F-001"
    fdir.mkdir(parents=True)
    (fdir / "finding.json").write_text(
        json.dumps(
            {
                "finding_id": "F-001",
                "case_id": CASE_ID,
                "title": "Auth bypass",
                "asset": ASSET,
                "severity": "high",
                "summary": "Auth bypass",
                "confirmed_impact": "impact",
                "reproduction_steps": ["run poc"],
                "evidence": [],
                "duplicate_check": {},
                "bounty_eligible": True,
                "fix_attached": False,
                "created_at": utc_now().isoformat(),
            }
        ),
        encoding="utf-8",
    )
    return ws, case_dir, fdir


def _workflow_factory(counter: dict | None = None):
    def _factory():
        if counter is not None:
            counter["calls"] = counter.get("calls", 0) + 1
        return remediation.RemediationWorkflow(sandbox_factory=_LocalSandbox)

    return _factory


def _all_text(root: Path) -> str:
    chunks: list[str] = []
    for path in sorted(root.rglob("*")):
        if path.is_file() and not path.is_symlink():
            chunks.append(path.read_text(encoding="utf-8", errors="replace"))
    return "\n".join(chunks)


class RemediationQueueTests(unittest.TestCase):
    def test_build_request_for_finding_is_bounded_and_redacted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _ws, case_dir, fdir = _make_case(tmp)
            secret = "ghp_" + "A" * 24
            request = build_request_for_finding(
                case_dir,
                fdir,
                blocker=f"failed with token={secret}",
            )
            self.assertEqual(request.finding_id, "F-001")
            self.assertEqual(request.case_id, CASE_ID)
            self.assertEqual(request.status, "pending")
            self.assertNotIn(secret, request.blocker)
            self.assertIn("<redacted>", request.blocker.lower())

    def test_no_grant_creates_pending_request_idempotently(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws, case_dir, fdir = _make_case(tmp)
            origin, _work, sha = _make_source(Path(tmp))
            _write_fix_packet(fdir)
            queue = RemediationQueue(case_dir, workspace=ws, workflow_factory=_workflow_factory())
            result = queue.process_finding(fdir, finding_id="F-001", case_id=CASE_ID)
            self.assertEqual(result.status, "pending")
            self.assertEqual(result.grant_status, "missing")
            self.assertIn("no matching owner-approved remediation grant", result.reason)
            request_path = case_dir / "remediation" / "F-001" / "request.json"
            result_path = case_dir / "remediation" / "F-001" / "result.json"
            self.assertTrue(request_path.is_file())
            self.assertTrue(result_path.is_file())
            self.assertFalse(
                (case_dir / "remediation" / "F-001" / "report" / "remediation-report.json").exists()
            )
            request_payload = json.loads(request_path.read_text(encoding="utf-8"))
            self.assertEqual(request_payload["status"], "pending")
            self.assertTrue(request_payload["fix_packet"])
            before_request = request_path.read_bytes()
            before_result = result_path.read_bytes()

            # Repeated calls are idempotent: no duplicate requests/results or workflow runs.
            second = queue.process_finding(fdir, finding_id="F-001", case_id=CASE_ID)
            self.assertEqual(second.status, "pending")
            self.assertEqual(request_path.read_bytes(), before_request)
            self.assertEqual(result_path.read_bytes(), before_result)
            self.assertNotIn("cybersnipe/fix/F-001", _run_git(origin, "branch", "--all"))

    def test_dry_run_with_conventional_grant_is_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws, case_dir, fdir = _make_case(tmp)
            origin, _work, sha = _make_source(Path(tmp))
            _write_fix_packet(fdir)
            _write_grant(
                case_dir / "remediation" / "grants" / "F-001.json",
                _grant(origin, sha),
            )
            counter: dict = {}
            queue = RemediationQueue(
                case_dir,
                workspace=ws,
                workflow_factory=_workflow_factory(counter),
            )
            result = queue.process_finding(fdir, finding_id="F-001", case_id=CASE_ID)
            self.assertEqual(result.status, "processed")
            self.assertEqual(result.grant_status, "matched")
            self.assertTrue(result.outcome["dry_run"])
            self.assertFalse(result.outcome["applied"])
            self.assertFalse(result.outcome["pushed"])
            self.assertEqual(result.outcome["after_exit_code"], 0)
            self.assertTrue(result.outcome["report_path"])
            self.assertEqual(counter["calls"], 1)
            report_path = (
                case_dir / "remediation" / "F-001" / "report" / "remediation-report.json"
            )
            self.assertTrue(report_path.is_file())
            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(report["finding_id"], "F-001")
            request = json.loads(
                (case_dir / "remediation" / "F-001" / "request.json").read_text(encoding="utf-8")
            )
            self.assertEqual(request["status"], "processed")
            self.assertEqual(request["outcome"]["dry_run"], True)
            self.assertNotIn("cybersnipe/fix/F-001", _run_git(origin, "branch", "--all"))

            report_bytes = report_path.read_bytes()
            second = queue.process_finding(fdir, finding_id="F-001", case_id=CASE_ID)
            self.assertEqual(second.status, "processed")
            self.assertEqual(counter["calls"], 1)
            self.assertEqual(report_path.read_bytes(), report_bytes)

            # Explicit grant lookup also finds the conventional grant.
            match = find_matching_grant(
                "F-001", workspace=ws, case_dir=case_dir
            )
            self.assertEqual(match.status, "matched")
            self.assertIsNotNone(match.grant)
            self.assertTrue(match.grant.owner_approved)

    def test_apply_opt_in_pushes_only_when_grant_permits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            origin, _work, sha = _make_source(root)

            # Case 1: apply=True but grant does not allow push -> still dry-run.
            ws1 = root / "ws1"
            case1 = ws1 / "cases" / CASE_ID
            fdir1 = case1 / "findings" / "F-001"
            fdir1.mkdir(parents=True)
            _write_fix_packet(fdir1)
            _write_grant(
                case1 / "remediation" / "grants" / "F-001.json",
                _grant(origin, sha, allow_push=False),
            )
            q1 = RemediationQueue(case1, workspace=ws1, workflow_factory=_workflow_factory())
            r1 = q1.process_finding(fdir1, finding_id="F-001", apply=True)
            self.assertEqual(r1.status, "processed")
            self.assertTrue(r1.outcome["dry_run"])
            self.assertFalse(r1.outcome["pushed"])
            self.assertNotIn("cybersnipe/fix/F-001", _run_git(origin, "branch", "--all"))

            # Case 2: apply=True and grant allows push -> local bare remote gets branch.
            ws2 = root / "ws2"
            case2 = ws2 / "cases" / CASE_ID
            fdir2 = case2 / "findings" / "F-001"
            fdir2.mkdir(parents=True)
            _write_fix_packet(fdir2)
            _write_grant(
                case2 / "remediation" / "grants" / "F-001.json",
                _grant(origin, sha, allow_push=True),
            )
            q2 = RemediationQueue(case2, workspace=ws2, workflow_factory=_workflow_factory())
            r2 = q2.process_finding(fdir2, finding_id="F-001", apply=True)
            self.assertEqual(r2.status, "processed")
            self.assertFalse(r2.outcome["dry_run"])
            self.assertTrue(r2.outcome["applied"])
            self.assertTrue(r2.outcome["pushed"])
            remote_sha = _run_git(origin, "rev-parse", "refs/heads/cybersnipe/fix/F-001")
            self.assertEqual(remote_sha, r2.outcome["commit_sha"])

    def test_expired_mismatch_invalid_and_untrusted_grants_block(self) -> None:
        expired_at = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
        cases = [
            (
                "expired",
                lambda origin, sha: _grant(origin, sha, expires_at=expired_at),
                None,
            ),
            (
                "mismatch",
                lambda origin, sha: _grant(origin, sha, finding_id="F-002"),
                "explicit",
            ),
            (
                "invalid",
                lambda origin, sha: _grant(origin, sha, owner_approved=False),
                None,
            ),
        ]
        for label, make_grant, placement in cases:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as tmp:
                    ws, case_dir, fdir = _make_case(tmp)
                    origin, _work, sha = _make_source(Path(tmp))
                    _write_fix_packet(fdir)
                    data = make_grant(origin, sha)
                    if placement == "explicit":
                        grant_path = _write_grant(ws / "grants" / "F-002.json", data)
                    else:
                        grant_path = _write_grant(
                            case_dir / "remediation" / "grants" / "F-001.json", data
                        )
                    counter: dict = {}
                    queue = RemediationQueue(
                        case_dir,
                        workspace=ws,
                        workflow_factory=_workflow_factory(counter),
                    )
                    result = queue.process_finding(
                        fdir,
                        finding_id="F-001",
                        grant_path=grant_path if placement == "explicit" else None,
                    )
                    self.assertEqual(result.status, "blocked", result)
                    self.assertEqual(result.grant_status, label)
                    self.assertTrue(result.blocker)
                    self.assertEqual(counter.get("calls", 0), 0)
                    request = json.loads(
                        (case_dir / "remediation" / "F-001" / "request.json").read_text(
                            encoding="utf-8"
                        )
                    )
                    self.assertEqual(request["status"], "blocked")
                    self.assertEqual(request["grant_status"], label)
                    # A blocked request is terminal and idempotent.
                    again = queue.process_finding(
                        fdir,
                        finding_id="F-001",
                        grant_path=grant_path if placement == "explicit" else None,
                    )
                    self.assertEqual(again.status, "blocked")
                    self.assertEqual(counter.get("calls", 0), 0)

    def test_invalid_grant_secret_is_redacted_from_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws, case_dir, fdir = _make_case(tmp)
            origin, _work, sha = _make_source(Path(tmp))
            _write_fix_packet(fdir)
            secret = "ghp_" + "B" * 24
            _write_grant(
                case_dir / "remediation" / "grants" / "F-001.json",
                _grant(origin, sha, sandbox_profile=secret),
            )
            queue = RemediationQueue(case_dir, workspace=ws)
            result = queue.process_finding(fdir, finding_id="F-001")
            self.assertEqual(result.status, "blocked")
            self.assertEqual(result.grant_status, "invalid")
            self.assertNotIn(secret, result.blocker)
            self.assertNotIn(secret, _all_text(case_dir / "remediation" / "F-001"))

    def test_explicit_grant_outside_boundary_and_symlink_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ws, case_dir, fdir = _make_case(tmp)
            origin, _work, sha = _make_source(root)
            _write_fix_packet(fdir)
            outside = _write_grant(root / "outside-grant.json", _grant(origin, sha))
            queue = RemediationQueue(case_dir, workspace=ws)
            result = queue.process_finding(
                fdir, finding_id="F-001", grant_path=outside
            )
            self.assertEqual(result.status, "blocked")
            self.assertEqual(result.grant_status, "invalid")
            self.assertIn("outside", result.blocker.lower())

            # Symlink grant file in conventional directory must fail closed.
            ws2 = root / "ws2"
            case2 = ws2 / "cases" / CASE_ID
            fdir2 = case2 / "findings" / "F-001"
            fdir2.mkdir(parents=True)
            _write_fix_packet(fdir2)
            grants_dir = case2 / "remediation" / "grants"
            grants_dir.mkdir(parents=True)
            os.symlink(outside, grants_dir / "F-001.json")
            queue2 = RemediationQueue(case2, workspace=ws2)
            result2 = queue2.process_finding(fdir2, finding_id="F-001")
            self.assertEqual(result2.status, "blocked")
            self.assertEqual(result2.grant_status, "invalid")
            self.assertIn("symlink", result2.blocker.lower())

    def test_queue_refuses_symlink_storage_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ws, case_dir, fdir = _make_case(tmp)
            _write_fix_packet(fdir)
            outside = root / "outside-remediation"
            outside.mkdir()
            os.symlink(outside, case_dir / "remediation")
            queue = RemediationQueue(case_dir, workspace=ws)
            with self.assertRaises(RemediationQueueError):
                queue.process_finding(fdir, finding_id="F-001")
            self.assertEqual(list(outside.iterdir()), [])

    def test_apply_opt_in_config_defaults_false(self) -> None:
        self.assertFalse(apply_opt_in_from_config(SimpleNamespace(pipeline={})))
        self.assertFalse(
            apply_opt_in_from_config(
                SimpleNamespace(pipeline={"remediation": {"auto_apply": "true"}})
            )
        )
        self.assertFalse(
            apply_opt_in_from_config(
                SimpleNamespace(pipeline={"remediation": {"auto_apply": 1}})
            )
        )
        self.assertTrue(
            apply_opt_in_from_config(
                SimpleNamespace(pipeline={"remediation": {"auto_apply": True}})
            )
        )
        self.assertTrue(
            apply_opt_in_from_config(
                SimpleNamespace(pipeline={"remediation_auto_apply": True})
            )
        )


class _StubRunner:
    def __init__(self, *, result=None, exc: BaseException | None = None) -> None:
        self.result = result
        self.exc = exc
        self.calls: list[tuple[tuple, dict]] = []

    async def run(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        if self.exc is not None:
            raise self.exc
        return self.result


class _FakeProxy:
    def ensure_proxy(self, case_dir: Path, *, scope_path: Path, state_dir: Path):
        return True, "ok"

    def stop_proxy(self, case_dir: Path, *, state_dir: Path) -> None:
        return None


def _program() -> ProgramDetail:
    now = utc_now()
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
                ref="v1.0",
                bounty_eligible=True,
            ),
        ),
        verified_at=now,
        scope_hash="scope-hash-acme",
    )


class _RuntimeHarness:
    def __init__(
        self,
        tmp: str,
        *,
        pipeline: object,
        pipeline_config: dict | None = None,
        metadata: dict | None = None,
        with_finding: bool = True,
    ) -> None:
        self.ws = Path(tmp) / "ws"
        self.ws.mkdir(parents=True)
        self.case_dir = self.ws / "cases" / CASE_ID
        self.case_dir.mkdir(parents=True)
        self.store = Store(self.ws / "state" / "pipeline.db")
        self.fsm = StateMachine(self.store, scope_age=timedelta(hours=12))
        now = utc_now()
        self.store.upsert_program(_program())
        base_metadata = {
            "program_key": PROGRAM_KEY,
            "lead_id": "lead-runtime-remediation",
            "target_asset": ASSET,
            "asset_type": "source",
            "pinned_ref": "v1.0",
            "researcher_family": "llama_cpp",
        }
        if metadata is not None:
            base_metadata.update(metadata)
        self.store.upsert_case(
            CaseRecord(
                case_id=CASE_ID,
                program_key=PROGRAM_KEY,
                workspace_path=str(self.case_dir),
                scope_hash="scope-hash-acme",
                status="active",
                metadata=base_metadata,
                created_at=now,
                updated_at=now,
            )
        )
        if with_finding:
            self._write_finding()
        cfg = LoadedConfig(
            workspace=self.ws,
            config_dir=self.ws / "config",
            pipeline=dict(pipeline_config or {}),
            routing={},
            platforms={},
        )
        with mock.patch.object(runtime_module, "PipelineRunner", return_value=pipeline):
            self.runner = runtime_module._build_task_runner(
                self.ws,
                self.store,
                self.fsm,
                cfg,
                router=LLMRouter({}, {}),
                registry=ProgramRegistry(),
                proxy_mod=_FakeProxy(),
            )

    def _write_finding(self) -> None:
        fdir = self.case_dir / "findings" / "F-001"
        (fdir / "evidence").mkdir(parents=True)
        (fdir / "evidence" / "poc.txt").write_text("confirmed\n", encoding="utf-8")
        finding = {
            "finding_id": "F-001",
            "case_id": CASE_ID,
            "title": "Auth bypass in handler",
            "asset": ASSET,
            "scope_entry": ASSET,
            "severity": "high",
            "summary": "Auth bypass in handler",
            "confirmed_impact": "impact",
            "reproduction_steps": ["run the PoC"],
            "evidence": ["evidence/poc.txt"],
            "duplicate_check": {
                "status": "completed",
                "queries": ["auth bypass"],
                "sources": "offline fixture",
                "results": "no matches",
            },
            "bounty_eligible": True,
            "fix_attached": False,
            "created_at": utc_now().isoformat(),
        }
        (fdir / "finding.json").write_text(json.dumps(finding), encoding="utf-8")

    def _ensure_task(self, role: Role, task_id: str, parent_id=None) -> object:
        existing = self.store.get_task(task_id)
        if existing is not None:
            return existing
        return self.fsm.create_task(
            task_id=task_id,
            case_id=CASE_ID,
            role=role,
            workspace_path=str(self.case_dir),
            parent_id=parent_id,
            idempotency_key=f"{role.value}:{task_id}",
        )

    def running_task(self, role: Role, task_id: str) -> object:
        parent_id = None
        if role == Role.RESEARCHER:
            scout = self._ensure_task(Role.SCOUT, f"task-{CASE_ID}-scout")
            parent_id = scout.task_id
        elif role == Role.REVIEWER:
            scout = self._ensure_task(Role.SCOUT, f"task-{CASE_ID}-scout")
            researcher = self._ensure_task(
                Role.RESEARCHER,
                f"task-{CASE_ID}-researcher",
                parent_id=scout.task_id,
            )
            parent_id = researcher.task_id
        task = self.fsm.create_task(
            task_id=task_id,
            case_id=CASE_ID,
            role=role,
            workspace_path=str(self.case_dir),
            parent_id=parent_id,
            idempotency_key=f"{role.value}:{task_id}",
        )
        for status, kwargs in (
            (TaskStatus.QUEUED, {}),
            (TaskStatus.PROVISIONING, {}),
            (TaskStatus.READY, {}),
            (TaskStatus.RUNNING, {"worker_pid": 1}),
        ):
            task = self.fsm.transition(task.task_id, status, **kwargs)
        return task

    def close(self) -> None:
        self.store.close()


class RuntimeRemediationWiringTests(unittest.TestCase):
    def test_researcher_confirmed_creates_pending_remediation_request(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            runner = SimpleNamespace(
                researcher=_StubRunner(
                    result=SimpleNamespace(
                        finding_confirmed=True,
                        evidence_refs=["evidence/poc.txt"],
                        status="confirmed",
                    )
                )
            )
            h = _RuntimeHarness(tmp, pipeline=runner, with_finding=False)
            try:
                (h.case_dir / "evidence").mkdir(parents=True)
                (h.case_dir / "evidence" / "poc.txt").write_text(
                    "confirmed\n", encoding="utf-8"
                )
                (h.case_dir / "repo").mkdir(parents=True)
                task = h.running_task(Role.RESEARCHER, "task-researcher-confirmed")
                outcome = asyncio.run(h.runner(task))
                self.assertEqual(outcome, TaskStatus.TRIAGE)
                tasks = {t.role: t for t in h.store.list_tasks(case_id=CASE_ID)}
                self.assertIn(Role.FIXER, tasks)
                self.assertEqual(tasks[Role.FIXER].status, TaskStatus.QUEUED)
                request_path = (
                    h.case_dir / "remediation" / "F-001" / "request.json"
                )
                self.assertTrue(request_path.is_file())
                request = json.loads(request_path.read_text(encoding="utf-8"))
                self.assertEqual(request["status"], "pending")
                self.assertEqual(request["grant_status"], "missing")
                self.assertFalse(request["fix_packet"])
            finally:
                h.close()

    def test_fixer_stage_processes_dry_run_and_queues_report_writer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            origin, _work, sha = _make_source(root)

            class _FixerStub:
                def __init__(self) -> None:
                    self.calls: list[tuple[tuple, dict]] = []

                async def run(self, finding_dir, **kwargs):
                    self.calls.append(((finding_dir,), kwargs))
                    _write_fix_packet(Path(finding_dir))
                    return SimpleNamespace(skipped_reason="", applied=True)

            fixer = _FixerStub()
            h = _RuntimeHarness(tmp, pipeline=SimpleNamespace(fixer=fixer))
            try:
                (h.case_dir / "repo").mkdir(parents=True)
                # Grant allows push, but runtime config default auto_apply is false.
                _write_grant(
                    h.case_dir / "remediation" / "grants" / "F-001.json",
                    _grant(origin, sha, allow_push=True),
                )
                task = h.running_task(Role.FIXER, "task-fixer-dry-run")
                with mock.patch.object(
                    remediation,
                    "RemediationWorkflow",
                    lambda **kw: _real_workflow(),
                ):
                    outcome = asyncio.run(h.runner(task))
                stored = h.store.get_task(task.task_id)
                self.assertEqual(outcome, TaskStatus.DONE)
                self.assertIsNotNone(stored)
                err = stored.last_error or ""
                self.assertIn("remediation processed (dry-run)", err)
                tasks = {t.role: t for t in h.store.list_tasks(case_id=CASE_ID)}
                self.assertIn(Role.REPORT_WRITER, tasks)
                self.assertEqual(tasks[Role.REPORT_WRITER].status, TaskStatus.QUEUED)
                self.assertEqual(tasks[Role.REPORT_WRITER].parent_id, task.task_id)
                result = json.loads(
                    (
                        h.case_dir
                        / "remediation"
                        / "F-001"
                        / "result.json"
                    ).read_text(encoding="utf-8")
                )
                self.assertEqual(result["status"], "processed")
                self.assertTrue(result["outcome"]["dry_run"])
                self.assertFalse(result["outcome"]["pushed"])
                self.assertNotIn(
                    "cybersnipe/fix/F-001", _run_git(origin, "branch", "--all")
                )
                events = h.store.conn.execute(
                    "SELECT kind FROM task_events WHERE task_id = ?",
                    (task.task_id,),
                ).fetchall()
                self.assertIn("remediation_processed", [row["kind"] for row in events])
            finally:
                h.close()

    def test_fixer_stage_applies_only_with_auto_apply_and_push_grant(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            origin, _work, sha = _make_source(root)

            class _FixerStub:
                async def run(self, finding_dir, **kwargs):
                    _write_fix_packet(Path(finding_dir))
                    return SimpleNamespace(skipped_reason="", applied=True)

            h = _RuntimeHarness(
                tmp,
                pipeline=SimpleNamespace(fixer=_FixerStub()),
                pipeline_config={"remediation": {"auto_apply": True}},
            )
            try:
                (h.case_dir / "repo").mkdir(parents=True)
                _write_grant(
                    h.case_dir / "remediation" / "grants" / "F-001.json",
                    _grant(origin, sha, allow_push=True, allow_open_pr=False),
                )
                task = h.running_task(Role.FIXER, "task-fixer-auto-apply")
                with mock.patch.object(
                    remediation,
                    "RemediationWorkflow",
                    lambda **kw: _real_workflow(),
                ):
                    outcome = asyncio.run(h.runner(task))
                self.assertEqual(outcome, TaskStatus.DONE)
                result = json.loads(
                    (h.case_dir / "remediation" / "F-001" / "result.json").read_text(
                        encoding="utf-8"
                    )
                )
                self.assertEqual(result["status"], "processed")
                self.assertFalse(result["outcome"]["dry_run"])
                self.assertTrue(result["outcome"]["applied"])
                self.assertTrue(result["outcome"]["pushed"])
                remote_sha = _run_git(origin, "rev-parse", "refs/heads/cybersnipe/fix/F-001")
                self.assertEqual(remote_sha, result["outcome"]["commit_sha"])
            finally:
                h.close()

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            origin, _work, sha = _make_source(root)

            class _FixerStubNoPush:
                async def run(self, finding_dir, **kwargs):
                    _write_fix_packet(Path(finding_dir))
                    return SimpleNamespace(skipped_reason="", applied=True)

            h = _RuntimeHarness(
                tmp,
                pipeline=SimpleNamespace(fixer=_FixerStubNoPush()),
                pipeline_config={"remediation": {"auto_apply": True}},
            )
            try:
                (h.case_dir / "repo").mkdir(parents=True)
                _write_grant(
                    h.case_dir / "remediation" / "grants" / "F-001.json",
                    _grant(origin, sha, allow_push=False),
                )
                task = h.running_task(Role.FIXER, "task-fixer-auto-apply-no-push")
                with mock.patch.object(
                    remediation,
                    "RemediationWorkflow",
                    lambda **kw: _real_workflow(),
                ):
                    outcome = asyncio.run(h.runner(task))
                self.assertEqual(outcome, TaskStatus.DONE)
                result = json.loads(
                    (h.case_dir / "remediation" / "F-001" / "result.json").read_text(
                        encoding="utf-8"
                    )
                )
                self.assertEqual(result["status"], "processed")
                self.assertTrue(result["outcome"]["dry_run"])
                self.assertFalse(result["outcome"]["pushed"])
                self.assertNotIn(
                    "cybersnipe/fix/F-001", _run_git(origin, "branch", "--all")
                )
            finally:
                h.close()

    def test_fixer_stage_records_blocked_grant_and_still_queues_report_writer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            origin, _work, sha = _make_source(root)

            class _FixerStub:
                async def run(self, finding_dir, **kwargs):
                    _write_fix_packet(Path(finding_dir))
                    return SimpleNamespace(skipped_reason="", applied=True)

            h = _RuntimeHarness(tmp, pipeline=SimpleNamespace(fixer=_FixerStub()))
            try:
                (h.case_dir / "repo").mkdir(parents=True)
                expired = (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat()
                _write_grant(
                    h.case_dir / "remediation" / "grants" / "F-001.json",
                    _grant(origin, sha, expires_at=expired),
                )
                task = h.running_task(Role.FIXER, "task-fixer-blocked")
                outcome = asyncio.run(h.runner(task))
                self.assertEqual(outcome, TaskStatus.DONE)
                stored = h.store.get_task(task.task_id)
                self.assertIn("remediation blocked", stored.last_error or "")
                self.assertIn("expired", stored.last_error or "")
                tasks = {t.role: t for t in h.store.list_tasks(case_id=CASE_ID)}
                self.assertEqual(tasks[Role.REPORT_WRITER].status, TaskStatus.QUEUED)
                result = json.loads(
                    (
                        h.case_dir / "remediation" / "F-001" / "result.json"
                    ).read_text(encoding="utf-8")
                )
                self.assertEqual(result["status"], "blocked")
                self.assertEqual(result["grant_status"], "expired")
                events = h.store.conn.execute(
                    "SELECT kind FROM task_events WHERE task_id = ?",
                    (task.task_id,),
                ).fetchall()
                self.assertIn("remediation_blocked", [row["kind"] for row in events])
            finally:
                h.close()

    def test_fixer_skip_preserves_reason_and_creates_pending_request(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixer = _StubRunner(exc=AssertionError("fixer must not run without repo/pin"))
            h = _RuntimeHarness(tmp, pipeline=SimpleNamespace(fixer=fixer))
            try:
                task = h.running_task(Role.FIXER, "task-fixer-skip")
                outcome = asyncio.run(h.runner(task))
                self.assertEqual(outcome, TaskStatus.DONE)
                stored = h.store.get_task(task.task_id)
                err = stored.last_error or ""
                self.assertIn("fixer skipped", err)
                self.assertIn("continuing to report writer", err)
                self.assertEqual(fixer.calls, [])
                tasks = {t.role: t for t in h.store.list_tasks(case_id=CASE_ID)}
                self.assertEqual(tasks[Role.REPORT_WRITER].status, TaskStatus.QUEUED)
                request = json.loads(
                    (
                        h.case_dir / "remediation" / "F-001" / "request.json"
                    ).read_text(encoding="utf-8")
                )
                self.assertEqual(request["status"], "pending")
                self.assertFalse(request["fix_packet"])
            finally:
                h.close()

    def test_reviewer_pass_processes_late_fix_packet_idempotently(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            origin, _work, sha = _make_source(root)

            class _ReviewerStub:
                def __init__(self) -> None:
                    self.calls: list[tuple[tuple, dict]] = []

                async def run(self, *args, **kwargs):
                    self.calls.append((args, kwargs))
                    return SimpleNamespace(verdict="pass", review_record={})

            reviewer = _ReviewerStub()
            h = _RuntimeHarness(
                tmp,
                pipeline=SimpleNamespace(reviewer=reviewer),
                pipeline_config={"remediation": {"auto_apply": False}},
            )
            try:
                fdir = h.case_dir / "findings" / "F-001"
                _write_fix_packet(fdir)
                _write_grant(
                    h.case_dir / "remediation" / "grants" / "F-001.json",
                    _grant(origin, sha, allow_push=True),
                )
                task = h.running_task(Role.REVIEWER, "task-reviewer-late-fix")
                with mock.patch.object(
                    remediation,
                    "RemediationWorkflow",
                    lambda **kw: _real_workflow(),
                ):
                    outcome = asyncio.run(h.runner(task))
                self.assertEqual(outcome, TaskStatus.DONE)
                self.assertEqual(len(reviewer.calls), 1)
                result = json.loads(
                    (
                        h.case_dir / "remediation" / "F-001" / "result.json"
                    ).read_text(encoding="utf-8")
                )
                self.assertEqual(result["status"], "processed")
                self.assertTrue(result["outcome"]["dry_run"])
                self.assertFalse(result["outcome"]["pushed"])
                self.assertNotIn(
                    "cybersnipe/fix/F-001", _run_git(origin, "branch", "--all")
                )
                tasks = {t.role: t for t in h.store.list_tasks(case_id=CASE_ID)}
                self.assertEqual(tasks[Role.SUBMITTER].status, TaskStatus.QUEUED)
            finally:
                h.close()


def _real_workflow():
    # Captures the original class so monkeypatch.object(remediation, ...) cannot recurse.
    return _BASE_REMEDIATION_WORKFLOW(sandbox_factory=_LocalSandbox)


if __name__ == "__main__":
    unittest.main()
