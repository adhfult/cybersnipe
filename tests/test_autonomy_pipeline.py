"""Offline tests for the autonomous campaign integration and role task runner."""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import os
import sqlite3
import subprocess
from dataclasses import replace
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence
from unittest import mock

import pytest

from bounty_hunter import campaign, cli
from bounty_hunter.core import env as env_module
from bounty_hunter.core.checklist import HypothesisChecklist
from bounty_hunter.core.config import load_workspace_config
from bounty_hunter.core.models import (
    CaseRecord,
    Hypothesis,
    Role,
    TaskStatus,
)
from bounty_hunter.core.orchestrator import Orchestrator
from bounty_hunter.core.policy import limits
from bounty_hunter.core.state_machine import StateMachine
from bounty_hunter.core.store import Store
from bounty_hunter.harnesses import native as native_module
from bounty_hunter.harnesses.native import NATIVE_TOOLS, NativeHarness
from bounty_hunter.llm.providers.base import LLMProvider
from bounty_hunter.llm.router import LLMRouter, RouteCandidate
from bounty_hunter.llm.types import ChatMessage, Completion, LLMRoute, ToolCall, ToolDef
from bounty_hunter.platforms.duplicates import DuplicateSearchReport, DuplicateSearchService
from bounty_hunter.roles import finding_packet
from bounty_hunter.security import contracts
from bounty_hunter.roles import fixer as fixer_module
from bounty_hunter.roles import reviewer as reviewer_module
from bounty_hunter.sandboxes.base import CommandResult, ExecutionSandbox, PreflightResult, SandboxSpec

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "platforms"


class _ScriptedLLMProvider(LLMProvider):
    def __init__(
        self,
        *,
        name: str,
        family: str,
        responses: Sequence[Completion] = (),
        local: bool = True,
    ) -> None:
        self._name = name
        self._family = family
        self._responses = list(responses)
        self._local = local
        self.calls: list[dict[str, Any]] = []

    @property
    def provider_name(self) -> str:
        return self._name

    @property
    def family(self) -> str:
        return self._family

    @property
    def is_local(self) -> bool:
        return self._local

    async def health_check(self) -> bool:
        return True

    async def complete(
        self,
        messages: Sequence[ChatMessage],
        tools: Sequence[ToolDef] = (),
        *,
        model: str,
        temperature: float = 0.1,
        max_tokens: Optional[int] = None,
        response_format: Optional[Mapping[str, Any]] = None,
        extra_headers: Optional[Mapping[str, str]] = None,
        metadata: Optional[Mapping[str, Any]] = None,
    ) -> Completion:
        self.calls.append(
            {
                "messages": list(messages),
                "tools": list(tools),
                "model": model,
                "response_format": response_format,
            }
        )
        if not self._responses:
            return Completion(content="done", model=model, provider=self._name, family=self._family)
        comp = self._responses.pop(0)
        return Completion(
            content=comp.content,
            tool_calls=comp.tool_calls,
            finish_reason=comp.finish_reason,
            model=comp.model or model,
            provider=comp.provider or self._name,
            family=comp.family or self._family,
            usage=comp.usage,
        )


class _LocalCaseSandbox(ExecutionSandbox):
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

    def execute(
        self,
        command: str,
        *,
        cwd: Optional[str] = None,
        timeout: Optional[int] = None,
        stdin_data: Optional[str] = None,
    ) -> CommandResult:
        target_cwd = self.spec.workspace or self.spec.case_dir
        if cwd and Path(cwd).is_dir():
            run_cwd = cwd
        elif target_cwd and Path(target_cwd).is_dir():
            run_cwd = str(target_cwd)
        else:
            run_cwd = None
        proc = subprocess.run(
            ["/bin/sh", "-lc", command],
            cwd=run_cwd,
            input=stdin_data,
            capture_output=True,
            text=True,
            timeout=timeout or 30,
        )
        return CommandResult(returncode=proc.returncode, output=proc.stdout + proc.stderr)

    def cleanup(self) -> None:
        return None


class _FakeProxy:
    def ensure_proxy(self, case_dir: Path, *, scope_path: Path, state_dir: Path):
        return True, "ok"

    def stop_proxy(self, case_dir: Path, *, state_dir: Path) -> None:
        return None


def _setup_workspace(tmp_path: Path) -> Path:
    ws = tmp_path / "workspace"
    with contextlib.redirect_stdout(io.StringIO()):
        rc = cli.main(["setup", "--workspace", str(ws), "--json"])
    assert rc == 0
    return ws


def _load_fixture(name: str) -> Any:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def _build_offline_registry():
    from bounty_hunter.platforms import HuntrAdapter, IntigritiAdapter, ProgramRegistry

    huntr_cat = _load_fixture("huntr_catalog.json")
    ig_progs = _load_fixture("intigriti_programs.json")

    def huntr_fetch(url: str, *, method: str = "GET", headers=None, json_body=None, timeout: float = 20.0):
        if "huntr.com" in url:
            return 200, json.dumps(huntr_cat)
        return 404, "{}"

    def ig_fetch(url: str, *, method: str = "GET", headers=None, json_body=None, timeout: float = 20.0):
        if "api.intigriti.com" in url:
            return 200, json.dumps(ig_progs)
        return 404, "{}"

    reg = ProgramRegistry()
    reg.register(HuntrAdapter(fetcher=huntr_fetch), enabled=True)
    reg.register(IntigritiAdapter(fetcher=ig_fetch), enabled=True)
    return reg


def _make_vuln_repo(repo_dir: Path) -> Path:
    pkg = repo_dir / "infer_pkg"
    pkg.mkdir(parents=True, exist_ok=True)
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "loader.py").write_text(
        "from pathlib import Path\n\n\n"
        "def resolve_model_path(base_dir: str, rel_path: str) -> Path:\n"
        "    return Path(base_dir) / rel_path\n",
        encoding="utf-8",
    )
    tests_dir = repo_dir / "tests"
    tests_dir.mkdir(exist_ok=True)
    (tests_dir / "test_loader.py").write_text(
        "import unittest\n"
        "from infer_pkg.loader import resolve_model_path\n\n"
        "class ExistingTests(unittest.TestCase):\n"
        "    def test_valid_relative(self):\n"
        "        p = resolve_model_path('/tmp/models', 'weights.safetensors')\n"
        "        self.assertTrue(str(p).endswith('weights.safetensors'))\n",
        encoding="utf-8",
    )
    return repo_dir


def _write_scope(case_dir: Path, *, asset: str = "https://github.com/ml-org/inference") -> None:
    scope = {
        "platform": "huntr",
        "handle": "ml-inference",
        "program_key": "huntr:ml-inference",
        "status": "active",
        "allow_active_testing": False,
        "program_name": "ML Inference",
        "program_url": "https://huntr.com/repos/ml-org/inference",
        "policy_url": "https://huntr.com/repos/ml-org/inference",
        "cash_paying": True,
        "cash_bounty_verified": True,
        "policy_evidence": "Cash rewards up to $4500",
        "verified_at": "2026-12-29T00:00:00+00:00",
        "in_scope": [],
        "out_of_scope": [],
        "rate_limits": {},
        "notes": "source-only test",
        "source_assets": [{"url": asset, "ref": "v1.4.2", "bounty_eligible": True}],
    }
    (case_dir / "scope.json").write_text(json.dumps(scope), encoding="utf-8")


# ---------------------------------------------------------------------------
# Workspace .env loader and CLI env fail-closed behavior
# ---------------------------------------------------------------------------


def test_parse_env_file_and_load_precedence(tmp_path: Path) -> None:
    parsed = env_module.parse_env_file(
        "# comment\n"
        "export FOO=bar\n"
        "QUOTED=\"hello \\\"world\\\"\"\n"
        "SINGLE='literal $VALUE'\n"
        "EMPTY=\n"
        "INVALID-KEY=ignored\n"
        "no_equals_line\n"
    )
    assert parsed == {
        "FOO": "bar",
        "QUOTED": 'hello "world"',
        "SINGLE": "literal $VALUE",
        "EMPTY": "",
    }

    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / ".env").write_text("FOO=from_file\nBAR=added\nEMPTY=\n", encoding="utf-8")
    target = {"FOO": "from_env", "EMPTY": ""}
    loaded = env_module.load_workspace_env(ws, environ=target)
    assert target == {"FOO": "from_env", "EMPTY": "", "BAR": "added"}
    assert loaded == {"BAR": "added"}


def test_workspace_env_fails_closed_for_unsafe_inputs(tmp_path: Path) -> None:
    missing = tmp_path / "missing"
    assert env_module.read_workspace_env(missing) == {}
    assert not missing.exists()

    ws = tmp_path / "ws"
    ws.mkdir()
    outside = tmp_path / "outside.env"
    outside.write_text("SECRET=value\n", encoding="utf-8")
    os.symlink(outside, ws / ".env")
    with pytest.raises(ValueError):
        env_module.read_workspace_env(ws)
    (ws / ".env").unlink()

    (ws / ".env").write_bytes(b"\xff\xfe\x00")
    with pytest.raises(ValueError):
        env_module.read_workspace_env(ws)
    (ws / ".env").unlink()

    (ws / ".env").write_bytes(b"A=" + b"x" * (env_module.MAX_ENV_BYTES + 1))
    with pytest.raises(ValueError):
        env_module.read_workspace_env(ws)
    (ws / ".env").unlink()

    (ws / ".env").mkdir()
    with pytest.raises(ValueError):
        env_module.read_workspace_env(ws)
    (ws / ".env").rmdir()

    link_ws = tmp_path / "link-ws"
    os.symlink(ws, link_ws)
    with pytest.raises(ValueError):
        env_module.read_workspace_env(link_ws)


def test_cli_invalid_env_fails_closed_without_creating_state(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / ".env").write_bytes(b"\xff\xfe\x00")
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = cli.main(["status", "--workspace", str(ws), "--json"])
    assert rc == 1
    assert json.loads(out.getvalue()) == {"error": "invalid_env"}
    assert not (ws / "state").exists()


def test_setup_creates_env_example_but_never_dotenv(tmp_path: Path) -> None:
    ws = _setup_workspace(tmp_path)
    assert (ws / ".env.example").is_file()
    assert not (ws / ".env").exists()
    cfg = load_workspace_config(ws, allow_example_fallback=False)
    pipe = cfg.pipeline["pipeline"]
    assert pipe["dispatch_enabled"] is False
    assert pipe["cron_paused"] is True
    assert pipe["allow_active_testing_default"] is False


# ---------------------------------------------------------------------------
# CLI campaign and read-only status contracts
# ---------------------------------------------------------------------------


def test_cli_campaign_mutual_exclusion_and_mocked_enable_once(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = cli.main(["campaign", "--workspace", str(ws), "--enable", "--disable", "--json"])
    assert rc == 1
    result = json.loads(out.getvalue())
    assert result["ok"] is False
    assert "mutually exclusive" in result["error"]

    mocked_result = {
        "ok": True,
        "status": "completed",
        "cycles": 1,
        "last_cycle": {"cycle": 1},
    }
    out = io.StringIO()
    with mock.patch.object(campaign, "run_campaign", return_value=mocked_result) as run_mock:
        with contextlib.redirect_stdout(out):
            rc = cli.main(
                [
                    "campaign",
                    "--workspace",
                    str(ws),
                    "--enable",
                    "--once",
                    "--interval",
                    "2.5",
                    "--fixtures-dir",
                    str(FIXTURES),
                    "--max-leads",
                    "3",
                    "--json",
                ]
            )
    assert rc == 0
    assert json.loads(out.getvalue()) == mocked_result
    kwargs = run_mock.call_args.kwargs
    assert run_mock.call_args.args == (ws.resolve(),)
    assert kwargs == {
        "once": True,
        "interval": 2.5,
        "enable": True,
        "disable": False,
        "fixtures_dir": str(FIXTURES),
        "max_leads": 3,
    }


def test_cli_campaign_blocked_and_disable_paths(tmp_path: Path) -> None:
    ws = _setup_workspace(tmp_path)
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = cli.main(["campaign", "--workspace", str(ws), "--once", "--json"])
    assert rc == 1
    blocked = json.loads(out.getvalue())
    assert blocked["ok"] is False
    assert blocked["status"] == "blocked"

    assert campaign.set_dispatch(ws, True)["ok"] is True
    assert (ws / "state" / "scout_dispatch.enabled").exists()
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = cli.main(["campaign", "--workspace", str(ws), "--disable", "--json"])
    assert rc == 0
    disabled = json.loads(out.getvalue())
    assert disabled["ok"] is True
    assert disabled["status"] == "disabled"
    assert not (ws / "state" / "scout_dispatch.enabled").exists()
    cfg = load_workspace_config(ws, allow_example_fallback=False)
    assert cfg.pipeline["pipeline"]["dispatch_enabled"] is False


def test_campaign_status_is_read_only_on_empty_and_legacy_workspace(tmp_path: Path) -> None:
    missing = tmp_path / "missing"
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = cli.main(["campaign-status", "--workspace", str(missing), "--json"])
    assert rc == 0
    payload = json.loads(out.getvalue())
    assert payload["initialized"] is False
    assert payload["ready"] is False
    assert payload["campaign"]["running"] is False
    assert not missing.exists()

    ws = tmp_path / "legacy"
    state = ws / "state"
    state.mkdir(parents=True)
    db_path = state / "pipeline.db"
    with sqlite3.connect(db_path) as db:
        db.execute("CREATE TABLE stale (id INTEGER)")
        db.commit()
    before = db_path.read_bytes()
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = cli.main(["campaign-status", "--workspace", str(ws), "--json"])
    assert rc == 1
    assert json.loads(out.getvalue()) == {"error": "preview_unavailable"}
    assert db_path.read_bytes() == before
    assert sorted(p.name for p in state.iterdir()) == ["pipeline.db"]


# ---------------------------------------------------------------------------
# Finding packet synthesis, evidence containment, and native tool
# ---------------------------------------------------------------------------


def test_finding_packet_normalizes_evidence_and_scope_eligibility(tmp_path: Path) -> None:
    case_dir = tmp_path / "case-1"
    (case_dir / "evidence").mkdir(parents=True)
    _write_scope(case_dir)
    (case_dir / "evidence" / "repro.txt").write_text("traversal confirmed\n", encoding="utf-8")
    (case_dir / "evidence" / "nested").mkdir()
    (case_dir / "evidence" / "nested" / "trace.log").write_text("trace\n", encoding="utf-8")

    record = finding_packet.synthesize_finding(
        case_dir,
        "F-001",
        case_id="case-1",
        title="Path traversal in resolve_model_path",
        summary="Untrusted relative path escapes base_dir.",
        confirmed_impact="Arbitrary file read outside base_dir.",
        reproduction_steps=["Call resolve_model_path with ../../etc/passwd"],
        evidence=["evidence/repro.txt", "evidence/repro.txt"],
        poc_command="python3 -c 'print(1)'",
        cwe="CWE-22",
        duplicate_check={"status": "completed", "queries": ["q"], "sources": "offline", "results": "none"},
        fix_attached=True,
    )
    assert record.finding_id == "F-001"
    assert record.case_id == "case-1"
    assert record.asset == "https://github.com/ml-org/inference"
    assert record.scope_entry == record.asset
    assert record.bounty_eligible is True
    assert record.evidence == ["evidence/repro.txt"]
    assert record.fix_attached is True
    copied = case_dir / "findings" / "F-001" / "evidence" / "repro.txt"
    assert copied.is_file()
    assert copied.read_text(encoding="utf-8") == "traversal confirmed\n"
    raw = json.loads((case_dir / "findings" / "F-001" / "finding.json").read_text(encoding="utf-8"))
    assert raw["poc_command"] == "python3 -c 'print(1)'"
    assert raw["cwe"] == "CWE-22"

    loaded = finding_packet.load_finding(case_dir, "F-001")
    assert loaded is not None
    assert loaded.finding_id == record.finding_id
    assert loaded.title == record.title
    assert loaded.evidence == record.evidence
    assert loaded.bounty_eligible is True
    assert loaded.duplicate_check == record.duplicate_check

    # Non-matching asset does not inherit the source asset's eligibility.
    other = finding_packet.synthesize_finding(
        case_dir,
        "F-002",
        asset="https://example.test/other",
        evidence=["evidence/nested/trace.log"],
    )
    assert other.bounty_eligible is False
    assert other.evidence == ["evidence/nested/trace.log"]
    assert (case_dir / "findings" / "F-002" / "evidence" / "nested" / "trace.log").is_file()
    assert finding_packet.load_finding(case_dir, "F-MISSING") is None


def test_finding_packet_rejects_unsafe_or_empty_evidence(tmp_path: Path) -> None:
    case_dir = tmp_path / "case-1"
    (case_dir / "evidence").mkdir(parents=True)
    (case_dir / "evidence" / "empty.txt").write_text("", encoding="utf-8")
    outside = tmp_path / "outside.txt"
    outside.write_text("secret\n", encoding="utf-8")
    os.symlink(outside, case_dir / "evidence" / "link.txt")
    (case_dir / "evidence" / "dir").mkdir()

    for refs in (
        ["evidence/missing.txt"],
        ["evidence/empty.txt"],
        ["../outside.txt"],
        [str(outside)],
        ["evidence/link.txt"],
        ["evidence/dir"],
    ):
        with pytest.raises(ValueError):
            finding_packet.synthesize_finding(case_dir, "F-001", evidence=refs)

    with pytest.raises(Exception):
        finding_packet.synthesize_finding(case_dir, "../escape")
    with pytest.raises(ValueError):
        finding_packet.synthesize_finding(case_dir, "F-003", evidence=["/etc/passwd"])


def test_native_finding_draft_tool_valid_and_fail_closed(tmp_path: Path) -> None:
    assert any(tool.name == "finding_draft" for tool in NATIVE_TOOLS)
    case_dir = tmp_path / "case-1"
    (case_dir / "evidence").mkdir(parents=True)
    _write_scope(case_dir)
    (case_dir / "evidence" / "repro.txt").write_text("confirmed\n", encoding="utf-8")
    (case_dir / "evidence" / "empty.txt").write_text("", encoding="utf-8")
    outside = tmp_path / "outside.txt"
    outside.write_text("secret\n", encoding="utf-8")
    os.symlink(outside, case_dir / "evidence" / "link.txt")

    harness = NativeHarness()
    call = ToolCall(
        id="t1",
        name="finding_draft",
        arguments={
            "finding_id": "F-001",
            "title": "Path traversal",
            "summary": "Escape confirmed",
            "reproduction_steps": ["run the PoC"],
            "evidence": ["evidence/repro.txt"],
            "poc_command": "python3 -c 'print(1)'",
            "cwe": "CWE-22",
        },
    )
    output, progress, err_status = asyncio.run(
        harness._run_tool(call, sandbox=None, case_dir=case_dir, bridge=None, seen_reads=set())
    )
    assert progress is True
    assert err_status is None
    payload = json.loads(output)
    assert payload == {
        "finding_id": "F-001",
        "path": "findings/F-001/finding.json",
        "evidence": ["evidence/repro.txt"],
        "bounty_eligible": True,
    }
    assert (case_dir / "findings" / "F-001" / "evidence" / "repro.txt").is_file()
    gate_doc = json.loads(
        (case_dir / "findings" / "F-001" / "gate.json").read_text(encoding="utf-8")
    )
    assert "ok" in gate_doc and isinstance(gate_doc["errors"], list)

    invalid_id, progress, _ = asyncio.run(
        harness._run_tool(
            ToolCall(id="t2", name="finding_draft", arguments={"finding_id": "../escape"}),
            sandbox=None,
            case_dir=case_dir,
            bridge=None,
            seen_reads=set(),
        )
    )
    assert progress is False
    assert invalid_id.startswith("error: invalid finding_id")

    for idx, args in enumerate(
        (
            {"finding_id": "F-002", "evidence": ["evidence/missing.txt"]},
            {"finding_id": "F-003", "evidence": ["evidence/empty.txt"]},
            {"finding_id": "F-004", "evidence": ["evidence/link.txt"]},
            {"finding_id": "F-005", "evidence": ["../outside.txt"]},
            {"finding_id": "F-006", "reproduction_steps": 123},
        )
    ):
        out, prog, status = asyncio.run(
            harness._run_tool(
                ToolCall(id=f"bad-{idx}", name="finding_draft", arguments=args),
                sandbox=None,
                case_dir=case_dir,
                bridge=None,
                seen_reads=set(),
            )
        )
        assert prog is False
        assert status is None
        assert out.startswith("finding_draft failed:")
    assert not (case_dir / "findings" / "F-002").exists()


# ---------------------------------------------------------------------------
# Full role progression through the campaign task runner
# ---------------------------------------------------------------------------


def _progression_router() -> LLMRouter:
    lead_prov = _ScriptedLLMProvider(
        name="local_llama",
        family="llama_cpp",
        responses=[
            Completion(
                content=json.dumps(
                    {
                        "reachable": True,
                        "confidence": 0.92,
                        "severity": "high",
                        "entry_point": "resolve_model_path",
                        "sink": "Path(base_dir) / rel_path",
                        "caller_chain": ["resolve_model_path"],
                        "rationale": "Untrusted rel_path reaches filesystem path join.",
                        "ev_multiplier": 1.2,
                    }
                ),
                model="qwen3-coder",
                family="llama_cpp",
            )
        ],
    )
    plan_prov = _ScriptedLLMProvider(
        name="deepseek_plan",
        family="deepseek",
        responses=[
            Completion(
                content=json.dumps(
                    {
                        "environment_facts": ["Python 3.12 stdlib unittest"],
                        "hypotheses": [
                            {
                                "id": "H1",
                                "statement": "Path traversal in resolve_model_path",
                                "approach": "Pass .. traversal into resolve_model_path",
                                "target_asset": "https://github.com/ml-org/inference",
                                "entry_point": "resolve_model_path",
                                "sink": "Path(base_dir) / rel_path",
                                "if_cond": "rel_path contains ..",
                                "then_impact": "arbitrary file read outside base_dir",
                                "where": "infer_pkg/loader.py:resolve_model_path",
                                "test": "python3 -c checking resolved path escapes base_dir",
                                "false_if": "resolved path is confined to base_dir",
                            }
                        ],
                    }
                ),
                model="deepseek-reasoner",
                family="deepseek",
            )
        ],
        local=False,
    )
    researcher_prov = _ScriptedLLMProvider(
        name="local_res",
        family="llama_cpp",
        responses=[
            Completion(
                tool_calls=(
                    ToolCall(
                        id="r1",
                        name="checklist_update",
                        arguments={
                            "hypothesis_id": "H1",
                            "status": "confirmed",
                            "evidence_refs": ["evidence/poc_output.txt"],
                        },
                    ),
                )
            ),
            Completion(content="Path traversal in resolve_model_path confirmed."),
        ],
    )
    patch_text = (
        "--- a/infer_pkg/loader.py\n"
        "+++ b/infer_pkg/loader.py\n"
        "@@ -1,5 +1,11 @@\n"
        " from pathlib import Path\n"
        " \n"
        " \n"
        " def resolve_model_path(base_dir: str, rel_path: str) -> Path:\n"
        "-    return Path(base_dir) / rel_path\n"
        "+    base = Path(base_dir).resolve()\n"
        "+    candidate = (base / rel_path).resolve()\n"
        "+    try:\n"
        "+        candidate.relative_to(base)\n"
        "+    except ValueError as exc:\n"
        "+        raise ValueError(f'path escapes base_dir: {rel_path}') from exc\n"
        "+    return candidate\n"
    )
    fix_test_code = (
        "import unittest\n"
        "from infer_pkg.loader import resolve_model_path\n\n"
        "class RegressionTest(unittest.TestCase):\n"
        "    def test_rejects_traversal(self):\n"
        "        with self.assertRaises(ValueError):\n"
        "            resolve_model_path('/tmp/models', '../../etc/passwd')\n"
    )
    fixer_prov = _ScriptedLLMProvider(
        name="anthropic",
        family="anthropic",
        responses=[
            Completion(
                content=json.dumps(
                    {
                        "files_changed": ["infer_pkg/loader.py"],
                        "rationale": "Canonicalize base_dir and candidate with resolve() and enforce relative_to containment.",
                        "fix_patch": patch_text,
                        "test_command": "python3 -m unittest discover -s fix-test -p 'test_*.py'",
                        "test_files": {"test_regression.py": fix_test_code},
                    }
                ),
                model="claude-sonnet-4-5",
                family="anthropic",
            )
        ],
        local=False,
    )
    writer_prov = _ScriptedLLMProvider(
        name="anthropic_writer",
        family="anthropic",
        responses=[
            Completion(
                content=json.dumps(
                    {
                        "root_cause": "resolve_model_path joins rel_path without path containment.",
                        "impact": "Arbitrary file read outside base_dir when loading untrusted model manifests.",
                    }
                ),
                model="claude-sonnet-4-5",
                family="anthropic",
            )
        ],
        local=False,
    )
    reviewer_prov = _ScriptedLLMProvider(
        name="gemini",
        family="google",
        responses=[
            Completion(
                content=json.dumps(
                    {
                        "verdict": "pass",
                        "notes": "Independently verified traversal PoC and before/after regression fix test.",
                    }
                ),
                model="gemini-2.5-pro",
                family="google",
            )
        ],
        local=False,
    )
    so_deepseek = _ScriptedLLMProvider(
        name="deepseek",
        family="deepseek",
        responses=[
            Completion(
                content="Verified containment logic and reproduction.\nSECOND OPINION: CONCUR",
                model="deepseek-reasoner",
                family="deepseek",
            )
        ],
        local=False,
    )
    so_qwen = _ScriptedLLMProvider(
        name="openrouter",
        family="qwen",
        responses=[
            Completion(
                content="Confirmed non-duplicate status and patch.\nSECOND OPINION: CONCUR",
                model="qwen/qwen3-coder",
                family="qwen",
            )
        ],
        local=False,
    )
    return LLMRouter(
        {
            "local_llama": lead_prov,
            "deepseek_plan": plan_prov,
            "local_res": researcher_prov,
            "anthropic": fixer_prov,
            "anthropic_writer": writer_prov,
            "gemini": reviewer_prov,
            "deepseek": so_deepseek,
            "openrouter": so_qwen,
        },
        {
            "lead_analyst": LLMRoute(
                role="lead_analyst", provider="local_llama", model="qwen3-coder", family="llama_cpp"
            ),
            "planner": LLMRoute(
                role="planner", provider="deepseek_plan", model="deepseek-reasoner", family="deepseek"
            ),
            "researcher": LLMRoute(
                role="researcher", provider="local_res", model="qwen3-coder", family="llama_cpp"
            ),
            "fixer": LLMRoute(
                role="fixer", provider="anthropic", model="claude-sonnet-4-5", family="anthropic"
            ),
            "report_writer": LLMRoute(
                role="report_writer", provider="anthropic_writer", model="claude-sonnet-4-5", family="anthropic"
            ),
            "reviewer": LLMRoute(
                role="reviewer", provider="gemini", model="gemini-2.5-pro", family="google"
            ),
            "second_opinion": LLMRoute(
                role="second_opinion",
                provider="deepseek",
                model="deepseek-reasoner",
                family="deepseek",
                min_distinct_families=2,
            ),
        },
        role_candidates={
            "second_opinion": [
                RouteCandidate(provider="deepseek", model="deepseek-reasoner", family="deepseek"),
                RouteCandidate(provider="openrouter", model="qwen/qwen3-coder", family="qwen"),
            ]
        },
    )


def test_full_autonomy_task_runner_progresses_and_never_submits(tmp_path: Path, monkeypatch) -> None:
    ws = _setup_workspace(tmp_path)
    cfg = load_workspace_config(ws, allow_example_fallback=False)
    registry = _build_offline_registry()
    adapter = registry.get_adapter("huntr")
    assert adapter is not None
    detail = adapter.fetch_program_detail("ml-inference")

    monkeypatch.setattr(native_module, "_default_sandbox_factory", _LocalCaseSandbox)
    monkeypatch.setattr(fixer_module, "_default_sandbox_factory", _LocalCaseSandbox)
    monkeypatch.setattr(reviewer_module, "_default_sandbox_factory", _LocalCaseSandbox)

    async def _offline_search(self, *args, **kwargs):
        return DuplicateSearchReport(hits=(), sources_queried=("offline",), errors={})

    monkeypatch.setattr(DuplicateSearchService, "search", _offline_search)

    store = Store(ws / "state" / "pipeline.db")
    try:
        fsm = StateMachine(store, scope_age=limits(cfg).scope)
        store.upsert_program(detail)

        case_id = "case-campaign-e2e"
        case_dir = ws / "cases" / case_id
        (case_dir / "evidence").mkdir(parents=True)
        repo_dir = _make_vuln_repo(case_dir / "repo")
        (case_dir / "evidence" / "poc_output.txt").write_text(
            "TRAVERSAL_CONFIRMED: /tmp/models/../../etc/passwd\n", encoding="utf-8"
        )
        poc_command = (
            "python3 -c \"import sys; sys.path.insert(0, 'repo'); "
            "from infer_pkg.loader import resolve_model_path; "
            "assert '..' in str(resolve_model_path('/tmp/models', '../../etc/passwd'))\""
        )
        metadata = {
            "lead_id": "lead-e2e",
            "program_key": detail.program_key,
            "target_asset": "https://github.com/ml-org/inference",
            "asset_type": "source",
            "lane": "scope_recon",
            "title": "Path traversal in resolve_model_path",
            "trigger_summary": "Pinned source asset reachable",
            "ev_score": 8.0,
            "freshness_score": 0.5,
            "fixability_score": 1.0,
            "priority": 70,
            "pinned_ref": "v1.4.2",
            "pinned_refs": {"https://github.com/ml-org/inference": "v1.4.2"},
            "repo_dir": str(repo_dir),
            "poc_command": poc_command,
            "evidence": {"pinned_ref": "v1.4.2"},
        }
        store.upsert_case(
            CaseRecord(
                case_id=case_id,
                program_key=detail.program_key,
                workspace_path=str(case_dir),
                scope_hash=detail.scope_hash,
                metadata=metadata,
            )
        )
        task = fsm.create_task(
            task_id="task-lead-e2e",
            case_id=case_id,
            role=Role.SCOUT,
            workspace_path=str(case_dir),
            priority=70,
            ev_score=8.0,
            idempotency_key="lead:lead-e2e",
        )
        task = fsm.transition(task.task_id, TaskStatus.QUEUED)

        # The fixture detail carries a catalog scope hash that differs from the
        # emitted pinned scope. Align the stored program row in this progression
        # test so the fail-closed dispatch barrier accepts downstream roles.
        original_upsert_program = store.upsert_program

        def _aligned_upsert_program(program):
            scope_path = case_dir / "scope.json"
            if scope_path.is_file():
                emitted = contracts.scope_hash(json.loads(scope_path.read_text(encoding="utf-8")))
                original_upsert_program(replace(program, scope_hash=emitted))
            else:
                original_upsert_program(program)

        store.upsert_program = _aligned_upsert_program

        # This progression test exercises the explicitly assigned second-opinion
        # path; the shipped example routing leaves the role unassigned.
        cfg.routing.setdefault("roles", {})["second_opinion"] = {
            "provider": "deepseek",
            "model": "deepseek-reasoner",
            "family": "deepseek",
            "min_distinct_families": 2,
            "candidates": [{"provider": "openrouter", "model": "qwen/qwen3-coder"}],
        }
        router = _progression_router()
        runner = cli._build_task_runner(
            ws,
            store,
            fsm,
            cfg,
            router=router,
            registry=registry,
            proxy_mod=_FakeProxy(),
        )
        orch = Orchestrator(store, fsm, runner=runner, max_workers=1)
        asyncio.run(orch.run_until_empty())

        tasks = {t.role: t for t in store.list_tasks(case_id=case_id)}
        expected_roles = {
            Role.SCOUT: TaskStatus.DONE,
            Role.LEAD_ANALYST: TaskStatus.DONE,
            Role.PLANNER: TaskStatus.DONE,
            Role.RESEARCHER: TaskStatus.TRIAGE,
            Role.FIXER: TaskStatus.DONE,
            Role.REPORT_WRITER: TaskStatus.DONE,
            Role.REVIEWER: TaskStatus.DONE,
            Role.SECOND_OPINION: TaskStatus.DONE,
            Role.SUBMITTER: TaskStatus.BLOCKED,
        }
        assert set(tasks) == set(expected_roles)
        for role, status in expected_roles.items():
            assert tasks[role].status == status, (role, tasks[role].status, tasks[role].last_error)
            expected_key = "lead:lead-e2e" if role == Role.SCOUT else f"{role.value}:{case_id}"
            assert tasks[role].idempotency_key == expected_key

        scout_id = tasks[Role.SCOUT].task_id
        researcher_id = tasks[Role.RESEARCHER].task_id
        reviewer_id = tasks[Role.REVIEWER].task_id
        submitter_id = tasks[Role.SUBMITTER].task_id
        assert tasks[Role.SCOUT].parent_id is None
        assert tasks[Role.RESEARCHER].parent_id == scout_id
        assert tasks[Role.REVIEWER].parent_id == researcher_id
        assert tasks[Role.SUBMITTER].parent_id == reviewer_id
        assert tasks[Role.LEAD_ANALYST].parent_id == scout_id
        assert tasks[Role.PLANNER].parent_id == tasks[Role.LEAD_ANALYST].task_id
        assert tasks[Role.FIXER].parent_id == researcher_id
        assert tasks[Role.REPORT_WRITER].parent_id == tasks[Role.FIXER].task_id
        assert tasks[Role.SECOND_OPINION].parent_id == reviewer_id
        edges = set(store.list_edges(case_id))
        assert (scout_id, researcher_id) in edges
        assert (researcher_id, reviewer_id) in edges
        assert (reviewer_id, submitter_id) in edges
        lineage = fsm.validate_lineage(case_id)
        assert lineage[Role.SUBMITTER].task_id == submitter_id

        finding_dir = case_dir / "findings" / "F-001"
        assert (finding_dir / "finding.json").is_file()
        assert (finding_dir / "evidence" / "poc_output.txt").is_file()
        assert (finding_dir / "fix.json").is_file()
        assert (finding_dir / "report.md").is_file()
        assert (finding_dir / "reproduction.md").is_file()
        assert (finding_dir / "review.json").is_file()
        assert (finding_dir / "submission_draft.json").is_file()
        assert not (finding_dir / "submission.json").exists()
        assert (case_dir / "second-opinion.md").is_file()
        assert (case_dir / "second-opinion.json").is_file()

        notifications = store.list_notifications()
        blockers = [n for n in notifications if n.kind == "submission_blocker"]
        assert len(blockers) == 1
        assert blockers[0].fingerprint == f"owner_approval:{case_id}:{submitter_id}"
        assert blockers[0].payload["code"] == "owner_approval"
        assert blockers[0].payload["case_id"] == case_id
    finally:
        store.close()
