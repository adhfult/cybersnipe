"""Tests for pre-deploy hardening: config loader, layered prompts, daemon wiring, flock, alerts."""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from bounty_hunter import cli
from bounty_hunter.core.config import (
    LoadedConfig,
    _stdlib_yaml_load,
    load_workspace_config,
    validate_configs,
    validate_loaded,
)
from bounty_hunter.core.locking import LockContentionError, WorkspaceLock
from bounty_hunter.core.models import (
    CaseRecord,
    ProgramDetail,
    ProgramSummary,
    Role,
    ScopeAsset,
    TaskRecord,
    TaskStatus,
    utc_now,
)
from bounty_hunter.core.notifications import (
    NotificationDispatcher,
    NotificationOutbox,
    validate_webhook_url,
)
from bounty_hunter.core.orchestrator import Orchestrator
from bounty_hunter.core.prompts import PromptComposer
from bounty_hunter.core.state_machine import StateMachine
from bounty_hunter.core.store import Store
from bounty_hunter.llm.router import LLMRouter
from bounty_hunter.llm.types import Completion, LLMRoute, ProviderConfig, UsageCost
from bounty_hunter.llm.providers.base import LLMProvider
from bounty_hunter.roles._common import resolve_role_prompt
from bounty_hunter.roles.researcher import ResearcherRole


class _StaticProvider(LLMProvider):
    def __init__(self, name: str, family: str, text: str = "{}") -> None:
        super().__init__(
            ProviderConfig(
                name=name,
                provider_type="openai_compat",
                base_url="http://127.0.0.1:8080/v1",
                family=family,
                local=True,
            )
        )
        self._text = text

    async def complete(self, messages, tools=(), *, model: str = "", temperature: float = 0.1,
                       max_tokens=None, response_format=None, extra_headers=None, metadata=None):
        return Completion(
            content=self._text,
            model=model,
            provider=self.provider_name,
            family=self.family,
            usage=UsageCost(input_tokens=10, output_tokens=5, cost_usd=0.0),
        )

    async def health_check(self) -> bool:
        return True


class PreDeployHardeningTests(unittest.TestCase):
    def test_example_configs_validate_cleanly_and_stdlib_parser_matches(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            cfg = load_workspace_config(ws, allow_example_fallback=True)
            example_providers = cfg.routing.get("providers", {})
            self.assertEqual(example_providers, {})
            self.assertEqual(cfg.routing["roles"]["lead_analyst"]["escalate_to"], "planner")
            self.assertEqual(cfg.routing["roles"]["second_opinion"]["min_distinct_families"], 2)
            self.assertEqual(cfg.max_concurrent_workers, 4)

            # Verify stdlib YAML fallback parses our unassigned example routing cleanly.
            repo_routing = Path(__file__).resolve().parents[1] / "config" / "routing.example.yaml"
            routing_text = repo_routing.read_text(encoding="utf-8")
            parsed = _stdlib_yaml_load(routing_text)
            self.assertEqual(parsed["providers"], {})
            self.assertIn("openrouter", routing_text)
            self.assertIn("deepseek", routing_text)
            # Provider examples remain commented optional entries, not requirements.
            for name in ("local_llama_server", "openrouter", "deepseek"):
                lines = [line for line in routing_text.splitlines() if name in line]
                self.assertTrue(lines)
                self.assertTrue(all(line.lstrip().startswith("#") for line in lines), lines)
            self.assertEqual(parsed["roles"]["lead_analyst"]["escalate_to"], "planner")
            self.assertNotIn("provider", parsed["roles"]["scout"])
            self.assertNotIn("candidates", parsed["roles"]["second_opinion"])

            # Clean example configs need no provider keys and emit no warnings or failures.
            diags = validate_configs(ws, allow_example_fallback=True, env={})
            fails = [d for d in diags if d.level == "fail"]
            warns = [d for d in diags if d.level == "warn"]
            self.assertEqual(fails, [], f"unexpected config failures: {fails}")
            self.assertEqual(warns, [], f"unexpected config warnings: {warns}")
            self.assertFalse(any("DEEPSEEK_API_KEY" in d.message or "OPENROUTER_API_KEY" in d.message
                                 for d in diags))

    def test_validate_configs_and_doctor_recognize_workspace_dotenv_keys(self) -> None:
        key = "CYBER_DOTENV_API_KEY"
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            (ws / "config").mkdir()
            (ws / "config" / "routing.yaml").write_text(
                "providers:\n"
                "  cloud:\n"
                "    type: openai_compat\n"
                "    base_url: https://example.com/v1\n"
                "    api_key_env: CYBER_DOTENV_API_KEY\n"
                "    family: cloud\n"
                "    local: false\n"
                "roles:\n"
                "  lead_analyst:\n"
                "    provider: cloud\n"
                "    model: demo\n",
                encoding="utf-8",
            )
            os.environ.pop(key, None)
            missing = validate_configs(ws)
            self.assertTrue(any(key in d.message and "currently unset" in d.message for d in missing))

            (ws / ".env").write_text(f"{key}=workspace-secret-value\n", encoding="utf-8")
            os.chmod(ws / ".env", 0o600)
            recognized = validate_configs(ws)
            self.assertFalse(any(key in d.message for d in recognized), recognized)

            # An explicit env mapping is used as given, without merging workspace .env.
            explicit = validate_configs(ws, env={})
            self.assertTrue(any(key in d.message and "currently unset" in d.message for d in explicit))

            # Existing process environment takes precedence, including empty values.
            os.environ[key] = ""
            try:
                empty_process = validate_configs(ws)
                self.assertTrue(any(key in d.message and "currently unset" in d.message for d in empty_process))
            finally:
                os.environ.pop(key, None)

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.main(["doctor", "--workspace", str(ws), "--json"])
            self.assertEqual(rc, 0)
            doc = json.loads(buf.getvalue())
            config_checks = [c for c in doc["checks"] if c["name"].startswith("config:")]
            self.assertTrue(config_checks)
            self.assertFalse(any(key in c["detail"] for c in config_checks), config_checks)
            self.assertTrue(any(c["status"] == "ok" for c in config_checks), config_checks)

    def test_validate_configs_falls_back_when_workspace_dotenv_is_unreadable(self) -> None:
        key = "CYBER_BAD_DOTENV_KEY"
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            (ws / "config").mkdir()
            (ws / "config" / "routing.yaml").write_text(
                "providers:\n"
                "  cloud:\n"
                "    type: openai_compat\n"
                "    base_url: https://example.com/v1\n"
                "    api_key_env: CYBER_BAD_DOTENV_KEY\n"
                "    family: cloud\n"
                "    local: false\n"
                "roles:\n"
                "  lead_analyst:\n"
                "    provider: cloud\n"
                "    model: demo\n",
                encoding="utf-8",
            )
            os.environ.pop(key, None)
            outside = ws / "outside.env"
            outside.write_text(f"{key}=private-canary\n", encoding="utf-8")
            (ws / ".env").symlink_to(outside)
            diags = validate_configs(ws)
            self.assertTrue(any(key in d.message and "currently unset" in d.message for d in diags))
            self.assertNotIn("private-canary", str(diags))

            (ws / ".env").unlink()
            (ws / ".env").write_bytes(b"\xff\xfeinvalid")
            diags = validate_configs(ws)
            self.assertTrue(any(key in d.message and "currently unset" in d.message for d in diags))

    def test_second_opinion_families_include_direct_assignment_and_candidates(self) -> None:
        ws = Path(tempfile.gettempdir()) / "synthetic-workspace"
        providers = {
            "deepseek": {"family": "deepseek", "local": True},
            "openrouter": {"family": "openrouter", "local": True},
        }
        combined = LoadedConfig(
            ws,
            ws,
            routing={
                "providers": providers,
                "roles": {
                    "second_opinion": {
                        "provider": "deepseek",
                        "model": "deepseek-reasoner",
                        "candidates": [{"provider": "openrouter", "model": "qwen"}],
                        "min_distinct_families": 2,
                    }
                },
            },
        )
        failures = [d for d in validate_loaded(combined) if d.level == "fail"]
        self.assertEqual(failures, [], failures)

        single_family = LoadedConfig(
            ws,
            ws,
            routing={
                "providers": providers,
                "roles": {
                    "second_opinion": {
                        "provider": "deepseek",
                        "model": "deepseek-reasoner",
                        "candidates": [{"provider": "deepseek", "model": "deepseek-chat"}],
                        "min_distinct_families": 2,
                    }
                },
            },
        )
        failures = [d for d in validate_loaded(single_family) if d.level == "fail"]
        self.assertEqual(len(failures), 1, failures)
        self.assertIn("distinct model families", failures[0].message)
        self.assertIn("needs >= 2", failures[0].message)

    def test_second_opinion_role_is_optional_when_other_roles_are_assigned(self) -> None:
        ws = Path(tempfile.gettempdir()) / "synthetic-workspace"
        combined = LoadedConfig(
            ws,
            ws,
            routing={
                "providers": {
                    "local": {"family": "llama_cpp", "local": True},
                },
                "roles": {
                    "scout": {"provider": "local", "model": "default"},
                    "second_opinion": {"min_distinct_families": 2},
                },
            },
        )
        failures = [d for d in validate_loaded(combined) if d.level == "fail"]
        warnings = [d for d in validate_loaded(combined) if d.level == "warn"]
        self.assertEqual(failures, [], failures)
        self.assertEqual(warnings, [], warnings)

    def test_validate_configs_rejects_broken_escalate_and_loosened_freshness(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            (ws / "config").mkdir()
            (ws / "config" / "pipeline.yaml").write_text(
                "pipeline:\n  max_scope_age_hours: 48\n",
                encoding="utf-8",
            )
            (ws / "config" / "routing.yaml").write_text(
                "providers:\n"
                "  local:\n"
                "    type: openai_compat\n"
                "    base_url: http://127.0.0.1:8080/v1\n"
                "    family: llama_cpp\n"
                "    local: true\n"
                "roles:\n"
                "  lead_analyst:\n"
                "    provider: local\n"
                "    model: default\n"
                "    escalate_to: nonexistent_role\n",
                encoding="utf-8",
            )
            diags = validate_configs(ws)
            msgs = [d.message for d in diags if d.level == "fail"]
            self.assertTrue(any("24h fail-closed ceiling" in m for m in msgs), msgs)
            self.assertTrue(any("nonexistent_role" in m for m in msgs), msgs)

    def test_prompt_composer_layers_base_family_model_job_and_workspace_override(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            (ws / "prompts" / "families").mkdir(parents=True)
            (ws / "prompts" / "models").mkdir(parents=True)
            (ws / "prompts" / "jobs").mkdir(parents=True)
            (ws / "prompts" / "families" / "deepseek.md").write_text(
                "Workspace DeepSeek tip: keep diffs tiny.", encoding="utf-8"
            )
            (ws / "prompts" / "models" / "deepseek-reasoner.md").write_text(
                "Model tip: verify every line number.", encoding="utf-8"
            )
            (ws / "prompts" / "jobs" / "nightly_huntr.md").write_text(
                "Job tip: focus on pickle and Jinja SSTI sinks.", encoding="utf-8"
            )

            composer = PromptComposer(workspace=ws)
            composed = composer.compose(
                "researcher",
                family="deepseek",
                model="deepseek-reasoner",
                job_name="nightly_huntr",
                inline_append="Inline tip: record exact PoC command.",
            )
            kinds = [ly.kind for ly in composed.layers]
            self.assertEqual(kinds[0], "base_role")
            self.assertIn("family", kinds)
            self.assertIn("workspace_override", kinds)
            self.assertEqual(kinds[-1], "inline")
            # Base contract appears BEFORE advisory overlay banner
            self.assertLess(composed.text.index("Researcher"), composed.text.index("Operator Optimization Overlays"))
            self.assertIn("Workspace DeepSeek tip", composed.text)
            self.assertIn("Model tip: verify every line number", composed.text)
            self.assertIn("Job tip: focus on pickle", composed.text)
            self.assertIn("Inline tip: record exact PoC command", composed.text)

            # Reject path traversal and symlinks in extra_files
            with self.assertRaises(ValueError):
                composer.compose("researcher", extra_files=("../secret.md",))
            secret = ws / "outside.md"
            secret.write_text("secret", encoding="utf-8")
            link = ws / "prompts" / "jobs" / "evil.md"
            link.symlink_to(secret)
            with self.assertRaises(ValueError):
                composer.compose("researcher", extra_files=("jobs/evil.md",))

    def test_role_automatically_resolves_model_family_and_job_prompt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            prov = _StaticProvider("deepseek", "deepseek")
            router = LLMRouter(
                providers={"deepseek": prov},
                roles={"researcher": LLMRoute(role="researcher", provider="deepseek", model="deepseek-chat", family="deepseek")},
            )
            role = ResearcherRole(router=router, job_name="fix_bypass_miner", workspace=ws)
            self.assertIn("Model-Family Optimization: DeepSeek", role.system_prompt)
            self.assertIn("Fix-Bypass & Variant Miner", role.system_prompt)

            # CLI `prompt show --json`
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.main([
                    "prompt", "show",
                    "--workspace", str(ws),
                    "--role", "researcher",
                    "--family", "deepseek",
                    "--job", "fix_bypass_miner",
                    "--json",
                ])
            self.assertEqual(rc, 0)
            out = json.loads(buf.getvalue())
            self.assertGreaterEqual(len(out["layers"]), 3)
            self.assertIn("DeepSeek", out["text"])

            # Verify resolve_role_prompt works cleanly with llama_cpp family
            llama_prov = _StaticProvider("local_llama_server", "llama_cpp")
            llama_router = LLMRouter(
                providers={"local_llama_server": llama_prov},
                roles={"lead_analyst": LLMRoute(role="lead_analyst", provider="local_llama_server", model="default", family="llama_cpp")},
            )
            res = resolve_role_prompt("lead_analyst", router=llama_router, job_name="day0_sniper", workspace=ws)
            self.assertIn("Local llama.cpp", res.text)
            self.assertIn("Day-0 Fresh-Scope Sniper", res.text)

    def test_workspace_lock_prevents_overlap_and_releases_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            lock1 = WorkspaceLock(ws, "orchestrator")
            lock2 = WorkspaceLock(ws, "orchestrator")
            with lock1:
                self.assertFalse(lock2.acquire())
                with self.assertRaises(LockContentionError):
                    with lock2:
                        pass
            # After release, second acquisition succeeds
            with lock2:
                self.assertTrue(lock2.path.is_file())

    def test_orchestrator_run_forever_drains_and_stops_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            store = Store(ws / "state" / "pipeline.db")
            try:
                fsm = StateMachine(store)
                now = utc_now()
                detail = ProgramDetail(
                    summary=ProgramSummary(
                        platform="huntr",
                        handle="demo",
                        name="Demo",
                        program_url="https://huntr.com/bounties/demo",
                        policy_url="https://huntr.com/bounties/demo",
                        offers_bounties=True,
                        submission_state="open",
                    ),
                    cash_paying=True,
                    cash_bounty_verified=True,
                    policy_evidence="Cash rewards up to $5000",
                    verified_at=now,
                    scope_hash="abc123",
                    assets=(
                        ScopeAsset(
                            platform="huntr",
                            program_handle="demo",
                            asset_type="source",
                            identifier="https://github.com/org/demo",
                            bounty_eligible=True,
                            ref="v1.0.0",
                        ),
                    ),
                )
                store.upsert_program(detail)
                case_dir = ws / "cases" / "case-1"
                case_dir.mkdir(parents=True)
                store.upsert_case(
                    CaseRecord(
                        case_id="case-1",
                        program_key=detail.program_key,
                        workspace_path=str(case_dir),
                        scope_hash="abc123",
                    )
                )
                task = fsm.create_task(
                    task_id="t-scout-1",
                    case_id="case-1",
                    role=Role.SCOUT,
                    assignee="bounty-scout",
                    workspace_path=str(case_dir),
                )
                fsm.transition(task.task_id, TaskStatus.QUEUED)

                executed: list[str] = []
                shutdown_called = False
                stop_event = asyncio.Event()

                async def _runner(rec: TaskRecord) -> TaskStatus:
                    executed.append(rec.task_id)
                    stop_event.set()
                    return TaskStatus.DONE

                def _on_shutdown() -> None:
                    nonlocal shutdown_called
                    shutdown_called = True

                orch = Orchestrator(store, fsm, runner=_runner, max_workers=2)
                asyncio.run(
                    orch.run_forever(
                        poll_interval_seconds=0.05,
                        stop_event=stop_event,
                        on_shutdown=_on_shutdown,
                    )
                )
                self.assertEqual(executed, [task.task_id])
                self.assertTrue(shutdown_called)
                updated = store.get_task(task.task_id)
                self.assertIsNotNone(updated)
                self.assertEqual(updated.status, TaskStatus.DONE)
            finally:
                store.close()

    def test_notification_dispatcher_writes_0600_jsonl_and_acks_or_requeues_webhook(self) -> None:
        received: list[dict] = []
        status_code = {"code": 200}

        class _HookHandler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length)
                received.append(json.loads(body.decode("utf-8")))
                self.send_response(status_code["code"])
                self.end_headers()

            def log_message(self, *args) -> None:
                pass

        server = HTTPServer(("127.0.0.1", 0), _HookHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with self.assertRaises(ValueError):
                validate_webhook_url("http://example.com/hook")

            with tempfile.TemporaryDirectory() as tmp:
                ws = Path(tmp)
                store = Store(ws / "state" / "pipeline.db")
                try:
                    outbox = NotificationOutbox(store)
                    outbox.enqueue("review_passed", "fp-1", {"case_id": "c1", "finding_id": "F-001"})
                    alerts_log = ws / "state" / "alerts.jsonl"

                    # First attempt fails (HTTP 500) -> event must be requeued to pending
                    status_code["code"] = 500
                    disp = NotificationDispatcher(
                        outbox,
                        alerts_log=alerts_log,
                        webhook_url=f"http://127.0.0.1:{port}/alerts",
                    )
                    res1 = disp.flush()
                    self.assertEqual(res1.delivered, 0)
                    self.assertEqual(res1.failed, 1)
                    self.assertEqual(len(outbox.list_pending()), 1)

                    # Second attempt succeeds (HTTP 200) -> acked and 0600 file created
                    status_code["code"] = 200
                    res2 = disp.flush()
                    self.assertEqual(res2.delivered, 1)
                    self.assertEqual(res2.failed, 0)
                    self.assertEqual(len(outbox.list_pending()), 0)
                    self.assertTrue(alerts_log.is_file())
                    self.assertEqual(os.stat(alerts_log).st_mode & 0o777, 0o600)
                    self.assertGreaterEqual(len(received), 2)
                finally:
                    store.close()
        finally:
            server.shutdown()
            server.server_close()

    def test_cli_doctor_and_notify_flush_and_platform_config_filtering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            (ws / "config").mkdir()
            (ws / "config" / "platforms.yaml").write_text(
                "platforms:\n"
                "  hackerone:\n"
                "    enabled: true\n"
                "  bugcrowd:\n"
                "    enabled: false\n"
                "  intigriti:\n"
                "    enabled: true\n"
                "  yeswehack:\n"
                "    enabled: false\n"
                "  huntr:\n"
                "    enabled: true\n"
                "  immunefi:\n"
                "    enabled: false\n"
                "  hackenproof:\n"
                "    enabled: false\n"
                "  direct_vendor:\n"
                "    enabled: false\n",
                encoding="utf-8",
            )
            cfg = load_workspace_config(ws)
            reg = cli._build_registry(config=cfg)
            self.assertEqual(sorted(reg.enabled_adapters().keys()), ["hackerone", "huntr", "intigriti"])

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.main(["doctor", "--workspace", str(ws), "--json"])
            self.assertEqual(rc, 0)
            doc = json.loads(buf.getvalue())
            check_names = {c["name"] for c in doc["checks"]}
            self.assertIn("cli_entrypoint", check_names)
            self.assertIn("prompt_overlays", check_names)

            buf2 = io.StringIO()
            with contextlib.redirect_stdout(buf2):
                rc2 = cli.main(["notify", "flush", "--workspace", str(ws), "--json"])
            self.assertEqual(rc2, 0)
            nf = json.loads(buf2.getvalue())
            self.assertEqual(nf["delivered"], 0)
            self.assertEqual(nf["failed"], 0)

    def test_build_task_runner_wires_real_pipeline_and_handles_scout_task(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            cfg = load_workspace_config(ws)
            store = Store(ws / "state" / "pipeline.db")
            try:
                fsm = StateMachine(store)
                now = utc_now()
                detail = ProgramDetail(
                    summary=ProgramSummary(
                        platform="huntr",
                        handle="demo",
                        name="Demo",
                        program_url="https://huntr.com/bounties/demo",
                        policy_url="https://huntr.com/bounties/demo",
                        offers_bounties=True,
                        submission_state="open",
                    ),
                    cash_paying=True,
                    cash_bounty_verified=True,
                    policy_evidence="Cash rewards up to $5000",
                    verified_at=now,
                    scope_hash="abc123",
                )
                store.upsert_program(detail)
                case_dir = ws / "cases" / "case-runner-1"
                case_dir.mkdir(parents=True)
                store.upsert_case(
                    CaseRecord(
                        case_id="case-runner-1",
                        program_key=detail.program_key,
                        workspace_path=str(case_dir),
                        scope_hash="abc123",
                    )
                )
                task = fsm.create_task(
                    task_id="t-runner-scout-1",
                    case_id="case-runner-1",
                    role=Role.SCOUT,
                    assignee="bounty-scout",
                    workspace_path=str(case_dir),
                )
                fsm.transition(task.task_id, TaskStatus.QUEUED)

                prov = _StaticProvider("deepseek", "deepseek")
                router = LLMRouter(
                    providers={"deepseek": prov},
                    roles={
                        "scout": LLMRoute(role="scout", provider="deepseek", model="deepseek-chat", family="deepseek"),
                        "researcher": LLMRoute(role="researcher", provider="deepseek", model="deepseek-chat", family="deepseek"),
                    },
                )
                fixtures = Path(__file__).resolve().parent / "fixtures" / "platforms"
                reg = cli._build_registry(fixtures_dir=fixtures)
                runner = cli._build_task_runner(
                    ws,
                    store,
                    fsm,
                    cfg,
                    job_name="scout_hourly",
                    router=router,
                    registry=reg,
                )
                orch = Orchestrator(store, fsm, runner=runner, max_workers=1)
                asyncio.run(orch.run_until_empty())
                finished = store.get_task(task.task_id)
                self.assertIsNotNone(finished)
                self.assertEqual(finished.status, TaskStatus.BLOCKED)
                self.assertIn("scout no selection", finished.last_error or "")
                self.assertTrue((case_dir / "handoff.json").is_file())
            finally:
                store.close()


if __name__ == "__main__":
    unittest.main()
