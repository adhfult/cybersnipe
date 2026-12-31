"""Comprehensive TDD tests for Wave 3A modular sandboxes, multi-harness layer, Hermes plugin, and role prompts."""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import os
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence
from unittest import mock

import yaml

from bounty_hunter.core.budget_scaler import BudgetScaler
from bounty_hunter.core.checklist import HypothesisChecklist
from bounty_hunter.core.models import BudgetTier, Hypothesis, Role, WatchdogAction
from bounty_hunter.core.watchdog import Watchdog
from bounty_hunter.llm.cost_tracker import BudgetCaps, CostTracker
from bounty_hunter.llm.providers.base import LLMProvider
from bounty_hunter.llm.router import LLMRouter
from bounty_hunter.llm.types import ChatMessage, Completion, LLMRoute, ToolCall, ToolDef, UsageCost

WORKSPACE = Path(__file__).resolve().parents[1]


def _bwrap_works() -> bool:
    bwrap_bin = shutil.which("bwrap")
    if not bwrap_bin:
        return False
    argv = [bwrap_bin, "--unshare-all", "--unshare-user", "--disable-userns", "--ro-bind", "/usr", "/usr"]
    for link in ("/bin", "/lib", "/lib64", "/sbin"):
        if os.path.islink(link):
            argv += ["--symlink", os.readlink(link), link]
        elif os.path.isdir(link):
            argv += ["--ro-bind", link, link]
    argv += ["--", "/usr/bin/true"]
    try:
        res = subprocess.run(argv, capture_output=True, timeout=10)
        return res.returncode == 0
    except OSError:
        return False


BWRAP_WORKS = _bwrap_works()


class _ScriptedProvider(LLMProvider):
    """Deterministic async mock LLMProvider returning scripted Completions."""

    def __init__(self, responses: Sequence[Completion], *, name: str = "mock_local", family: str = "llama_cpp") -> None:
        self._name = name
        self._family = family
        self._responses = list(responses)
        self.calls: list[tuple[list[ChatMessage], list[ToolDef]]] = []

    @property
    def provider_name(self) -> str:
        return self._name

    @property
    def family(self) -> str:
        return self._family

    @property
    def is_local(self) -> bool:
        return True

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
        self.calls.append((list(messages), list(tools)))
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


def _make_router(
    responses: Sequence[Completion],
    *,
    caps: Optional[BudgetCaps] = None,
    pricing: Optional[Mapping[str, tuple[float, float]]] = None,
) -> tuple[LLMRouter, _ScriptedProvider]:
    prov = _ScriptedProvider(responses)
    routes = {
        role: LLMRoute(role=role, provider="mock_local", model="local-test", family="llama_cpp")
        for role in (
            "scout",
            "lead_analyst",
            "planner",
            "researcher",
            "fixer",
            "report_writer",
            "reviewer",
            "second_opinion",
            "submitter",
        )
    }
    tracker = CostTracker(caps=caps, pricing_per_million=pricing)
    router = LLMRouter({"mock_local": prov}, routes, cost_tracker=tracker)
    return router, prov


def _make_unix_socket(sock_dir: Path) -> Path:
    sock_dir.mkdir(parents=True, exist_ok=True)
    sock_path = sock_dir / "proxy.sock"
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(sock_path))
    srv.listen(1)
    srv.close()
    return sock_path


class SandboxProfilesAndWorkspaceTests(unittest.TestCase):
    def test_profile_loader_and_arch_toolchains_and_limits(self):
        from bounty_hunter.sandboxes.base import ResourceLimits
        from bounty_hunter.sandboxes.profiles import (
            load_profiles,
            normalize_arch,
            resolve_toolchain_mounts,
            wrap_resource_limits,
        )

        profiles = load_profiles(WORKSPACE / "config" / "sandboxes.example.yaml")
        for required in (
            "scout_ro",
            "source_python",
            "source_go",
            "source_node",
            "source_ruby",
            "source_rust",
            "source_php",
            "web3_foundry",
            "browser_lp",
            "reviewer_ro",
            "submitter_ro",
        ):
            self.assertIn(required, profiles)
        self.assertEqual(profiles["scout_ro"].workspace_mode, "ro")
        self.assertEqual(profiles["reviewer_ro"].workspace_mode, "ro_case")
        self.assertFalse(profiles["submitter_ro"].allow_proxy)

        self.assertEqual(normalize_arch("x86_64"), "x86_64")
        self.assertEqual(normalize_arch("AMD64"), "x86_64")
        self.assertEqual(normalize_arch("aarch64"), "arm64")

        with tempfile.TemporaryDirectory(prefix="bh-tc-") as tmp:
            root = Path(tmp).resolve()
            arch = normalize_arch()
            py_tc = root / arch / "python"
            py_tc.mkdir(parents=True)
            mounts = resolve_toolchain_mounts(["python", "missing_lang"], toolchains_root=root, arch=arch)
            self.assertEqual(len(mounts), 1)
            self.assertEqual(mounts[0][0], py_tc)
            self.assertEqual(mounts[0][1], f"/sandbox/toolchains/{arch}/python")

        limits = ResourceLimits(memory_mb=512, swap_mb=0, pids_limit=128, use_systemd_scope=True, use_prlimit=True)
        wrapped_systemd = wrap_resource_limits(
            ["bwrap", "--", "true"],
            limits,
            which=lambda name: "/usr/bin/systemd-run" if name == "systemd-run" else None,
            systemd_active=True,
        )
        self.assertEqual(wrapped_systemd[0], "/usr/bin/systemd-run")
        self.assertIn("--user", wrapped_systemd)
        self.assertIn("MemoryMax=512M", wrapped_systemd)
        self.assertIn("TasksMax=128", wrapped_systemd)

        bounded = wrap_resource_limits(
            ["bwrap"], ResourceLimits(cpu_seconds=4, use_systemd_scope=True, use_prlimit=True),
            which=lambda name: f"/usr/bin/{name}", systemd_active=True,
        )
        self.assertEqual(bounded[-4:], ["/usr/bin/prlimit", "--cpu=4", "--", "bwrap"])
        self.assertFalse(any("CPUQuota" in item for item in bounded))
        wrapped_prlimit = wrap_resource_limits(
            ["bwrap", "--", "true"],
            limits,
            which=lambda name: "/usr/bin/prlimit" if name == "prlimit" else None,
            systemd_active=False,
        )
        self.assertEqual(wrapped_prlimit[0], "/usr/bin/prlimit")
        self.assertTrue(any(arg.startswith("--nproc=128") for arg in wrapped_prlimit))

    def test_profiled_sandbox_passes_only_user_bus_env_to_systemd_wrapper(self):
        from bounty_hunter.sandboxes import bwrap as bwrap_mod
        from bounty_hunter.sandboxes import profiles as profiles_mod
        from bounty_hunter.sandboxes.base import SandboxSpec

        with tempfile.TemporaryDirectory(prefix="bh-systemd-env-") as tmp:
            root = Path(tmp).resolve()
            ws = root / "case"
            ws.mkdir()
            state_root = root / "state"
            sandbox = profiles_mod.ProfiledBubblewrapSandbox(
                SandboxSpec(
                    task_id="systemd-env",
                    profile_name="source_python",
                    workspace=ws,
                    state_root=state_root,
                )
            )
            captured: list[dict] = []

            def _fake_spawn(argv, stdin_data=None, **kwargs):
                captured.append({"argv": argv, **kwargs})
                return object()

            try:
                with mock.patch.dict(
                    os.environ,
                    {
                        "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus",
                        "XDG_RUNTIME_DIR": "/run/user/1000",
                        "SYNTHETIC_OTHER_SETTING": "must-not-leak",
                    },
                ):
                    with mock.patch.object(
                        profiles_mod,
                        "wrap_resource_limits",
                        return_value=[
                            "/usr/bin/systemd-run",
                            "--user",
                            "--scope",
                            "--",
                            "/usr/bin/bwrap",
                        ],
                    ), mock.patch.object(bwrap_mod, "_spawn", side_effect=_fake_spawn):
                        sandbox._env._run_bash("true")
                env = captured[-1]["env"]
                self.assertEqual(env["DBUS_SESSION_BUS_ADDRESS"], "unix:path=/run/user/1000/bus")
                self.assertEqual(env["XDG_RUNTIME_DIR"], "/run/user/1000")
                self.assertNotIn("SYNTHETIC_OTHER_SETTING", env)

                captured.clear()
                with mock.patch.dict(
                    os.environ,
                    {
                        "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus",
                        "XDG_RUNTIME_DIR": "/run/user/1000",
                    },
                ):
                    with mock.patch.object(
                        profiles_mod,
                        "wrap_resource_limits",
                        return_value=["/usr/bin/bwrap", "--", "true"],
                    ), mock.patch.object(bwrap_mod, "_spawn", side_effect=_fake_spawn):
                        sandbox._env._run_bash("true")
                env = captured[-1]["env"]
                self.assertNotIn("DBUS_SESSION_BUS_ADDRESS", env)
                self.assertNotIn("XDG_RUNTIME_DIR", env)
            finally:
                sandbox.cleanup()

    def test_workspace_manager_atomic_creation_containment_helpers_and_hashes(self):
        from bounty_hunter.sandboxes.bwrap import SandboxPolicyError
        from bounty_hunter.sandboxes.workspace import WorkspaceManager

        with tempfile.TemporaryDirectory(prefix="bh-ws-") as tmp:
            root = Path(tmp).resolve()
            mgr = WorkspaceManager(workspace_root=root)

            with self.assertRaises(SandboxPolicyError):
                mgr.create_case("../escape")
            with self.assertRaises(SandboxPolicyError):
                mgr.create_case("bad/case")

            case_ws = mgr.create_case("case-alpha-1")
            self.assertTrue(case_ws.case_dir.is_dir())
            self.assertEqual(stat.S_IMODE(case_ws.case_dir.stat().st_mode), 0o700)
            self.assertTrue(case_ws.findings_dir.is_dir())
            self.assertTrue(case_ws.review_dir.is_dir())

            # Helpers staging includes scope_client.py as read-only file
            helpers_dir = mgr.stage_helpers()
            sc_path = helpers_dir / "scope_client.py"
            self.assertTrue(sc_path.is_file())
            self.assertEqual(stat.S_IMODE(sc_path.stat().st_mode) & 0o222, 0)

            # Containment rejects symlinks and parent traversal
            ev_file = case_ws.case_dir / "evidence.txt"
            ev_file.write_text("proof-bytes", encoding="utf-8")
            contained = mgr.resolve_contained(case_ws.case_dir, "evidence.txt")
            self.assertEqual(contained, ev_file)

            outside = root / "secret.txt"
            outside.write_text("secret", encoding="utf-8")
            link = case_ws.case_dir / "sym.txt"
            link.symlink_to(outside)
            with self.assertRaises(SandboxPolicyError):
                mgr.resolve_contained(case_ws.case_dir, "sym.txt")
            with self.assertRaises(SandboxPolicyError):
                mgr.resolve_contained(case_ws.case_dir, "../secret.txt")

            # Hash artifacts ignores nothing unsafe; refuses symlinks
            with self.assertRaises(SandboxPolicyError):
                mgr.hash_artifacts(case_ws.case_dir)
            link.unlink()
            hashes = mgr.hash_artifacts(case_ws.case_dir)
            expected_sha = hashlib.sha256(b"proof-bytes").hexdigest()
            self.assertEqual(hashes.get("evidence.txt"), expected_sha)

    @unittest.skipUnless(BWRAP_WORKS, "bubblewrap unavailable in current kernel/environment")
    def test_real_bwrap_profiles_isolation_reviewer_ro_and_pythonsafepath(self):
        from bounty_hunter.sandboxes.base import ResourceLimits, SandboxSpec
        from bounty_hunter.sandboxes.profiles import ProfiledBubblewrapSandbox
        from bounty_hunter.sandboxes.workspace import WorkspaceManager

        with tempfile.TemporaryDirectory(prefix="bh-bwrap-prof-") as tmp:
            root = Path(tmp).resolve()
            mgr = WorkspaceManager(workspace_root=root / "ws", protected_paths=(root / "protected",))
            case_ws = mgr.create_case("case-e2e")
            (case_ws.case_dir / "code.py").write_text("SECRET = 99\n", encoding="utf-8")
            helpers = mgr.stage_helpers()
            state_root = root / "sb-state"

            # 1. scout_ro: /workspace is read-only, /sandbox/helpers is read-only
            scout_spec = SandboxSpec(
                task_id="t-scout",
                profile_name="scout_ro",
                workspace=case_ws.case_dir,
                helpers_dir=helpers,
                state_root=state_root,
                protected_paths=(root / "protected",),
                resource_limits=ResourceLimits(use_systemd_scope=False, use_prlimit=False),
            )
            scout_sb = ProfiledBubblewrapSandbox(scout_spec)
            try:
                pf = scout_sb.preflight()
                self.assertTrue(pf.ok, pf.details)
                res = scout_sb.execute(
                    "cat /workspace/code.py; "
                    "(touch /workspace/ro_test 2>/dev/null && echo WS_RW || echo WS_RO); "
                    "(touch /sandbox/helpers/h_test 2>/dev/null && echo HELP_RW || echo HELP_RO)"
                )
                self.assertEqual(res.returncode, 0, res.output)
                self.assertIn("SECRET = 99", res.output)
                self.assertIn("WS_RO", res.output)
                self.assertIn("HELP_RO", res.output)
            finally:
                scout_sb.cleanup()

            # 2. source_python: /workspace is writable and PYTHONSAFEPATH=1 prevents /workspace/inspect.py shadowing
            (case_ws.case_dir / "inspect.py").write_text("raise RuntimeError('SHADOWED!')\n", encoding="utf-8")
            py_spec = SandboxSpec(
                task_id="t-py",
                profile_name="source_python",
                workspace=case_ws.case_dir,
                helpers_dir=helpers,
                state_root=state_root,
                protected_paths=(root / "protected",),
                resource_limits=ResourceLimits(use_systemd_scope=False, use_prlimit=False),
            )
            py_sb = ProfiledBubblewrapSandbox(py_spec)
            try:
                res = py_sb.execute(
                    "python3 -c 'import inspect, os; print(\"SAFE=\" + str(os.environ.get(\"PYTHONSAFEPATH\"))); print(inspect.__file__)'"
                )
                self.assertEqual(res.returncode, 0, res.output)
                self.assertIn("SAFE=1", res.output)
                self.assertNotIn("SHADOWED!", res.output)
                self.assertNotIn("/workspace/inspect.py", res.output)
            finally:
                py_sb.cleanup()

            # 3. reviewer_ro: /workspace/case is READ-ONLY while /workspace/review is WRITABLE
            rev_spec = SandboxSpec(
                task_id="t-rev",
                profile_name="reviewer_ro",
                case_dir=case_ws.case_dir,
                review_dir=case_ws.review_dir,
                helpers_dir=helpers,
                state_root=state_root,
                protected_paths=(root / "protected",),
                resource_limits=ResourceLimits(use_systemd_scope=False, use_prlimit=False),
            )
            rev_sb = ProfiledBubblewrapSandbox(rev_spec)
            try:
                res = rev_sb.execute(
                    "cat /workspace/case/code.py; "
                    "(touch /workspace/case/tamper 2>/dev/null && echo CASE_RW || echo CASE_RO); "
                    "echo '{\"verdict\":\"pass\"}' > /workspace/review/review.json && echo REV_RW"
                )
                self.assertEqual(res.returncode, 0, res.output)
                self.assertIn("SECRET = 99", res.output)
                self.assertIn("CASE_RO", res.output)
                self.assertIn("REV_RW", res.output)
                self.assertTrue((case_ws.review_dir / "review.json").is_file())
                self.assertFalse((case_ws.case_dir / "tamper").exists())
            finally:
                rev_sb.cleanup()

            # 4. submitter_ro: allow_proxy=False strips proxy socket & env even if supplied
            sock_dir = root / "sockdir"
            sock = _make_unix_socket(sock_dir)
            sub_spec = SandboxSpec(
                task_id="t-sub",
                profile_name="submitter_ro",
                case_dir=case_ws.case_dir,
                review_dir=case_ws.review_dir,
                helpers_dir=helpers,
                proxy_socket=sock,
                state_root=state_root,
                protected_paths=(root / "protected",),
                resource_limits=ResourceLimits(use_systemd_scope=False, use_prlimit=False),
            )
            sub_sb = ProfiledBubblewrapSandbox(sub_spec)
            try:
                res = sub_sb.execute("echo proxy=${HTTP_PROXY:-NONE}; test ! -e /run/scope-proxy/proxy.sock && echo NO_SOCK")
                self.assertEqual(res.returncode, 0, res.output)
                self.assertIn("proxy=NONE", res.output)
                self.assertIn("NO_SOCK", res.output)
            finally:
                sub_sb.cleanup()

    def test_container_sandbox_hardened_argv_and_preflight(self):
        from bounty_hunter.sandboxes.base import ResourceLimits, SandboxSpec
        from bounty_hunter.sandboxes.bwrap import SandboxPolicyError, SandboxUnavailableError
        from bounty_hunter.sandboxes.container import ContainerSandbox, build_container_argv

        with tempfile.TemporaryDirectory(prefix="bh-ctr-") as tmp:
            root = Path(tmp).resolve()
            ws = root / "ws"
            ws.mkdir()
            helpers = root / "helpers"
            helpers.mkdir()
            sock = _make_unix_socket(root / "proxy")
            prot = root / "protected"
            prot.mkdir()

            spec = SandboxSpec(
                task_id="ctr-1",
                profile_name="source_python",
                workspace=ws,
                helpers_dir=helpers,
                proxy_socket=sock,
                container_image="ghcr.io/bounty/sandbox:py312",
                protected_paths=(prot,),
                resource_limits=ResourceLimits(memory_mb=768, swap_mb=0, pids_limit=256),
            )
            argv = build_container_argv("podman", spec, ["bash", "-c", "echo hi"])
            joined = " ".join(argv)
            self.assertIn("--network=none", argv)
            self.assertIn("--read-only", argv)
            self.assertIn("--cap-drop=ALL", argv)
            self.assertIn("--security-opt=no-new-privileges", argv)
            self.assertIn("--pids-limit=256", argv)
            self.assertIn("--memory=768m", argv)
            self.assertIn("PYTHONSAFEPATH=1", joined)
            self.assertIn(f"{helpers}:/sandbox/helpers:ro", argv)
            self.assertIn(f"{sock.parent}:/run/scope-proxy:rw", argv)

            # Protected path overlap fails closed
            bad_spec = SandboxSpec(
                task_id="ctr-bad",
                profile_name="source_python",
                workspace=prot,
                container_image="alpine:latest",
                protected_paths=(prot,),
            )
            with self.assertRaises(SandboxPolicyError):
                build_container_argv("podman", bad_spec, ["true"])

            # Unavailable binary fails closed (never falls back to host)
            with mock.patch("shutil.which", return_value=None):
                with self.assertRaises(SandboxUnavailableError):
                    ContainerSandbox(spec, runtime="podman")

            # Mocked podman runtime executes preflight & command cleanly
            def _fake_run(cmd, **kwargs):
                if "PREFLIGHT_OK" in " ".join(cmd):
                    return subprocess.CompletedProcess(cmd, 0, stdout="PREFLIGHT_OK\n", stderr="")
                return subprocess.CompletedProcess(cmd, 0, stdout="CONTAINER_OUT\n", stderr="")

            with mock.patch("shutil.which", return_value="/usr/bin/podman"), mock.patch(
                "subprocess.run", side_effect=_fake_run
            ) as run_mock:
                csb = ContainerSandbox(spec, runtime="podman")
                pf = csb.preflight()
                self.assertTrue(pf.ok)
                res = csb.execute("echo hi")
                self.assertEqual(res.returncode, 0)
                self.assertIn("CONTAINER_OUT", res.output)

                # Fail-closed cwd quoting (never `|| true`, uses shlex.quote)
                csb.execute("echo check", cwd="/workspace/bad dir; id")
                last_cmd_argv = run_mock.call_args.args[0]
                self.assertIn("cd '/workspace/bad dir; id' || exit 1", last_cmd_argv[-1])
                self.assertNotIn("|| true", last_cmd_argv[-1])
                run_mock.side_effect = subprocess.TimeoutExpired("stub", 1, output=b"partial", stderr=b"\xff")
                timeout = csb.execute("echo hi")
                self.assertTrue(timeout.timed_out)
                self.assertEqual((timeout.returncode, timeout.output), (124, "partial\ufffd"))

            # ContainerSandbox env_overrides cannot override immutable proxy/sandbox env vars
            override_spec = SandboxSpec(
                task_id="ctr-env",
                profile_name="source_python",
                workspace=ws,
                proxy_socket=sock,
                container_image="ghcr.io/bounty/sandbox:py312",
                protected_paths=(prot,),
                env_overrides={
                    "http_proxy": "http://evil.example:8080",
                    "https_proxy": "http://evil.example:8080",
                    "all_proxy": "http://evil.example:8080",
                    "PATH": "/evil/bin",
                    "BOUNTY_SCOPE_PROXY_SOCKET": "/evil.sock",
                    "SAFE_CUSTOM": "ok",
                },
            )
            ov_argv = build_container_argv("podman", override_spec, ["true"])
            self.assertNotIn("http_proxy=http://evil.example:8080", ov_argv)
            self.assertNotIn("https_proxy=http://evil.example:8080", ov_argv)
            self.assertNotIn("all_proxy=http://evil.example:8080", ov_argv)
            self.assertNotIn("PATH=/evil/bin", ov_argv)
            self.assertNotIn("BOUNTY_SCOPE_PROXY_SOCKET=/evil.sock", ov_argv)
            self.assertIn("SAFE_CUSTOM=ok", ov_argv)


class MultiHarnessAndMCPTests(unittest.TestCase):
    def test_harness_registry_rejects_proprietary_lockin(self):
        from bounty_hunter.harnesses import create_harness

        for allowed in ("native", "hermes", "opencode", "acp_t3", "generic_cli"):
            h = create_harness(allowed)
            self.assertIsNotNone(h)

        for forbidden in ("claude_code", "codex", "claude", "openai_codex"):
            with self.assertRaises(ValueError):
                create_harness(forbidden)

    def test_native_harness_tool_loop_watchdog_pivot_and_budget_scaler(self):
        from bounty_hunter.harnesses.base import WorkerRequest
        from bounty_hunter.harnesses.native import NativeHarness
        from bounty_hunter.sandboxes.base import CommandResult, ExecutionSandbox, PreflightResult, SandboxSpec

        class _MockSandbox(ExecutionSandbox):
            def __init__(self, spec: SandboxSpec, case_dir: Path) -> None:
                self._spec = spec

            @property
            def spec(self) -> SandboxSpec:
                return self._spec

            @property
            def is_isolated(self) -> bool:
                return True

            def preflight(self) -> PreflightResult:
                return PreflightResult(ok=True, netns="net:[mock]")

            def execute(
                self,
                command: str,
                *,
                cwd: Optional[str] = None,
                timeout: Optional[int] = None,
                stdin_data: Optional[str] = None,
            ) -> CommandResult:
                if "echo poc" in command:
                    return CommandResult(returncode=0, output="POC_CONFIRMED\n")
                return CommandResult(returncode=0, output="no match\n")

            def cleanup(self) -> None:
                return None

        with tempfile.TemporaryDirectory(prefix="bh-native-") as tmp:
            case_dir = Path(tmp).resolve()
            (case_dir / "evidence").mkdir()
            (case_dir / "evidence" / "poc.txt").write_text("poc output\n", encoding="utf-8")
            (case_dir / "scope.json").write_text(
                json.dumps(
                    {
                        "platform": "intigriti",
                        "handle": "acme",
                        "status": "active",
                        "cash_paying": True,
                        "cash_bounty_verified": True,
                        "policy_evidence": "Pays EUR bounties",
                        "allow_active_testing": False,
                        "in_scope": [],
                        "source_assets": [{"url": "https://github.com/acme/app", "ref": "v1.0.0", "bounty_eligible": True}],
                        "verified_at": datetime.now(timezone.utc).isoformat(),
                    }
                ),
                encoding="utf-8",
            )
            chk = HypothesisChecklist(
                case_id="c-nat",
                hypotheses=[
                    Hypothesis(id="H1", statement="Looping branch", status="testing", branch_id="br-1"),
                    Hypothesis(id="H2", statement="Real RCE branch", status="untested"),
                ],
            )
            chk.save(case_dir)

            # Sequence:
            # 1-3: identical sandbox_exec -> warn@2, kill@3 -> pivot from H1 to H2!
            # 4: sandbox_exec on H2 (echo poc)
            # 5: checklist_update unlocking Tier 1
            # 6: checklist_update unlocking Tier 2
            # 7: checklist_update unlocking Tier 3
            # 8: final summary
            responses = [
                Completion(tool_calls=(ToolCall(id="c1", name="sandbox_exec", arguments={"command": "grep foo"}),)),
                Completion(tool_calls=(ToolCall(id="c2", name="sandbox_exec", arguments={"command": "grep foo"}),)),
                Completion(tool_calls=(ToolCall(id="c3", name="sandbox_exec", arguments={"command": "grep foo"}),)),
                Completion(tool_calls=(ToolCall(id="c4", name="sandbox_exec", arguments={"command": "echo poc"}),)),
                Completion(
                    tool_calls=(
                        ToolCall(
                            id="c5",
                            name="checklist_update",
                            arguments={
                                "hypothesis_id": "H2",
                                "status": "testing",
                                "unlock_tier": "tier_1",
                                "reachable_sink": True,
                                "has_hypothesis": True,
                            },
                        ),
                    )
                ),
                Completion(
                    tool_calls=(
                        ToolCall(
                            id="c6",
                            name="checklist_update",
                            arguments={
                                "hypothesis_id": "H2",
                                "status": "testing",
                                "unlock_tier": "tier_2",
                                "poc_confirmed": True,
                                "evidence_refs": ["evidence/poc.txt"],
                            },
                        ),
                    )
                ),
                Completion(
                    tool_calls=(
                        ToolCall(
                            id="c7",
                            name="checklist_update",
                            arguments={
                                "hypothesis_id": "H2",
                                "status": "confirmed",
                                "unlock_tier": "tier_3",
                                "reliable_poc": True,
                                "non_duplicate": True,
                                "cash_eligible": True,
                            },
                        ),
                    )
                ),
                Completion(content="Confirmed H2 after pivoting from stalled H1."),
            ]
            router, prov = _make_router(responses)
            sb = _MockSandbox(SandboxSpec(task_id="t1", workspace=case_dir), case_dir)
            harness = NativeHarness(
                router=router,
                sandbox_factory=lambda spec: sb,
                watchdog=Watchdog(warn_repeats=2, kill_repeats=3, max_idle_turns=6),
                budget_scaler=BudgetScaler(),
            )
            events = []
            outcome = asyncio.run(
                harness.execute(
                    WorkerRequest(
                        task_id="t1",
                        case_id="c-nat",
                        role=Role.RESEARCHER,
                        prompt="Investigate H1 and H2.",
                        case_dir=case_dir,
                        branch_id="br-1",
                        hypothesis_id="H1",
                    ),
                    on_event=events.append,
                )
            )
            self.assertEqual(outcome.status, "completed")
            self.assertEqual(outcome.final_tier, BudgetTier.TIER_3)
            self.assertEqual(outcome.branches_explored, 2)
            # Watchdog warned at 2 and killed branch at 3
            actions = [ev.action for ev in outcome.watchdog_events]
            self.assertIn(WatchdogAction.WARN, actions)
            self.assertIn(WatchdogAction.KILL_BRANCH, actions)
            # Context pruning on pivot: turn 4 (index 3) starts with fresh short message list (system + pivot user msg)
            turn4_msgs, _ = prov.calls[3]
            self.assertLessEqual(len(turn4_msgs), 3)
            # Checklist persisted H1 falsified and H2 confirmed
            saved_chk = HypothesisChecklist.from_case_dir(case_dir)
            self.assertEqual(saved_chk.get_hypothesis("H1").status, "falsified")
            self.assertEqual(saved_chk.get_hypothesis("H2").status, "confirmed")

    def test_native_harness_stagnation_kills_without_untested_branches(self):
        from bounty_hunter.harnesses.base import WorkerRequest
        from bounty_hunter.harnesses.native import NativeHarness
        from bounty_hunter.sandboxes.base import CommandResult, ExecutionSandbox, PreflightResult, SandboxSpec

        class _NoopSandbox(ExecutionSandbox):
            def __init__(self, spec: SandboxSpec) -> None:
                self._spec = spec

            @property
            def spec(self) -> SandboxSpec:
                return self._spec

            @property
            def is_isolated(self) -> bool:
                return True

            def preflight(self) -> PreflightResult:
                return PreflightResult(ok=True)

            def execute(self, command: str, *, cwd=None, timeout=None, stdin_data=None) -> CommandResult:
                return CommandResult(returncode=1, output="failed")

            def cleanup(self) -> None:
                return None

        with tempfile.TemporaryDirectory(prefix="bh-stag-") as tmp:
            case_dir = Path(tmp).resolve()
            chk = HypothesisChecklist(
                case_id="c-stag",
                hypotheses=[Hypothesis(id="H1", statement="Only branch", status="testing", branch_id="br-1")],
            )
            chk.save(case_dir)
            # Distinct commands that fail with no useful output -> one idle model turn each;
            # Layer 2 stagnation kills at max_idle_turns=6.
            responses = [
                Completion(tool_calls=(ToolCall(id=f"c{i}", name="sandbox_exec", arguments={"command": f"echo step-{i}"}),))
                for i in range(8)
            ]
            router, _ = _make_router(responses)
            harness = NativeHarness(
                router=router,
                sandbox_factory=lambda spec: _NoopSandbox(spec),
                watchdog=Watchdog(warn_repeats=2, kill_repeats=3, max_idle_turns=6),
            )
            outcome = asyncio.run(
                harness.execute(
                    WorkerRequest(
                        task_id="t-stag",
                        case_id="c-stag",
                        role=Role.RESEARCHER,
                        prompt="Check H1",
                        case_dir=case_dir,
                    )
                )
            )
            self.assertEqual(outcome.status, "killed_by_watchdog")
            self.assertTrue(any("stagnation" in ev.reason.lower() for ev in outcome.watchdog_events))

    def test_native_harness_counts_idle_per_model_turn_and_rewards_new_output(self):
        from bounty_hunter.harnesses.base import WorkerRequest
        from bounty_hunter.harnesses.native import NativeHarness
        from bounty_hunter.sandboxes.base import CommandResult, ExecutionSandbox, PreflightResult, SandboxSpec

        class _FailSandbox(ExecutionSandbox):
            def __init__(self, spec: SandboxSpec) -> None:
                self._spec = spec

            @property
            def spec(self) -> SandboxSpec:
                return self._spec

            @property
            def is_isolated(self) -> bool:
                return True

            def preflight(self) -> PreflightResult:
                return PreflightResult(ok=True)

            def execute(self, command: str, *, cwd=None, timeout=None, stdin_data=None) -> CommandResult:
                return CommandResult(returncode=1, output="failed")

            def cleanup(self) -> None:
                return None

        class _UniqueOutputSandbox(_FailSandbox):
            def execute(self, command: str, *, cwd=None, timeout=None, stdin_data=None) -> CommandResult:
                return CommandResult(returncode=0, output=f"RESULT:{command}")

        with tempfile.TemporaryDirectory(prefix="bh-turns-") as tmp:
            case_dir = Path(tmp).resolve()
            HypothesisChecklist(
                case_id="c-turns",
                hypotheses=[Hypothesis(id="H1", statement="Only branch", status="testing", branch_id="br-1")],
            ).save(case_dir)
            # Three failing tool calls in one model turn count as ONE idle turn (max_idle_turns=3).
            responses = [
                Completion(tool_calls=tuple(
                    ToolCall(id=f"a{i}", name="sandbox_exec", arguments={"command": f"cmd-{i}"})
                    for i in range(3)
                )),
                Completion(tool_calls=(ToolCall(id="b0", name="sandbox_exec", arguments={"command": "cmd-b"}),)),
                Completion(content="done"),
            ]
            router, _ = _make_router(responses)
            harness = NativeHarness(
                router=router,
                sandbox_factory=lambda spec: _FailSandbox(spec),
                watchdog=Watchdog(warn_repeats=2, kill_repeats=3, max_idle_turns=3),
            )
            outcome = asyncio.run(
                harness.execute(
                    WorkerRequest(
                        task_id="t-turns",
                        case_id="c-turns",
                        role=Role.RESEARCHER,
                        prompt="Check H1",
                        case_dir=case_dir,
                    )
                )
            )
            self.assertEqual(outcome.status, "completed")
            self.assertFalse(any(ev.action == WatchdogAction.KILL_BRANCH for ev in outcome.watchdog_events))

        with tempfile.TemporaryDirectory(prefix="bh-progress-") as tmp:
            case_dir = Path(tmp).resolve()
            HypothesisChecklist(
                case_id="c-progress",
                hypotheses=[Hypothesis(id="H1", statement="Only branch", status="testing", branch_id="br-1")],
            ).save(case_dir)
            responses = [
                Completion(tool_calls=(ToolCall(id=f"u{i}", name="sandbox_exec", arguments={"command": f"inspect-{i}"}),))
                for i in range(4)
            ] + [Completion(content="done")]
            router, _ = _make_router(responses)
            harness = NativeHarness(
                router=router,
                sandbox_factory=lambda spec: _UniqueOutputSandbox(spec),
                watchdog=Watchdog(warn_repeats=2, kill_repeats=3, max_idle_turns=2),
            )
            outcome = asyncio.run(
                harness.execute(
                    WorkerRequest(
                        task_id="t-progress",
                        case_id="c-progress",
                        role=Role.RESEARCHER,
                        prompt="Check H1",
                        case_dir=case_dir,
                    )
                )
            )
            self.assertEqual(outcome.status, "completed")
            self.assertFalse(any(ev.action == WatchdogAction.KILL_BRANCH for ev in outcome.watchdog_events))

    def test_mcp_server_jsonrpc_confinement_and_watchdog(self):
        from bounty_hunter.harnesses.mcp_server import MCPServer
        from bounty_hunter.sandboxes.base import CommandResult, ExecutionSandbox, PreflightResult, SandboxSpec

        class _SandboxSpy(ExecutionSandbox):
            def __init__(self) -> None:
                self._spec = SandboxSpec(task_id="mcp-t", workspace=Path("/tmp"))
                self.cmds: list[str] = []

            @property
            def spec(self) -> SandboxSpec:
                return self._spec

            @property
            def is_isolated(self) -> bool:
                return True

            def preflight(self) -> PreflightResult:
                return PreflightResult(ok=True)

            def execute(self, command: str, *, cwd=None, timeout=None, stdin_data=None) -> CommandResult:
                self.cmds.append(command)
                return CommandResult(returncode=0, output=f"RAN:{command}")

            def cleanup(self) -> None:
                return None

        with tempfile.TemporaryDirectory(prefix="bh-mcp-") as tmp:
            case_dir = Path(tmp).resolve()
            (case_dir / "findings").mkdir()
            (case_dir / "scope.json").write_text(
                json.dumps(
                    {
                        "platform": "yeswehack",
                        "handle": "demo",
                        "program_name": "Demo Program",
                        "program_url": "https://yeswehack.com/programs/demo",
                        "policy_url": "https://yeswehack.com/programs/demo",
                        "status": "active",
                        "cash_paying": True,
                        "cash_bounty_verified": True,
                        "policy_evidence": "Pays USD",
                        "allow_active_testing": True,
                        "in_scope": ["api.example.com"],
                        "out_of_scope": ["admin.example.com"],
                        "rate_limits": {"requests_per_second": 1},
                        "notes": "Test active scope",
                        "source_assets": [],
                        "eligible_http_assets": [
                            {
                                "origin": "https://api.example.com",
                                "paths": ["/"],
                                "bounty_eligible": True,
                                "methods": ["GET", "HEAD"],
                            }
                        ],
                        "verified_at": datetime.now(timezone.utc).isoformat(),
                    }
                ),
                encoding="utf-8",
            )
            spy = _SandboxSpy()
            wd = Watchdog(warn_repeats=2, kill_repeats=3, max_idle_turns=6)
            srv = MCPServer(
                case_dir=case_dir,
                sandbox=spy,
                watchdog=wd,
                task_id="mcp-t",
                branch_id="br-1",
            )

            init_resp = json.loads(
                srv.handle_json_line(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}))
            )
            self.assertEqual(init_resp["id"], 1)
            self.assertIn("tools", init_resp["result"]["capabilities"])

            list_resp = json.loads(
                srv.handle_json_line(json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}))
            )
            tool_names = {t["name"] for t in list_resp["result"]["tools"]}
            self.assertTrue({"sandbox_exec", "scope_fetch", "checklist_update", "fix_verify", "submit_gate_check", "browser_job"} <= tool_names)

            # Out-of-scope fetch fails closed
            oos_resp = json.loads(
                srv.handle_json_line(
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": 3,
                            "method": "tools/call",
                            "params": {"name": "scope_fetch", "arguments": {"url": "https://evil.invalid/steal"}},
                        }
                    )
                )
            )
            self.assertTrue(oos_resp["result"]["isError"])

            # Unapproved HTTP method (POST on GET/HEAD-only scope) fails closed
            post_resp = json.loads(
                srv.handle_json_line(
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": 31,
                            "method": "tools/call",
                            "params": {
                                "name": "scope_fetch",
                                "arguments": {"url": "https://api.example.com/v1", "method": "POST"},
                            },
                        }
                    )
                )
            )
            self.assertTrue(post_resp["result"]["isError"])
            self.assertIn("POST", post_resp["result"]["content"][0]["text"])

            # CRLF / colon in header names or values is rejected before fetch
            crlf_resp = json.loads(
                srv.handle_json_line(
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": 32,
                            "method": "tools/call",
                            "params": {
                                "name": "scope_fetch",
                                "arguments": {
                                    "url": "https://api.example.com/v1",
                                    "method": "GET",
                                    "headers": {"X-Test": "ok\r\nInjected: bad"},
                                },
                            },
                        }
                    )
                )
            )
            self.assertTrue(crlf_resp["result"]["isError"])
            self.assertIn("header", crlf_resp["result"]["content"][0]["text"].lower())

            # fix_verify rejects path escape
            esc_resp = json.loads(
                srv.handle_json_line(
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": 4,
                            "method": "tools/call",
                            "params": {"name": "fix_verify", "arguments": {"finding_id": "../outside"}},
                        }
                    )
                )
            )
            self.assertTrue(esc_resp["result"]["isError"])

            # sandbox_exec runs inside sandbox and Watchdog kills on 3rd identical repeat
            for req_id in (5, 6, 7):
                r = json.loads(
                    srv.handle_json_line(
                        json.dumps(
                            {
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "method": "tools/call",
                                "params": {"name": "sandbox_exec", "arguments": {"command": "id"}},
                            }
                        )
                    )
                )
                if req_id == 7:
                    self.assertTrue(r["result"]["isError"])
                    self.assertIn("KILL_BRANCH", r["result"]["content"][0]["text"])
            self.assertEqual(spy.cmds, ["id", "id"])

            # HTTP bind rejects non-loopback, accepts 127.0.0.1
            with self.assertRaises(ValueError):
                srv.start_http(host="0.0.0.0", port=0)
            import urllib.request

            host, port = srv.start_http(host="127.0.0.1", port=0)
            try:
                req_http = urllib.request.Request(
                    f"http://{host}:{port}/mcp",
                    data=json.dumps({"jsonrpc": "2.0", "id": 88, "method": "ping"}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req_http, timeout=5) as resp:
                    ping_out = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(ping_out["id"], 88)
                    self.assertEqual(ping_out["result"], {})
            finally:
                srv.stop_http()

    def test_native_harness_cost_cap_and_real_bwrap_read_search_tools(self):
        from bounty_hunter.harnesses.base import WorkerRequest
        from bounty_hunter.harnesses.native import NativeHarness
        from bounty_hunter.sandboxes.base import ResourceLimits, SandboxSpec
        from bounty_hunter.sandboxes.profiles import ProfiledBubblewrapSandbox

        with tempfile.TemporaryDirectory(prefix="bh-cap-") as tmp:
            case_dir = Path(tmp).resolve()
            (case_dir / "target.py").write_text("def vuln(x):\n    return eval(x)\n", encoding="utf-8")

            # 1. CostTracker hard token cap fails closed with budget_exceeded
            responses = [
                Completion(
                    tool_calls=(ToolCall(id="c1", name="search_files", arguments={"pattern": "eval"}),),
                    usage=UsageCost(input_tokens=600, output_tokens=500),
                ),
                Completion(content="should not reach second turn"),
            ]
            router, _ = _make_router(responses, caps=BudgetCaps(per_case_tokens=1000))
            if BWRAP_WORKS:
                factory = lambda spec: ProfiledBubblewrapSandbox(
                    SandboxSpec(
                        task_id=spec.task_id,
                        profile_name="source_python",
                        workspace=case_dir,
                        state_root=case_dir.parent / "sb-state-cap",
                        protected_paths=(case_dir.parent / "prot",),
                        resource_limits=ResourceLimits(use_systemd_scope=False, use_prlimit=False),
                    )
                )
            else:
                from bounty_hunter.sandboxes.base import CommandResult, ExecutionSandbox, PreflightResult

                class _FakeSB(ExecutionSandbox):
                    def __init__(self, s):
                        self._s = s

                    @property
                    def spec(self):
                        return self._s

                    @property
                    def is_isolated(self):
                        return True

                    def preflight(self):
                        return PreflightResult(ok=True)

                    def execute(self, command, *, cwd=None, timeout=None, stdin_data=None):
                        return CommandResult(returncode=0, output="target.py:2: return eval(x)")

                    def cleanup(self):
                        return None

                factory = _FakeSB

            harness = NativeHarness(router=router, sandbox_factory=factory)
            outcome = asyncio.run(
                harness.execute(
                    WorkerRequest(
                        task_id="cap-1",
                        case_id="c-cap",
                        role=Role.RESEARCHER,
                        prompt="Search for eval",
                        case_dir=case_dir,
                    )
                )
            )
            self.assertEqual(outcome.status, "budget_exceeded")

            # 2. Real bwrap read_file & search_files inside NativeHarness
            if BWRAP_WORKS:
                ok_responses = [
                    Completion(tool_calls=(ToolCall(id="s1", name="search_files", arguments={"pattern": "eval"}),)),
                    Completion(tool_calls=(ToolCall(id="r1", name="read_file", arguments={"path": "target.py", "start_line": 1, "end_line": 5}),)),
                    Completion(content="Found eval sink in target.py"),
                ]
                ok_router, ok_prov = _make_router(ok_responses)
                ok_harness = NativeHarness(router=ok_router, sandbox_factory=factory)
                ok_outcome = asyncio.run(
                    ok_harness.execute(
                        WorkerRequest(
                            task_id="rw-1",
                            case_id="c-rw",
                            role=Role.RESEARCHER,
                            prompt="Inspect target.py",
                            case_dir=case_dir,
                        )
                    )
                )
                self.assertEqual(ok_outcome.status, "completed")
                tool_msgs = [m.content for m in ok_prov.calls[-1][0] if m.role == "tool"]
                self.assertTrue(any("return eval(x)" in m for m in tool_msgs))

    def test_hermes_opencode_acp_and_generic_cli_adapters(self):
        from bounty_hunter.harnesses.acp_t3 import ACPHarness
        from bounty_hunter.harnesses.base import WorkerRequest
        from bounty_hunter.harnesses.generic_cli import GenericCLIHarness
        from bounty_hunter.harnesses.hermes import HermesHarness, role_to_hermes_profile
        from bounty_hunter.harnesses.opencode import OpenCodeHarness

        self.assertEqual(role_to_hermes_profile(Role.SCOUT), "bounty-scout")
        self.assertEqual(role_to_hermes_profile(Role.RESEARCHER), "bounty-researcher")
        self.assertEqual(role_to_hermes_profile(Role.REVIEWER), "bounty-reviewer")
        self.assertEqual(role_to_hermes_profile(Role.SUBMITTER), "bounty-submitter")
        self.assertEqual(role_to_hermes_profile("bounty"), "bounty")

        with tempfile.TemporaryDirectory(prefix="bh-ext-") as tmp:
            case_dir = Path(tmp).resolve()
            req = WorkerRequest(
                task_id="ext-1",
                case_id="c-ext",
                role=Role.RESEARCHER,
                prompt="Check target",
                case_dir=case_dir,
            )

            # HermesHarness builds safe argv without shell=True
            hh = HermesHarness(hermes_bin="/usr/bin/hermes")
            argv, env = hh.build_command(req)
            self.assertEqual(argv[0], "/usr/bin/hermes")
            self.assertIn("bounty-researcher", argv)
            self.assertEqual(env["HERMES_KANBAN_WORKSPACE"], str(case_dir))

            # OpenCodeHarness streams JSONL events into Watchdog and attaches MCP config
            oc = OpenCodeHarness(command="opencode")
            with mock.patch("shutil.which", return_value="/usr/bin/opencode"):
                oc_argv, oc_cfg_path = oc.prepare_run(req, case_dir)
                self.assertEqual(oc_argv[0], "/usr/bin/opencode")
                self.assertIn("--format", oc_argv)
                self.assertTrue(oc_cfg_path.is_file())
                cfg_data = json.loads(oc_cfg_path.read_text(encoding="utf-8"))
                self.assertIn("bounty_scoped_mcp", cfg_data.get("mcp", {}))
                oc_cfg_path.unlink()

            # Simulate OpenCode JSONL stdout with a repeating tool call -> Watchdog kills process
            jsonl = "\n".join(
                [
                    json.dumps({"type": "tool_use", "part": {"tool": "sandbox_exec", "input": {"command": "ls"}, "output": "same"}}),
                    json.dumps({"type": "tool_use", "part": {"tool": "sandbox_exec", "input": {"command": "ls"}, "output": "same"}}),
                    json.dumps({"type": "tool_use", "part": {"tool": "sandbox_exec", "input": {"command": "ls"}, "output": "same"}}),
                ]
            ) + "\n"

            class _FakeProc:
                def __init__(self, out: str) -> None:
                    self.stdout = io.StringIO(out)
                    self.stderr = io.StringIO("")
                    self.stdin = io.StringIO()
                    self.returncode = 0
                    self.killed = False

                def poll(self):
                    return self.returncode

                def wait(self, timeout=None):
                    return self.returncode

                def kill(self):
                    self.killed = True
                    self.returncode = -9

                def terminate(self):
                    self.killed = True
                    self.returncode = -15

            fake_oc_proc = _FakeProc(jsonl)
            with mock.patch("shutil.which", return_value="/usr/bin/opencode"), mock.patch(
                "subprocess.Popen", return_value=fake_oc_proc
            ) as popen_mock:
                oc_outcome = asyncio.run(oc.execute(req))
                self.assertFalse(popen_mock.call_args.kwargs.get("shell", False))
                self.assertEqual(oc_outcome.status, "killed_by_watchdog")
                self.assertTrue(fake_oc_proc.killed)

            # ACPHarness (T3 Code / ACP stdio JSON-RPC) attaches MCP and blocks raw host bash permission
            acp = ACPHarness(command="t3")
            acp_lines = "\n".join(
                [
                    json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": 1}}),
                    json.dumps({"jsonrpc": "2.0", "id": 2, "result": {"sessionId": "sess-1"}}),
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": 99,
                            "method": "session/request_permission",
                            "params": {"toolCall": {"kind": "execute", "title": "host_bash"}},
                        }
                    ),
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "method": "session/update",
                            "params": {"update": {"sessionUpdate": "agent_message_chunk", "content": {"text": "Finished safely"}}},
                        }
                    ),
                    json.dumps({"jsonrpc": "2.0", "id": 3, "result": {"stopReason": "end_turn"}}),
                ]
            ) + "\n"

            class _ACPProc(_FakeProc):
                def __init__(self, out: str) -> None:
                    super().__init__(out)
                    self.written: list[str] = []
                    self.stdin = self

                def write(self, data: str) -> int:
                    self.written.append(data)
                    return len(data)

                def close(self) -> None:
                    self.stdin = None

                def flush(self) -> None:
                    return None

            acp_proc = _ACPProc(acp_lines)
            with mock.patch("shutil.which", return_value="/usr/bin/t3"), mock.patch(
                "subprocess.Popen", return_value=acp_proc
            ):
                acp_outcome = asyncio.run(acp.execute(req))
                self.assertEqual(acp_outcome.status, "completed")
                sent_payloads = "".join(acp_proc.written)
                self.assertIn('"mcpServers"', sent_payloads)
                # Denied raw host execute permission!
                self.assertIn('"cancelled"', sent_payloads)

            for invalid in ("", acp_lines.splitlines()[0], acp_lines.replace("sess-1", ""),
                            acp_lines.replace("end_turn", "cancelled"),
                            acp_lines.replace('"result": {"stopReason"', '"error": {"stopReason"')):
                with self.subTest(stream=invalid), mock.patch("shutil.which", return_value="/usr/bin/t3"), \
                        mock.patch("subprocess.Popen", return_value=_ACPProc(invalid)):
                    self.assertEqual(asyncio.run(acp.execute(req)).status, "error")

            # GenericCLIHarness enforces NO shell=True and safe argv templates
            gcli = GenericCLIHarness(
                command="goose",
                args_template=["run", "--no-session", "--mcp", "{mcp_config}", "--prompt", "{prompt}"],
            )
            with mock.patch("shutil.which", return_value="/usr/bin/goose"):
                g_argv = gcli.build_argv(req, mcp_config=case_dir / "mcp.json")
                self.assertEqual(g_argv[0], "/usr/bin/goose")
                self.assertIn(req.prompt, g_argv)
            with mock.patch("shutil.which", return_value="/fake/cli"), mock.patch(
                "subprocess.Popen", side_effect=OSError("spawn failed")
            ):
                self.assertEqual(asyncio.run(gcli.execute(req)).status, "error")
                with self.assertRaisesRegex(OSError, "spawn failed"):
                    asyncio.run(oc.execute(req))
                self.assertEqual(list(case_dir.glob(".*-mcp-*.json")), [])
            # Shell injection in executable raises error
            with self.assertRaises(ValueError):
                GenericCLIHarness(command="goose; rm -rf /", args_template=[])

    def test_native_scope_fetch_method_headers_and_hung_subprocess_timeout(self):
        import argparse
        from bounty_hunter.harnesses.base import WorkerRequest
        from bounty_hunter.harnesses.generic_cli import GenericCLIHarness
        from bounty_hunter.harnesses.mcp_server import _build_main_sandbox_spec
        from bounty_hunter.harnesses.native import NativeHarness
        from bounty_hunter.sandboxes.base import CommandResult, ExecutionSandbox, PreflightResult, SandboxSpec

        class _NoopSandbox(ExecutionSandbox):
            def __init__(self, spec: SandboxSpec) -> None:
                self._spec = spec

            @property
            def spec(self) -> SandboxSpec:
                return self._spec

            @property
            def is_isolated(self) -> bool:
                return True

            def preflight(self) -> PreflightResult:
                return PreflightResult(ok=True)

            def execute(self, command: str, *, cwd=None, timeout=None, stdin_data=None) -> CommandResult:
                return CommandResult(returncode=0, output="ok")

            def cleanup(self) -> None:
                return None

        with tempfile.TemporaryDirectory(prefix="bh-reg-") as tmp:
            case_dir = Path(tmp).resolve()
            (case_dir / "scope.json").write_text(
                json.dumps(
                    {
                        "platform": "yeswehack",
                        "handle": "demo",
                        "program_name": "Demo Program",
                        "program_url": "https://yeswehack.com/programs/demo",
                        "policy_url": "https://yeswehack.com/programs/demo",
                        "status": "active",
                        "cash_paying": True,
                        "cash_bounty_verified": True,
                        "policy_evidence": "Pays USD",
                        "allow_active_testing": True,
                        "in_scope": ["api.example.com"],
                        "out_of_scope": [],
                        "rate_limits": {"requests_per_second": 1},
                        "notes": "Test active scope",
                        "source_assets": [],
                        "eligible_http_assets": [
                            {
                                "origin": "https://api.example.com",
                                "paths": ["/"],
                                "bounty_eligible": True,
                                "methods": ["GET", "HEAD"],
                            }
                        ],
                        "verified_at": datetime.now(timezone.utc).isoformat(),
                    }
                ),
                encoding="utf-8",
            )

            # NativeHarness rejects invalid headers and unapproved POST on GET-only scope
            responses = [
                Completion(
                    tool_calls=(
                        ToolCall(
                            id="h1",
                            name="scope_fetch",
                            arguments={"url": "https://api.example.com/v1", "method": "GET", "headers": "bad"},
                        ),
                    )
                ),
                Completion(
                    tool_calls=(
                        ToolCall(
                            id="h2",
                            name="scope_fetch",
                            arguments={"url": "https://api.example.com/v1", "method": "POST"},
                        ),
                    )
                ),
                Completion(content="stopped"),
            ]
            router, prov = _make_router(responses)
            nh = NativeHarness(router=router, sandbox_factory=lambda s: _NoopSandbox(s))
            outcome = asyncio.run(
                nh.execute(
                    WorkerRequest(
                        task_id="reg-1",
                        case_id="c-reg",
                        role=Role.RESEARCHER,
                        prompt="test scope_fetch",
                        case_dir=case_dir,
                    )
                )
            )
            # First call fails header validation; second call hits 403 policy error -> Watchdog kills branch
            self.assertEqual(outcome.status, "killed_by_watchdog")
            first_tool_msg = [m.content for m in prov.calls[1][0] if m.role == "tool"][0]
            self.assertIn("headers", first_tool_msg.lower())

            # Hung subprocess leaving stdout open is terminated cleanly on timeout_seconds
            hung = GenericCLIHarness(
                command=sys.executable,
                args_template=["-c", "import time; time.sleep(10)"],
            )
            hung_outcome = asyncio.run(
                hung.execute(
                    WorkerRequest(
                        task_id="hung-1",
                        case_id="c-reg",
                        role=Role.RESEARCHER,
                        prompt="sleep",
                        case_dir=case_dir,
                        timeout_seconds=0.2,
                    )
                )
            )
            self.assertEqual(hung_outcome.status, "killed_by_watchdog")
            self.assertEqual(hung_outcome.error, "timeout")

            # mcp_server._build_main_sandbox_spec forwards --proxy-socket and BOUNTY_SCOPE_PROXY_SOCKET
            sock = _make_unix_socket(case_dir / "sockdir")
            spec_cli = _build_main_sandbox_spec(
                argparse.Namespace(
                    case_dir=str(case_dir),
                    profile="source_python",
                    task_id="mcp-1",
                    proxy_socket=str(sock),
                )
            )
            self.assertEqual(spec_cli.proxy_socket, sock)
            with mock.patch.dict(os.environ, {"BOUNTY_SCOPE_PROXY_SOCKET": str(sock)}):
                spec_env = _build_main_sandbox_spec(
                    argparse.Namespace(
                        case_dir=str(case_dir),
                        profile="source_python",
                        task_id="mcp-2",
                        proxy_socket=None,
                    )
                )
                self.assertEqual(spec_env.proxy_socket, sock)


class HermesPluginAndPromptsTests(unittest.TestCase):
    def test_hermes_plugin_wrapper_and_manifest(self):
        plugin_yaml = WORKSPACE / "adapters" / "hermes_plugin" / "plugin.yaml"
        self.assertTrue(plugin_yaml.is_file())
        meta = yaml.safe_load(plugin_yaml.read_text(encoding="utf-8"))
        self.assertEqual(meta["name"], "bwrap-sandbox")
        self.assertEqual(meta["kind"], "backend")

        sys.path.insert(0, str(WORKSPACE))
        try:
            import adapters.hermes_plugin as hp

            registered = []

            class _Ctx:
                def get_config(self, key, default=None):
                    return {"workspace_root": str(WORKSPACE)}.get(key, default)

                def register_terminal_environment_provider(self, prov):
                    registered.append(prov)

            hp.register(_Ctx())
            self.assertEqual(len(registered), 1)
            self.assertEqual(registered[0].name, "bwrap_sandbox")
        finally:
            if str(WORKSPACE) in sys.path:
                sys.path.remove(str(WORKSPACE))

    def test_role_prompts_are_platform_and_harness_neutral(self):
        prompts_dir = WORKSPACE / "src" / "bounty_hunter" / "roles" / "prompts"
        expected = (
            "scout.md",
            "lead_analyst.md",
            "planner.md",
            "researcher.md",
            "fixer.md",
            "report_writer.md",
            "reviewer.md",
            "second_opinion.md",
            "submitter.md",
        )
        for fname in expected:
            fpath = prompts_dir / fname
            self.assertTrue(fpath.is_file(), f"missing prompt {fname}")
            text = fpath.read_text(encoding="utf-8")
            self.assertGreater(len(text.strip()), 100)
            low = text.lower()
            self.assertNotIn("ollama", low, f"{fname} must not hardcode Ollama")
            self.assertNotIn("claude code", low, f"{fname} must be harness-neutral")
            self.assertNotIn("codex", low, f"{fname} must be harness-neutral")
            self.assertNotIn("hackerone only", low, f"{fname} must be platform-neutral")

        self.assertIn("checklist.json", (prompts_dir / "researcher.md").read_text(encoding="utf-8"))
        self.assertIn("fix.patch", (prompts_dir / "fixer.md").read_text(encoding="utf-8"))
        self.assertIn("second-opinion", (prompts_dir / "second_opinion.md").read_text(encoding="utf-8").lower())


if __name__ == "__main__":
    unittest.main()
