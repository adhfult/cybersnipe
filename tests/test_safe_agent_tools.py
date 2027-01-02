"""Tests for the fail-closed SafeTypedTools bridge (P1 typed agent tool layer)."""

from __future__ import annotations

import asyncio
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from bounty_hunter.llm.types import ToolDef
from bounty_hunter.tools.safe_agent import (
    MAX_WRITE_BYTES,
    SAFE_TYPED_TOOL_DEFINITIONS,
    SafeTypedTools,
)
from bounty_hunter.tools.sdk import (
    ActiveGrantConfig,
    FfufSDK,
    FoundrySDK,
    HttpxSDK,
    KatanaSDK,
    NucleiSDK,
    SemgrepSDK,
    ToolFinding,
    ToolResult,
)

EXPECTED_TOOLS = {
    "nuclei_scan",
    "httpx_probe",
    "ffuf_scan",
    "katana_scan",
    "semgrep_scan",
    "ast_grep_scan",
    "gitleaks_scan",
    "slither_scan",
    "foundry_test",
    "js_extract",
    "write_file",
    "edit_file",
    "http_request",
    "protocol_scan",
    "stateful_scenario",
    "browser_job",
    "response_signals",
    "cvss_score",
    "security_rules",
    "classify_response",
    "oauth_redirect_eval",
    "mass_assignment_eval",
    "stored_marker_eval",
    "risky_surface_scan",
    "workflow_integrity_checklist",
    "false_positive_memory",
    "cors_proof",
    "differential_auth",
    "list_files",
    "move_file",
    "delete_file",
}


def make_scope(*, origin: str = "https://app.example.test", verified_at: datetime | None = None) -> dict:
    now = verified_at or datetime.now(timezone.utc)
    return {
        "platform": "hackerone",
        "program_name": "Example Program",
        "program_url": "https://hackerone.com/example",
        "policy_url": "https://hackerone.com/example",
        "verified_at": now.isoformat(),
        "status": "active",
        "allow_active_testing": True,
        "in_scope": ["app.example.test"],
        "out_of_scope": [],
        "rate_limits": {"requests_per_second": 10},
        "notes": "test scope",
        "source_assets": [],
        "cash_paying": True,
        "cash_bounty_verified": True,
        "policy_evidence": "Testing https://app.example.test is authorized.",
        "eligible_http_assets": [
            {
                "origin": origin,
                "paths": ["/api/"],
                "excluded_paths": ["/api/admin/"],
                "bounty_eligible": True,
            }
        ],
    }


def make_grant(**overrides) -> ActiveGrantConfig:
    values = {
        "proxy_url": "http://127.0.0.1:18080",
        "max_rps": 10.0,
        "safe_harbor_headers": {"X-Bug-Bounty": "HackerOne-test"},
        "granted_origins": ("https://app.example.test",),
        "granted_prefixes": ("https://app.example.test/api/",),
    }
    values.update(overrides)
    return ActiveGrantConfig(**values)


class FakeNucleiSDK:
    def __init__(self):
        self.calls = []

    def scan(self, targets, *, grant, tags=(), templates=(), extra_args=(), strict=False):
        self.calls.append(
            {
                "targets": list(targets),
                "proxy_url": grant.proxy_url,
                "headers": dict(grant.safe_harbor_headers),
                "tags": tuple(tags),
                "templates": tuple(templates),
                "extra_args": tuple(extra_args),
            }
        )
        return ToolResult(
            tool="nuclei",
            ok=True,
            findings=(
                ToolFinding(
                    tool="nuclei",
                    rule_id="exposure-test",
                    severity="low",
                    url=targets[0],
                    message="fake finding",
                ),
            ),
        )


class FakeHttpxSDK:
    def __init__(self):
        self.calls = []

    def probe(self, urls, *, grant, extra_args=(), strict=False):
        self.calls.append({"urls": list(urls), "proxy_url": grant.proxy_url, "headers": dict(grant.safe_harbor_headers)})
        return ToolResult(
            tool="httpx",
            ok=True,
            findings=(ToolFinding(tool="httpx", rule_id="httpx-probe", url=urls[0], message="status=200"),),
        )


class FakeFfufSDK:
    def __init__(self):
        self.calls = []

    def fuzz(self, url_template, *, wordlist, grant, method="GET", extra_args=(), strict=False):
        self.calls.append(
            {
                "url_template": url_template,
                "wordlist": Path(wordlist),
                "proxy_url": grant.proxy_url,
                "method": method,
            }
        )
        return ToolResult(
            tool="ffuf",
            ok=True,
            findings=(ToolFinding(tool="ffuf", rule_id="ffuf-hit", url=url_template, message="status=200"),),
        )


class FakeKatanaSDK:
    def __init__(self):
        self.calls = []

    def crawl(self, seed_url, *, grant, depth=2, extra_args=(), strict=False):
        self.calls.append({"seed_url": seed_url, "proxy_url": grant.proxy_url, "depth": depth})
        return ToolResult(
            tool="katana",
            ok=True,
            findings=(ToolFinding(tool="katana", rule_id="katana-endpoint", url=seed_url, message="endpoint"),),
        )


class FakeStaticSDK:
    def __init__(self, tool_name: str):
        self.tool_name = tool_name
        self.calls = []

    def scan(self, root, **kwargs):
        self.calls.append({"root": Path(root), **kwargs})
        return ToolResult(
            tool=self.tool_name,
            ok=True,
            findings=(
                ToolFinding(
                    tool=self.tool_name,
                    rule_id="fake-rule",
                    file="src/app.py",
                    line=1,
                    message="fake static finding",
                ),
            ),
        )

    def analyze(self, target, **kwargs):
        self.calls.append({"target": Path(target), **kwargs})
        return ToolResult(
            tool=self.tool_name,
            ok=True,
            findings=(ToolFinding(tool=self.tool_name, rule_id="fake-sol", file="A.sol", line=2),),
        )


class FakeFoundrySDK:
    def __init__(self):
        self.calls = []

    def forge_test(self, project_dir, *, match_test="", fork_url="", extra_args=(), strict=False):
        self.calls.append(
            {
                "project_dir": Path(project_dir),
                "match_test": match_test,
                "fork_url": fork_url,
                "extra_args": tuple(extra_args),
            }
        )
        return ToolResult(tool="foundry", ok=True, raw_output="Ran 1 test: passed")


class DefinitionTests(unittest.TestCase):
    def test_definitions_include_expected_tools_and_are_tooldef_compatible(self) -> None:
        defs = SafeTypedTools.__new__(SafeTypedTools).definitions()  # type: ignore[misc]
        self.assertEqual(len(defs), len(EXPECTED_TOOLS))
        self.assertEqual({d.name for d in defs}, EXPECTED_TOOLS)
        self.assertEqual({d.name for d in defs}, {d.name for d in SAFE_TYPED_TOOL_DEFINITIONS})
        for definition in defs:
            self.assertIsInstance(definition, ToolDef)
            payload = definition.to_dict()
            self.assertEqual(payload["name"], definition.name)
            self.assertTrue(payload["description"])
            json.dumps(payload)
            self.assertEqual(payload["parameters"].get("type"), "object")

    def test_execute_unknown_tool_returns_error_without_crashing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tools = SafeTypedTools(case_dir=tmp)
            output, progress, err = asyncio.run(tools.execute("not_a_tool", {}))
        payload = json.loads(output)
        self.assertFalse(payload["ok"])
        self.assertFalse(progress)
        self.assertEqual(err, 400)


class ActiveToolSafetyTests(unittest.TestCase):
    def _tools(self, tmp: str, *, grant=None, scope=None, sdk_overrides=None, **kwargs) -> SafeTypedTools:
        return SafeTypedTools(
            case_dir=tmp,
            scope=scope if scope is not None else make_scope(),
            active_grant=grant,
            sdk_overrides=sdk_overrides,
            **kwargs,
        )

    def test_network_tools_denied_without_active_grant(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            case = Path(tmp)
            (case / "words.txt").write_text("health\n", encoding="utf-8")
            nuclei = FakeNucleiSDK()
            httpx = FakeHttpxSDK()
            ffuf = FakeFfufSDK()
            katana = FakeKatanaSDK()
            tools = self._tools(
                tmp,
                grant=None,
                sdk_overrides={"nuclei": nuclei, "httpx": httpx, "ffuf": ffuf, "katana": katana},
            )
            calls = [
                ("nuclei_scan", {"target": "https://app.example.test/api/health"}),
                ("httpx_probe", {"url": "https://app.example.test/api/health"}),
                ("ffuf_scan", {"url_template": "https://app.example.test/api/FUZZ", "wordlist": "words.txt"}),
                ("katana_scan", {"url": "https://app.example.test/api/health"}),
            ]
            for name, args in calls:
                output, progress, err = asyncio.run(tools.execute(name, args))
                payload = json.loads(output)
                self.assertFalse(payload["ok"], name)
                self.assertEqual(err, 403, name)
                self.assertFalse(progress)
                self.assertIn(payload["code"], ("no_active_grant",), name)
                self.assertTrue(payload["error"])
            self.assertEqual(nuclei.calls, [])
            self.assertEqual(httpx.calls, [])
            self.assertEqual(ffuf.calls, [])
            self.assertEqual(katana.calls, [])

    def test_network_tools_require_scope_and_in_scope_target(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            httpx = FakeHttpxSDK()
            tools = self._tools(tmp, grant=make_grant(), sdk_overrides={"httpx": httpx})
            for bad_url in (
                "https://other.example.test/api/health",
                "https://app.example.test/admin",
                "https://app.example.test/api/admin/users",
                "http://app.example.test/api/health",
                "https://app.example.test:8443/api/health",
            ):
                output, progress, err = asyncio.run(tools.execute("httpx_probe", {"url": bad_url}))
                payload = json.loads(output)
                self.assertFalse(payload["ok"], bad_url)
                self.assertEqual(err, 403, bad_url)
                self.assertFalse(progress)
            self.assertEqual(httpx.calls, [])

            # Missing scope is fail-closed even with a valid grant.
            tools_no_scope = SafeTypedTools(
                case_dir=tmp,
                scope=None,
                active_grant=make_grant(),
                sdk_overrides={"httpx": httpx},
            )
            output, _progress, err = asyncio.run(
                tools_no_scope.execute("httpx_probe", {"url": "https://app.example.test/api/health"})
            )
            payload = json.loads(output)
            self.assertFalse(payload["ok"])
            self.assertEqual(err, 403)
            self.assertEqual(httpx.calls, [])

    def test_active_tools_pass_proxy_grant_and_allowlisted_params_to_sdks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            case = Path(tmp)
            (case / "words.txt").write_text("health\nstatus\n", encoding="utf-8")
            nuclei = FakeNucleiSDK()
            httpx = FakeHttpxSDK()
            ffuf = FakeFfufSDK()
            katana = FakeKatanaSDK()
            tools = self._tools(
                tmp,
                grant=make_grant(),
                sdk_overrides={"nuclei": nuclei, "httpx": httpx, "ffuf": ffuf, "katana": katana},
            )

            out, progress, err = asyncio.run(
                tools.execute(
                    "httpx_probe",
                    {"url": "https://app.example.test/api/health", "extra_args": ["-status-code"]},
                )
            )
            payload = json.loads(out)
            self.assertTrue(payload["ok"])
            self.assertTrue(progress)
            self.assertIsNone(err)
            self.assertEqual(httpx.calls[0]["proxy_url"], "http://127.0.0.1:18080")
            self.assertEqual(httpx.calls[0]["headers"], {"X-Bug-Bounty": "HackerOne-test"})

            out = json.loads(
                asyncio.run(
                    tools.execute(
                        "nuclei_scan",
                        {"target": "https://app.example.test/api/health", "tags": ["misconfig"]},
                    )
                )[0]
            )
            self.assertTrue(out["ok"])
            self.assertEqual(nuclei.calls[0]["proxy_url"], "http://127.0.0.1:18080")
            self.assertEqual(nuclei.calls[0]["tags"], ("misconfig",))

            out = json.loads(
                asyncio.run(
                    tools.execute(
                        "katana_scan",
                        {"url": "https://app.example.test/api/health", "depth": 99},
                    )
                )[0]
            )
            self.assertTrue(out["ok"])
            self.assertEqual(katana.calls[0]["depth"], 3)

            out = json.loads(
                asyncio.run(
                    tools.execute(
                        "ffuf_scan",
                        {
                            "url_template": "https://app.example.test/api/FUZZ",
                            "wordlist": "words.txt",
                            "method": "head",
                        },
                    )
                )[0]
            )
            self.assertTrue(out["ok"])
            self.assertEqual(ffuf.calls[0]["method"], "HEAD")
            self.assertEqual(ffuf.calls[0]["wordlist"], case.resolve() / "words.txt")

    def test_active_sdk_allowlist_and_flag_denials_are_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            case = Path(tmp)
            (case / "words.txt").write_text("health\n", encoding="utf-8")
            # Use real SDK wrappers with missing binaries: validation happens before any execution.
            tools = self._tools(tmp, grant=make_grant())
            denials = [
                ("nuclei_scan", {"target": "https://app.example.test/api/health", "tags": ["dos"]}),
                (
                    "nuclei_scan",
                    {
                        "target": "https://app.example.test/api/health",
                        "templates": ["http/fuzzing/sqli.yaml"],
                    },
                ),
                (
                    "nuclei_scan",
                    {
                        "target": "https://app.example.test/api/health",
                        "extra_args": ["-proxy", "http://evil.example:8080"],
                    },
                ),
                (
                    "httpx_probe",
                    {"url": "https://app.example.test/api/health", "extra_args": ["-rl", "500"]},
                ),
                (
                    "ffuf_scan",
                    {
                        "url_template": "https://app.example.test/api/FUZZ",
                        "wordlist": "words.txt",
                        "method": "DELETE",
                    },
                ),
                (
                    "ffuf_scan",
                    {
                        "url_template": "https://app.example.test/api/FUZZ",
                        "wordlist": "words.txt",
                        "extra_args": ["-x", "http://evil.example:8080"],
                    },
                ),
                (
                    "katana_scan",
                    {"url": "https://app.example.test/api/health", "extra_args": ["-headless"]},
                ),
            ]
            for name, args in denials:
                output, progress, err = asyncio.run(tools.execute(name, args))
                payload = json.loads(output)
                self.assertFalse(payload["ok"], (name, args))
                self.assertEqual(err, 403, (name, args))
                self.assertFalse(progress)

    def test_active_tools_handle_missing_binaries_gracefully(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            case = Path(tmp)
            (case / "words.txt").write_text("health\n", encoding="utf-8")
            # Force the "binary missing" path regardless of binaries installed on the test host.
            tools = self._tools(
                tmp,
                grant=make_grant(),
                sdk_overrides={
                    "httpx": HttpxSDK(binary_candidates=[]),
                    "nuclei": NucleiSDK(binary_candidates=[]),
                    "katana": KatanaSDK(binary_candidates=[]),
                    "ffuf": FfufSDK(binary_candidates=[]),
                },
            )
            for name, args in (
                ("httpx_probe", {"url": "https://app.example.test/api/health"}),
                ("nuclei_scan", {"target": "https://app.example.test/api/health"}),
                ("katana_scan", {"url": "https://app.example.test/api/health"}),
                (
                    "ffuf_scan",
                    {"url_template": "https://app.example.test/api/FUZZ", "wordlist": "words.txt"},
                ),
            ):
                output, _progress, _err = asyncio.run(tools.execute(name, args))
                payload = json.loads(output)
                self.assertFalse(payload["ok"], name)
                self.assertTrue(payload["error"], name)
                json.dumps(payload)

    def test_raw_grant_document_is_validated_and_expired_grant_denied(self) -> None:
        now = datetime.now(timezone.utc)
        scope = make_scope(verified_at=now)
        base_doc = {
            "owner_approved": True,
            "granted_at": (now - timedelta(minutes=1)).isoformat(),
            "expires_at": (now + timedelta(hours=1)).isoformat(),
            "in_scope": ["app.example.test"],
            "eligible_http_assets": [
                {
                    "origin": "https://app.example.test",
                    "paths": ["/api/"],
                    "excluded_paths": ["/api/admin/"],
                    "bounty_eligible": True,
                }
            ],
            "rate_limits": {"requests_per_second": 10},
        }
        with tempfile.TemporaryDirectory() as tmp:
            httpx = FakeHttpxSDK()
            tools = SafeTypedTools(
                case_dir=tmp,
                scope=scope,
                active_grant=base_doc,
                proxy_url="http://127.0.0.1:18080",
                safe_harbor_headers={"X-Bug-Bounty": "test"},
                sdk_overrides={"httpx": httpx},
                now=now,
            )
            output, progress, err = asyncio.run(
                tools.execute("httpx_probe", {"url": "https://app.example.test/api/health"})
            )
            payload = json.loads(output)
            self.assertTrue(payload["ok"])
            self.assertTrue(progress)
            self.assertIsNone(err)
            self.assertEqual(len(httpx.calls), 1)

            expired = dict(base_doc)
            expired["granted_at"] = (now - timedelta(minutes=5)).isoformat()
            expired["expires_at"] = (now - timedelta(minutes=1)).isoformat()
            tools_expired = SafeTypedTools(
                case_dir=tmp,
                scope=scope,
                active_grant=expired,
                proxy_url="http://127.0.0.1:18080",
                safe_harbor_headers={"X-Bug-Bounty": "test"},
                sdk_overrides={"httpx": httpx},
                now=now,
            )
            output, _progress, err = asyncio.run(
                tools_expired.execute("httpx_probe", {"url": "https://app.example.test/api/health"})
            )
            payload = json.loads(output)
            self.assertFalse(payload["ok"])
            self.assertEqual(err, 403)
            self.assertEqual(payload["code"], "invalid_grant")
            self.assertEqual(len(httpx.calls), 1)

    def test_per_host_pacing_uses_rate_limiter(self) -> None:
        clock_state = {"t": 100.0}
        sleeps: list[float] = []

        def fake_clock() -> float:
            return clock_state["t"]

        def fake_sleep(seconds: float) -> None:
            sleeps.append(seconds)
            clock_state["t"] += seconds

        with tempfile.TemporaryDirectory() as tmp:
            nuclei = FakeNucleiSDK()
            tools = self._tools(
                tmp,
                grant=make_grant(max_rps=10.0),
                sdk_overrides={"nuclei": nuclei},
                clock=fake_clock,
                sleep=fake_sleep,
            )
            for _ in range(2):
                output, progress, err = asyncio.run(
                    tools.execute("nuclei_scan", {"target": "https://app.example.test/api/health"})
                )
                payload = json.loads(output)
                self.assertTrue(payload["ok"])
                self.assertTrue(progress)
                self.assertIsNone(err)
            self.assertEqual(len(nuclei.calls), 2)
            self.assertEqual(len(sleeps), 1)
            self.assertAlmostEqual(sleeps[0], 0.1, places=6)


class StaticToolSafetyTests(unittest.TestCase):
    def test_static_tools_reject_path_escape_absolute_and_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as outer:
            base = Path(outer)
            case = base / "case"
            case.mkdir()
            outside_file = base / "outside.txt"
            outside_file.write_text("SECRET = 'outside'\n", encoding="utf-8")
            outside_dir = base / "outside_dir"
            outside_dir.mkdir()
            (outside_dir / "A.sol").write_text("contract A {}\n", encoding="utf-8")

            (case / "link.py").symlink_to(outside_file)
            (case / "linkdir").symlink_to(outside_dir)
            src = case / "src"
            src.mkdir()
            (src / "app.py").write_text("def ok():\n    return 1\n", encoding="utf-8")
            (src / "linked.py").symlink_to(outside_file)

            semgrep = FakeStaticSDK("semgrep")
            ast_grep = FakeStaticSDK("ast-grep")
            gitleaks = FakeStaticSDK("secret-scan")
            slither = FakeStaticSDK("slither")
            foundry = FakeFoundrySDK()
            tools = SafeTypedTools(
                case_dir=case,
                scope=make_scope(),
                sdk_overrides={
                    "semgrep": semgrep,
                    "ast_grep": ast_grep,
                    "gitleaks": gitleaks,
                    "slither": slither,
                    "foundry": foundry,
                },
            )
            bad_calls = [
                ("semgrep_scan", {"path": "../outside.txt"}),
                ("semgrep_scan", {"path": str(outside_file)}),
                ("gitleaks_scan", {"path": "link.py"}),
                ("ast_grep_scan", {"path": "linkdir"}),
                ("slither_scan", {"path": "linkdir"}),
                ("js_extract", {"path": "link.py"}),
                ("gitleaks_scan", {"path": "src"}),
                ("foundry_test", {"path": "linkdir"}),
                ("semgrep_scan", {"path": "src", "config": "../rules.yml"}),
                ("semgrep_scan", {"path": "src", "config": "https://evil.example/rules.yml"}),
            ]
            for name, args in bad_calls:
                output, progress, err = asyncio.run(tools.execute(name, args))
                payload = json.loads(output)
                self.assertFalse(payload["ok"], (name, args))
                self.assertEqual(err, 403, (name, args))
                self.assertFalse(progress)
            self.assertEqual(semgrep.calls, [])
            self.assertEqual(ast_grep.calls, [])
            self.assertEqual(gitleaks.calls, [])
            self.assertEqual(slither.calls, [])
            self.assertEqual(foundry.calls, [])

    def test_static_tools_operate_on_contained_paths_and_return_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            case = Path(tmp)
            src = case / "src"
            src.mkdir()
            (src / "app.py").write_text("def ok():\n    return 1\n", encoding="utf-8")

            semgrep = FakeStaticSDK("semgrep")
            ast_grep = FakeStaticSDK("ast-grep")
            gitleaks = FakeStaticSDK("secret-scan")
            slither = FakeStaticSDK("slither")
            foundry = FakeFoundrySDK()
            tools = SafeTypedTools(
                case_dir=case,
                scope=make_scope(),
                sdk_overrides={
                    "semgrep": semgrep,
                    "ast_grep": ast_grep,
                    "gitleaks": gitleaks,
                    "slither": slither,
                    "foundry": foundry,
                },
            )
            for name in ("semgrep_scan", "ast_grep_scan", "gitleaks_scan", "slither_scan"):
                output, progress, err = asyncio.run(tools.execute(name, {"path": "src"}))
                payload = json.loads(output)
                self.assertTrue(payload["ok"], name)
                self.assertTrue(progress, name)
                self.assertIsNone(err, name)
                self.assertTrue(payload["findings"], name)
                expected_rule = "fake-sol" if name == "slither_scan" else "fake-rule"
                self.assertEqual(payload["findings"][0]["rule_id"], expected_rule, name)
            self.assertEqual(semgrep.calls[0]["root"], case.resolve() / "src")
            self.assertEqual(ast_grep.calls[0]["root"], case.resolve() / "src")
            self.assertEqual(gitleaks.calls[0]["root"], case.resolve() / "src")
            self.assertEqual(slither.calls[0]["target"], case.resolve() / "src")

            output, progress, err = asyncio.run(
                tools.execute(
                    "foundry_test",
                    {"path": "src", "match_test": "testOk", "fork_url": "http://127.0.0.1:8545"},
                )
            )
            payload = json.loads(output)
            self.assertTrue(payload["ok"])
            self.assertTrue(progress)
            self.assertIsNone(err)
            self.assertEqual(foundry.calls[0]["project_dir"], case.resolve() / "src")
            self.assertEqual(foundry.calls[0]["fork_url"], "http://127.0.0.1:8545")

    def test_foundry_wrapper_refuses_live_flags_and_uses_real_sdk_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            case = Path(tmp)
            runner_calls = []

            def runner(cmd, **kwargs):
                runner_calls.append(cmd)
                raise AssertionError("runner must not execute for rejected Foundry invocations")

            sdk = FoundrySDK(
                runner=runner,
                binary_candidates=("/usr/local/bin/forge", "/usr/local/bin/anvil"),
                path_exists=lambda p: True,
            )
            tools = SafeTypedTools(case_dir=case, scope=make_scope(), sdk_overrides={"foundry": sdk})
            for args in (
                {"path": ".", "extra_args": ["--broadcast"]},
                {"path": ".", "fork_url": "https://mainnet.infura.io/v3/key"},
                {"path": ".", "extra_args": ["--root", "/etc"]},
                {"path": "../"},
            ):
                output, progress, err = asyncio.run(tools.execute("foundry_test", args))
                payload = json.loads(output)
                self.assertFalse(payload["ok"], args)
                self.assertEqual(err, 403, args)
                self.assertFalse(progress)
            self.assertEqual(runner_calls, [])

    def test_missing_static_binary_returns_error_output_not_crash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            case = Path(tmp)
            (case / "app.py").write_text("x = 1\n", encoding="utf-8")
            sdk = SemgrepSDK(binary_candidates=(), path_exists=lambda p: False)
            tools = SafeTypedTools(case_dir=case, scope=make_scope(), sdk_overrides={"semgrep": sdk})
            output, progress, _err = asyncio.run(tools.execute("semgrep_scan", {"path": "app.py"}))
            payload = json.loads(output)
            self.assertFalse(payload["ok"])
            self.assertFalse(progress)
            self.assertIn("ToolUnavailable", payload["error"])
            json.dumps(payload)

    def test_js_extract_works_on_contained_js_and_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            case = Path(tmp)
            (case / "app.js").write_text(
                'fetch("/api/v1/users?debug=true");\n'
                'const q = gql`query GetUser($id: ID!) { user(id: $id) { id } }`;\n',
                encoding="utf-8",
            )
            tools = SafeTypedTools(case_dir=case, scope=make_scope())
            output, progress, err = asyncio.run(tools.execute("js_extract", {"path": "app.js"}))
            payload = json.loads(output)
            self.assertTrue(payload["ok"])
            self.assertTrue(progress)
            self.assertIsNone(err)
            self.assertEqual(payload["files_scanned"], 1)
            report = payload["reports"][0]
            self.assertIn("/api/v1/users?debug=true", report["api_routes"])
            self.assertTrue(any("GetUser" in op for op in report["graphql_operations"]))

            out_dir, _p, _e = asyncio.run(tools.execute("js_extract", {"path": "."}))
            dir_payload = json.loads(out_dir)
            self.assertTrue(dir_payload["ok"])
            self.assertEqual(dir_payload["files_scanned"], 1)


class FileToolTests(unittest.TestCase):
    def test_write_and_edit_contained_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            case = Path(tmp)
            tools = SafeTypedTools(case_dir=case, scope=make_scope())
            output, progress, err = asyncio.run(
                tools.execute(
                    "write_file",
                    {"path": "notes/hello.txt", "content": "hello world\nsecond line\n"},
                )
            )
            payload = json.loads(output)
            self.assertTrue(payload["ok"])
            self.assertTrue(progress)
            self.assertIsNone(err)
            self.assertEqual(payload["path"], "notes/hello.txt")
            self.assertTrue(payload["created"])
            target = case / "notes" / "hello.txt"
            self.assertEqual(target.read_text(encoding="utf-8"), "hello world\nsecond line\n")

            # Unique exact replacement succeeds.
            output, progress, err = asyncio.run(
                tools.execute(
                    "edit_file",
                    {"path": "notes/hello.txt", "old_string": "world", "new_string": "there"},
                )
            )
            payload = json.loads(output)
            self.assertTrue(payload["ok"])
            self.assertTrue(progress)
            self.assertIsNone(err)
            self.assertEqual(payload["replacements"], 1)
            self.assertEqual(target.read_text(encoding="utf-8"), "hello there\nsecond line\n")

            # Non-unique and missing old_string both fail and leave the file unchanged.
            for old_string in ("l", "not-present"):
                output, _p, err = asyncio.run(
                    tools.execute(
                        "edit_file",
                        {"path": "notes/hello.txt", "old_string": old_string, "new_string": "X"},
                    )
                )
                payload = json.loads(output)
                self.assertFalse(payload["ok"])
                self.assertEqual(err, 400)
                self.assertEqual(payload["code"], "non_unique_match")
            self.assertEqual(target.read_text(encoding="utf-8"), "hello there\nsecond line\n")

            # create_parents=false refuses nested creation.
            output, _p, err = asyncio.run(
                tools.execute(
                    "write_file",
                    {"path": "deep/nested/file.txt", "content": "x", "create_parents": False},
                )
            )
            payload = json.loads(output)
            self.assertFalse(payload["ok"])
            self.assertEqual(err, 400)
            self.assertFalse((case / "deep").exists())

    def test_write_and_edit_reject_secret_paths_and_containment_escapes(self) -> None:
        with tempfile.TemporaryDirectory() as outer:
            base = Path(outer)
            case = base / "case"
            case.mkdir()
            outside_file = base / "outside.txt"
            outside_file.write_text("original", encoding="utf-8")
            outside_dir = base / "outside_dir"
            outside_dir.mkdir()
            (case / "link.txt").symlink_to(outside_file)
            (case / "linkdir").symlink_to(outside_dir)
            tools = SafeTypedTools(case_dir=case, scope=make_scope())

            denied_paths = [
                ".env",
                "sub/.env.local",
                "auth.json",
                "nested/auth.json",
                "key.pem",
                "nested/id.key",
                "state/secrets/token.txt",
                "state/active-testing/example.json",
                "scope.json",
                "../escape.txt",
                "/tmp/escape.txt",
                "link.txt",
                "linkdir/escape.txt",
            ]
            for path in denied_paths:
                output, progress, err = asyncio.run(
                    tools.execute("write_file", {"path": path, "content": "nope"})
                )
                payload = json.loads(output)
                self.assertFalse(payload["ok"], path)
                self.assertEqual(err, 403, path)
                self.assertFalse(progress)
            self.assertEqual(outside_file.read_text(encoding="utf-8"), "original")
            self.assertEqual(list(outside_dir.iterdir()), [])
            self.assertFalse((base / "escape.txt").exists())
            self.assertFalse((case / "sub").exists())

            # Bound on write size.
            output, _p, err = asyncio.run(
                tools.execute(
                    "write_file",
                    {"path": "big.txt", "content": "a" * (MAX_WRITE_BYTES + 1)},
                )
            )
            payload = json.loads(output)
            self.assertFalse(payload["ok"])
            self.assertEqual(err, 413)
            self.assertFalse((case / "big.txt").exists())

            # Edit also rejects containment escapes and symlinks.
            for path in ("link.txt", "../outside.txt", "/tmp/x", ".env"):
                output, _p, err = asyncio.run(
                    tools.execute(
                        "edit_file",
                        {"path": path, "old_string": "a", "new_string": "b"},
                    )
                )
                payload = json.loads(output)
                self.assertFalse(payload["ok"], path)
                self.assertEqual(err, 403, path)
            self.assertEqual(outside_file.read_text(encoding="utf-8"), "original")

            # Existing oversized file is refused by edit_file and left untouched.
            oversized = case / "oversized.txt"
            oversized.write_text("x" * (MAX_WRITE_BYTES + 10), encoding="utf-8")
            output, _p, err = asyncio.run(
                tools.execute(
                    "edit_file",
                    {"path": "oversized.txt", "old_string": "x", "new_string": "y"},
                )
            )
            payload = json.loads(output)
            self.assertFalse(payload["ok"])
            self.assertEqual(err, 413)
            self.assertEqual(oversized.read_text(encoding="utf-8"), "x" * (MAX_WRITE_BYTES + 10))


class NewEvaluatorToolsTests(unittest.TestCase):
    def test_local_evaluator_tools_return_structured_results(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tools = SafeTypedTools(case_dir=tmp, scope=make_scope())
            cases = [
                (
                    "classify_response",
                    {"status": 200, "url": "https://app.example.test/api/x", "body": '{"id": 1}'},
                    "classify_response",
                ),
                (
                    "oauth_redirect_eval",
                    {"redirect_uri": "https://app.example.test/callback"},
                    "oauth_redirect_eval",
                ),
                (
                    "mass_assignment_eval",
                    {"field_name": "role", "phase": "privileged", "response_body": '{"role":"admin"}'},
                    "mass_assignment_eval",
                ),
                (
                    "stored_marker_eval",
                    {
                        "surface": "profile",
                        "marker_seed": "m1",
                        "template": "Hello {{marker}}",
                        "mode": "unescaped",
                    },
                    "stored_marker_eval",
                ),
                (
                    "risky_surface_scan",
                    {"text": "endpoint runs subprocess with shell=True"},
                    "risky_surface_scan",
                ),
                (
                    "workflow_integrity_checklist",
                    {"workflow_id": "w1", "request_type": "email_change", "action": "create"},
                    "workflow_integrity_checklist",
                ),
                ("false_positive_memory", {"action": "catalog"}, "false_positive_memory"),
            ]
            for tool, args, expected_tool in cases:
                out, _progress, err = asyncio.run(tools.execute(tool, args))
                payload = json.loads(out)
                self.assertIsNone(err, tool)
                self.assertTrue(payload["ok"], (tool, payload))
                self.assertEqual(payload["tool"], expected_tool)

    def test_live_tools_fail_closed_without_owner_approved_grant(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tools = SafeTypedTools(case_dir=tmp, scope=make_scope())
            for tool, args in (
                ("cors_proof", {"url": "https://app.example.test/api/health"}),
                ("differential_auth", {"tip": {}, "identities": {}}),
            ):
                out, _progress, err = asyncio.run(tools.execute(tool, args))
                payload = json.loads(out)
                self.assertFalse(payload["ok"], tool)
                self.assertEqual(err, 403, tool)
                self.assertEqual(payload["code"], "no_active_grant", tool)


if __name__ == "__main__":
    unittest.main()
