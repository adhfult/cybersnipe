"""Offline tests for autonomy CLI commands and fail-closed defaults."""

from __future__ import annotations

import asyncio
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from bounty_hunter.cli import main as cli_main  # noqa: E402
from bounty_hunter.harnesses.native import NativeHarness  # noqa: E402
from bounty_hunter.llm.types import ToolCall  # noqa: E402


def _run_cli(argv: list[str]) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = cli_main(argv)
    return rc, out.getvalue(), err.getvalue()


def _finding_payload(**overrides):
    finding = {
        "title": "IDOR exposes record via id parameter",
        "severity": "medium",
        "summary": "An authenticated user can read a record by changing the numeric id.",
        "confirmed_impact": "Limited to a single test account; limitation: only tested two objects.",
        "reproduction_steps": ["Send GET /api/records/2 as test user"],
        "evidence": ["evidence/static.txt"],
        "poc_command": "curl https://example.test/api/records/2",
        "duplicate_check": {
            "status": "completed",
            "queries": ["site:example.test idor record"],
            "sources": "public report archive",
            "results": "no matching report found",
        },
    }
    finding.update(overrides)
    return finding


class AutonomyCliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ws = Path(self.tmp.name) / "workspace"
        self.ws.mkdir()

    def test_skills_list_show_and_unknown_fails(self) -> None:
        rc, out, _ = _run_cli(["skills", "list", "--workspace", str(self.ws), "--json"])
        self.assertEqual(rc, 0)
        data = json.loads(out)
        names = {entry["name"] for entry in data["skills"]}
        self.assertIn("idor-bola", names)
        self.assertIn("ssrf", names)

        rc, out, _ = _run_cli(
            ["skills", "show", "idor-bola", "--workspace", str(self.ws), "--json"]
        )
        self.assertEqual(rc, 0)
        doc = json.loads(out)
        self.assertEqual(doc["name"], "idor-bola")
        self.assertTrue(doc["untrusted"])

        rc, out, _ = _run_cli(
            ["skills", "show", "does-not-exist", "--workspace", str(self.ws), "--json"]
        )
        self.assertEqual(rc, 1)
        self.assertFalse(json.loads(out)["ok"])

    def test_memory_cli_roundtrip_redacts_secrets(self) -> None:
        rc, out, _ = _run_cli(
            [
                "memory",
                "remember",
                "--workspace",
                str(self.ws),
                "--key",
                "billing-note",
                "--tag",
                "billing",
                "billing rejects token=supersecretvalue123",
                "--json",
            ]
        )
        self.assertEqual(rc, 0)
        stored = json.loads(out)
        self.assertEqual(stored["key"], "billing-note")
        self.assertNotIn("supersecretvalue123", json.dumps(stored))

        rc, out, _ = _run_cli(
            ["memory", "recall", "--workspace", str(self.ws), "billing", "--json"]
        )
        self.assertEqual(rc, 0)
        entries = json.loads(out)["entries"]
        self.assertEqual(len(entries), 1)
        self.assertNotIn("supersecretvalue123", entries[0]["content"])

        rc, out, _ = _run_cli(["memory", "list", "--workspace", str(self.ws), "--json"])
        self.assertEqual(rc, 0)
        self.assertEqual(len(json.loads(out)["entries"]), 1)

        rc, out, _ = _run_cli(
            ["memory", "forget", "billing-note", "--workspace", str(self.ws), "--json"]
        )
        self.assertEqual(rc, 0)
        self.assertTrue(json.loads(out)["removed"])

    def test_inbox_cli_park_resolve_steer_drain_summary(self) -> None:
        rc, out, _ = _run_cli(
            [
                "inbox",
                "park",
                "--workspace",
                str(self.ws),
                "--title",
                "Approve report",
                "--kind",
                "submit",
                "--json",
            ]
        )
        self.assertEqual(rc, 0)
        item = json.loads(out)
        self.assertEqual(item["status"], "open")
        self.assertNotEqual(item.get("decision"), "approve")

        rc, out, _ = _run_cli(
            [
                "inbox",
                "list",
                "--workspace",
                str(self.ws),
                "--status",
                "open",
                "--json",
            ]
        )
        self.assertEqual(rc, 0)
        self.assertEqual(len(json.loads(out)["items"]), 1)

        rc, out, _ = _run_cli(
            [
                "inbox",
                "resolve",
                item["id"],
                "--decision",
                "ack",
                "--note",
                "seen",
                "--workspace",
                str(self.ws),
                "--json",
            ]
        )
        self.assertEqual(rc, 0)
        resolved = json.loads(out)
        self.assertEqual(resolved["status"], "resolved")
        self.assertEqual(resolved["decision"], "ack")

        rc, out, _ = _run_cli(
            [
                "inbox",
                "steer",
                "check tenant B",
                "--case-id",
                "c1",
                "--workspace",
                str(self.ws),
                "--json",
            ]
        )
        self.assertEqual(rc, 0)
        self.assertTrue(json.loads(out)["id"])

        rc, out, _ = _run_cli(
            [
                "inbox",
                "drain",
                "--case-id",
                "c1",
                "--workspace",
                str(self.ws),
                "--json",
            ]
        )
        self.assertEqual(rc, 0)
        self.assertEqual(len(json.loads(out)["messages"]), 1)

        rc, out, _ = _run_cli(
            ["inbox", "drain", "--case-id", "c1", "--workspace", str(self.ws), "--json"]
        )
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out)["messages"], [])

        rc, out, _ = _run_cli(["inbox", "summary", "--workspace", str(self.ws), "--json"])
        self.assertEqual(rc, 0)
        summary = json.loads(out)
        self.assertEqual(summary["open"], 0)
        self.assertEqual(summary["resolved"], 1)

    def test_schedule_cli_defaults_paused_and_explicit_resume(self) -> None:
        rc, out, _ = _run_cli(
            [
                "schedule",
                "add",
                "--workspace",
                str(self.ws),
                "--goal",
                "Nightly scope sweep",
                "--interval",
                "3600",
                "--json",
            ]
        )
        self.assertEqual(rc, 0)
        added = json.loads(out)
        self.assertFalse(added["enabled"])
        self.assertTrue(added["paused"])
        sid = added["id"]

        rc, out, _ = _run_cli(
            ["schedule", "due", "--workspace", str(self.ws), "--json"]
        )
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out)["due"], [])

        rc, out, _ = _run_cli(
            ["schedule", "resume", sid, "--workspace", str(self.ws), "--json"]
        )
        self.assertEqual(rc, 0)
        resumed = json.loads(out)
        self.assertTrue(resumed["enabled"])
        self.assertFalse(resumed["paused"])

        rc, out, _ = _run_cli(
            ["schedule", "due", "--workspace", str(self.ws), "--json"]
        )
        self.assertEqual(rc, 0)
        due = json.loads(out)["due"]
        self.assertEqual([entry["id"] for entry in due], [sid])

        rc, out, _ = _run_cli(
            ["schedule", "pause", sid, "--workspace", str(self.ws), "--json"]
        )
        self.assertEqual(rc, 0)
        self.assertTrue(json.loads(out)["paused"])

        rc, out, _ = _run_cli(
            ["schedule", "remove", sid, "--workspace", str(self.ws), "--json"]
        )
        self.assertEqual(rc, 0)
        self.assertTrue(json.loads(out)["removed"])

    def test_hunt_cli_once_fails_closed_on_dispatch_gate(self) -> None:
        rc, out, _ = _run_cli(
            [
                "hunt",
                "--workspace",
                str(self.ws),
                "--goal",
                "Find confirmed IDOR",
                "--once",
                "--json",
            ]
        )
        self.assertEqual(rc, 0)
        payload = json.loads(out)
        self.assertEqual(payload["status"], "blocked")
        self.assertEqual(payload["findings"], [])
        # Settlement/state artifacts stay inside the workspace.
        self.assertTrue(payload["state_path"].startswith(str(self.ws)))

    def test_redact_cli_text_redacts_secret(self) -> None:
        rc, out, _ = _run_cli(
            ["redact", "--text", " ".join(["token" + "=" + "abc123456789", "key", "sk-" + "testabcdefgh"]), "--json"]
        )
        self.assertEqual(rc, 0)
        data = json.loads(out)
        self.assertNotIn("abc123456789", data["redacted"])
        self.assertNotIn("sk-testabcdefgh", data["redacted"])
        self.assertIn("REDACTED", data["redacted"])
        self.assertTrue(data["report"])

        rc, out, _ = _run_cli(["redact", "--strict", "--text", "api_key=xyz987654"])
        self.assertEqual(rc, 0)
        self.assertNotIn("xyz987654", out)

    def test_campaign_log_redacted_livestream_config(self) -> None:
        from bounty_hunter.campaign import _append_campaign_log, campaign_log_path

        (self.ws / "config").mkdir()
        (self.ws / "config" / "pipeline.yaml").write_text(
            "autonomy:\n  redacted_livestream: true\n", encoding="utf-8"
        )
        _append_campaign_log(self.ws, "cycle token=supersecretvalue123 api.acme.com")
        text = campaign_log_path(self.ws).read_text(encoding="utf-8")
        self.assertNotIn("supersecretvalue123", text)
        self.assertNotIn("api.acme.com", text)
        self.assertIn("redacted", text.lower())

    def test_verify_finding_cli_gate_and_strict_mode(self) -> None:
        case_dir = self.ws / "cases" / "c1"
        fdir = case_dir / "findings" / "F-001"
        (fdir / "evidence").mkdir(parents=True)
        (fdir / "evidence" / "static.txt").write_text(
            "response sample: record 2 returned\n", encoding="utf-8"
        )
        (fdir / "finding.json").write_text(
            json.dumps(_finding_payload(), indent=2), encoding="utf-8"
        )

        rc, out, _ = _run_cli(
            [
                "verify",
                "--kind",
                "finding",
                "--case-dir",
                str(case_dir),
                "--finding-id",
                "F-001",
                "--json",
            ]
        )
        self.assertEqual(rc, 0)
        passed = json.loads(out)
        self.assertTrue(passed["ok"])
        self.assertTrue(passed["gate"]["ok"])
        self.assertEqual(passed["gate"]["evidence_tier"], 1)
        self.assertEqual(passed["gate"]["effective_severity"], "medium")

        # Strict mode promotes lint warnings to failures.
        rc, out, _ = _run_cli(
            [
                "verify",
                "--kind",
                "finding",
                "--case-dir",
                str(case_dir),
                "--finding-id",
                "F-001",
                "--strict",
                "--json",
            ]
        )
        self.assertEqual(rc, 1)
        strict_result = json.loads(out)
        self.assertFalse(strict_result["ok"])
        self.assertFalse(strict_result["gate"]["ok"])

        # Severity over-claim fails closed even non-strict.
        (fdir / "finding.json").write_text(
            json.dumps(_finding_payload(severity="high"), indent=2), encoding="utf-8"
        )
        rc, out, _ = _run_cli(
            [
                "verify",
                "--kind",
                "finding",
                "--case-dir",
                str(case_dir),
                "--finding-id",
                "F-001",
                "--json",
            ]
        )
        self.assertEqual(rc, 1)
        self.assertFalse(json.loads(out)["gate"]["ok"])

        # Traversal finding-id is rejected.
        rc, out, _ = _run_cli(
            [
                "verify",
                "--kind",
                "finding",
                "--case-dir",
                str(case_dir),
                "--finding-id",
                "../escape",
                "--json",
            ]
        )
        self.assertEqual(rc, 1)
        self.assertFalse(json.loads(out)["ok"])

    def test_benchmark_cli_json_loopback_only(self) -> None:
        rc, out, _ = _run_cli(["benchmark", "--workspace", str(self.ws), "--json"])
        self.assertEqual(rc, 0)
        data = json.loads(out)
        self.assertTrue(data["metadata"]["loopback_only"])
        self.assertEqual(data["metadata"]["fixture_host"], "127.0.0.1")
        self.assertIn("false_positive_rate", data)
        self.assertIn("cost_per_confirmed_usd", data)

    def test_benchmark_cli_methodology_offline_labels(self) -> None:
        rc, out, _ = _run_cli(
            ["benchmark", "--workspace", str(self.ws), "--methodology", "--json"]
        )
        self.assertEqual(rc, 0)
        data = json.loads(out)
        self.assertEqual(data["metadata"]["evidence_kind"], "offline_loopback_scenario")
        self.assertFalse(data["metadata"]["live_target_validated"])
        self.assertTrue(data["metadata"]["loopback_only"])
        self.assertEqual(data["scenario_count"], 9)
        self.assertEqual(data["failed_scenarios"], 0)
        self.assertEqual(data["detection_rate"], 1.0)
        self.assertEqual(data["false_positive_rate"], 0.0)
        self.assertGreaterEqual(data["requests"], 1)

        rc, text_out, _ = _run_cli(
            ["benchmark", "--workspace", str(self.ws), "--methodology"]
        )
        self.assertEqual(rc, 0)
        self.assertIn("live_target_validated: false", text_out)
        self.assertIn("evidence_kind: offline_loopback_scenario", text_out)
        self.assertIn("9/9 scenarios passed", text_out)

    def test_fp_cli_roundtrip_redacts_secrets(self) -> None:
        finding_path = self.ws / "finding.json"
        secret = "ghp_" + "Z" * 24
        finding_path.write_text(
            json.dumps(
                {
                    "title": "Public directory IDOR exposes records",
                    "summary": "Public directory IDOR exposes records already visible to anyone",
                    "asset": "app.example.test",
                }
            ),
            encoding="utf-8",
        )
        rc, out, _ = _run_cli(["fp", "catalog", "--workspace", str(self.ws), "--json"])
        self.assertEqual(rc, 0)
        self.assertEqual(len(json.loads(out)["catalog"]), 14)

        rc, out, _ = _run_cli(
            [
                "fp",
                "scan",
                "--workspace",
                str(self.ws),
                "--finding",
                str(finding_path),
                "--json",
            ]
        )
        self.assertEqual(rc, 0)
        scan = json.loads(out)
        self.assertTrue(scan["ok"])
        self.assertIn("public_or_shared_data", {m["id"] for m in scan["matches"]})

        rc, out, _ = _run_cli(
            [
                "fp",
                "record",
                "--workspace",
                str(self.ws),
                "--finding",
                str(finding_path),
                "--reason",
                f"public data token={secret}",
                "--category",
                "public_or_shared_data",
                "--json",
            ]
        )
        self.assertEqual(rc, 0)
        recorded = json.loads(out)
        self.assertTrue(recorded["ok"])
        self.assertNotIn(secret, out)
        self.assertIn("redacted", recorded["entry"]["reason"].lower())
        for path in (self.ws / "memory").rglob("*"):
            if path.is_file():
                self.assertNotIn(secret, path.read_text(encoding="utf-8"))

        rc, out, _ = _run_cli(
            ["fp", "list", "--workspace", str(self.ws), "--limit", "5", "--json"]
        )
        self.assertEqual(rc, 0)
        entries = json.loads(out)["entries"]
        self.assertEqual(len(entries), 1)
        self.assertNotIn(secret, out)

        rc, out, _ = _run_cli(
            [
                "fp",
                "lookup",
                "--workspace",
                str(self.ws),
                "--query",
                "Public directory IDOR",
                "--json",
            ]
        )
        self.assertEqual(rc, 0)
        self.assertEqual(len(json.loads(out)["matches"]), 1)

        rc, out, _ = _run_cli(
            ["fp", "scan", "--workspace", str(self.ws), "--json"]
        )
        self.assertEqual(rc, 1)
        self.assertFalse(json.loads(out)["ok"])

    def test_evaluate_cli_local_evaluators_offline(self) -> None:
        response_path = self.ws / "response.json"
        response_path.write_text(
            json.dumps(
                {
                    "status": 200,
                    "url": "https://app.example.test/api/profile",
                    "headers": {"Content-Type": "application/json"},
                    "body": json.dumps({"records": [{"id": 1, "public": True}]}),
                    "public_markers": ["public"],
                }
            ),
            encoding="utf-8",
        )
        rc, out, _ = _run_cli(
            [
                "evaluate",
                "response",
                "--input",
                str(response_path),
                "--json",
            ]
        )
        self.assertEqual(rc, 0)
        result = json.loads(out)
        self.assertTrue(result["kind"])
        self.assertIn("fingerprint", result)

        rc, out, _ = _run_cli(
            [
                "evaluate",
                "oauth-redirect",
                "--url",
                "https://app.example.test/callback?code=SECRETCODE",
                "--json",
            ]
        )
        self.assertEqual(rc, 0)
        oauth = json.loads(out)
        self.assertIn("verdict", oauth)
        self.assertNotIn("SECRETCODE", out)

        rc, out, _ = _run_cli(
            [
                "evaluate",
                "risky-surfaces",
                "--text",
                "endpoint runs subprocess with shell=True",
                "--json",
            ]
        )
        self.assertEqual(rc, 0)
        risky = json.loads(out)
        self.assertGreaterEqual(risky["count"], 1)
        kinds = {s["kind"] for s in risky["surfaces"]}
        self.assertIn("command_injection", kinds)

        mass_path = self.ws / "mass.json"
        mass_path.write_text(
            json.dumps(
                {
                    "field_name": "role",
                    "phase": "privileged",
                    "status_code": 200,
                    "response_body": '{"role": "admin"}',
                    "state_before": {"role": "user"},
                    "state_after": {"role": "admin"},
                    "cleanup": {"attempted": True, "ok": True, "detail": "restored role"},
                }
            ),
            encoding="utf-8",
        )
        rc, out, _ = _run_cli(
            ["evaluate", "mass-assignment", "--input", str(mass_path), "--json"]
        )
        self.assertEqual(rc, 0)
        mass = json.loads(out)
        self.assertEqual(mass["decision"], "reportable")

        tip_path = self.ws / "tip-finding.json"
        tip_path.write_text(
            json.dumps({"tip_evidence": {"promotion_decision": "note"}}),
            encoding="utf-8",
        )
        rc, out, _ = _run_cli(
            ["evaluate", "tip-evidence", "--input", str(tip_path), "--json"]
        )
        self.assertEqual(rc, 0)
        tip = json.loads(out)
        self.assertFalse(tip["ok"])
        self.assertTrue(any("promotion_blocked" in e for e in tip["gate_errors"]))

        rc, out, _ = _run_cli(
            [
                "evaluate",
                "signals",
                "--text",
                "JSESSIONID=abc com.alibaba.fastjson.JSONException",
                "--json",
            ]
        )
        self.assertEqual(rc, 0)
        signals = json.loads(out)
        names = {entry["name"] for entry in signals["signals"]}
        self.assertIn("java-site", names)
        self.assertIn("fastjson", names)
        self.assertTrue(any(cue["playbook_id"] == "fastjson-deserialization" for cue in signals["cues"]))

        rc, out, _ = _run_cli(
            [
                "evaluate",
                "cvss",
                "--vector",
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "--json",
            ]
        )
        self.assertEqual(rc, 0)
        cvss_result = json.loads(out)
        self.assertEqual(cvss_result["score"], 9.8)
        self.assertEqual(cvss_result["severity"], "critical")

        rc, out, _ = _run_cli(["rules", "list", "--json"])
        self.assertEqual(rc, 0)
        listed = json.loads(out)
        ids = {entry["id"] for entry in listed["rules"]}
        self.assertIn("web-authorization-differential", ids)

        rc, out, _ = _run_cli(
            ["rules", "show", "web-authorization-differential", "--json"]
        )
        self.assertEqual(rc, 0)
        shown = json.loads(out)
        self.assertEqual(shown["id"], "web-authorization-differential")
        self.assertEqual(len(shown["version"]), 64)

        rc, out, _ = _run_cli(["rules", "validate", "--json"])
        self.assertEqual(rc, 0)
        validated = json.loads(out)
        self.assertTrue(validated["ok"])
        self.assertGreaterEqual(validated["count"], 6)

        rc, out, _ = _run_cli(["rules", "snapshot", "--category", "Web/Authorization", "--json"])
        self.assertEqual(rc, 0)
        snapshot = json.loads(out)
        self.assertEqual(snapshot["format"], "cybersnipe-security-check-snapshot-1")

    def test_pipeline_example_defaults_are_safe(self) -> None:
        yaml_doc = yaml.safe_load(
            (ROOT / "config" / "pipeline.example.yaml").read_text(encoding="utf-8")
        )
        json_doc = json.loads(
            (ROOT / "src" / "bounty_hunter" / "defaults" / "pipeline.example.json").read_text(
                encoding="utf-8"
            )
        )
        for doc in (yaml_doc, json_doc):
            self.assertFalse(doc["pipeline"]["dispatch_enabled"])
            self.assertTrue(doc["pipeline"]["cron_paused"])
            self.assertFalse(doc["pipeline"]["allow_active_testing_default"])
            self.assertFalse(doc["pipeline"]["remediation"]["auto_apply"])
            autonomy = doc["autonomy"]
            self.assertFalse(autonomy["enabled"])
            self.assertFalse(autonomy["skills_enabled"])
            self.assertFalse(autonomy["memory_enabled"])
            self.assertFalse(autonomy["context_compaction_enabled"])
            self.assertFalse(autonomy["redacted_livestream"])
            self.assertTrue(autonomy["schedules_paused"])
            self.assertFalse(autonomy["finding_gate_strict"])

    def test_native_autonomy_tools_fail_closed_by_default(self) -> None:
        harness = NativeHarness()
        case_dir = self.ws / "cases" / "c1"
        case_dir.mkdir(parents=True)

        def call(name: str, args: dict):
            tc = ToolCall(id="t1", name=name, arguments=args)
            return asyncio.run(
                harness._run_tool(
                    tc,
                    sandbox=None,  # type: ignore[arg-type]
                    case_dir=case_dir,
                    bridge=None,  # type: ignore[arg-type]
                    seen_reads=set(),
                    workspace=self.ws,
                    task_id="task-1",
                )
            )

        output, ok, _ = call("remember", {"content": "something"})
        self.assertFalse(ok)
        self.assertIn("memory denied", output)

        output, ok, _ = call("list_skills", {})
        self.assertFalse(ok)
        self.assertIn("skills denied", output)

        # park works when operator inbox is enabled, and never executes anything.
        output, ok, _ = call("park", {"title": "Approve report", "kind": "submit"})
        self.assertTrue(ok, output)
        parked = json.loads(output)
        self.assertEqual(parked["status"], "open")

        # Explicit disable blocks park too.
        tc = ToolCall(id="t2", name="park", arguments={"title": "Nope"})
        output, ok, _ = asyncio.run(
            harness._run_tool(
                tc,
                sandbox=None,  # type: ignore[arg-type]
                case_dir=case_dir,
                bridge=None,  # type: ignore[arg-type]
                seen_reads=set(),
                workspace=self.ws,
                autonomy_config={"operator_inbox_enabled": False},
            )
        )
        self.assertFalse(ok)
        self.assertIn("park denied", output)


if __name__ == "__main__":
    unittest.main()
