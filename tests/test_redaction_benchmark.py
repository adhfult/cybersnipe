"""Offline tests for deterministic redaction and the local benchmark harness."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
import urllib.error
import urllib.request

from bounty_hunter.autonomy.benchmark import (
    BenchmarkCase,
    BenchmarkResult,
    DEFAULT_FIXTURE_CASES,
    LocalBenchmarkTarget,
    collect_workspace_metrics,
    format_report,
    probe_fixture_target,
    run_benchmark,
    run_smoke_benchmark,
    summarize_runs,
)
from bounty_hunter.core.redaction import (
    RedactionReport,
    Redactor,
    StreamRedactor,
    redact_for_livestream,
    redact_json,
    redact_line,
    redact_stream,
    redact_text,
)


def _write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload), encoding="utf-8")


class RedactionPatternTests(unittest.TestCase):
    def test_known_secret_shapes_are_redacted(self):
        secrets = [
            "sk-abcdef1234567890",
            "ghp_1234567890abcdef",
            "github_pat_1234567890abcdefghij",
            "AKIA" + "IOSFODNN7EXAMPLE",
            "AIzaSyA1234567890abcdefghijklmnopqrstu",
            "xoxb-1234567890-abcdef",
            ".".join(
                [
                    "eyJhbGciOiJIUzI1NiJ9",
                    "eyJzdWIiOiIxMjM0NTY3ODkwIn0",
                    "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
                ]
            ),
        ]
        text = " ".join(secrets) + " Bearer abcdefghijklmnop"
        redactor = Redactor()
        out = redactor.redact_text(text)
        for value in secrets + ["abcdefghijklmnop"]:
            self.assertNotIn(value, out)
        self.assertIn("[REDACTED:", out)
        report = redactor.report()
        self.assertIsInstance(report, RedactionReport)
        self.assertGreater(report.total_redactions, 0)
        self.assertNotIn("sk-", json.dumps(report.to_dict()))

    def test_private_key_block_and_basic_auth_are_redacted(self):
        key = (
            "-----BEGIN RSA " + "PRIVATE KEY-----\n"
            + "MIIEowIBAAKCAQEA1234567890abcdef\n"
            + "-----END RSA " + "PRIVATE KEY-----"
        )
        text = f"{key}\nAuthorization: Basic dXNlcjpwYXNzd29yZA==\n"
        out = redact_text(text)
        self.assertNotIn("MIIEowIBAAKCAQEA1234567890abcdef", out)
        self.assertNotIn("BEGIN RSA PRIVATE KEY", out)
        self.assertNotIn("dXNlcjpwYXNzd29yZA==", out)

    def test_url_credentials_query_and_sensitive_assignments(self):
        text = (
            "https://" + "alice:s3cr3t@" + "api.acme.com:8443/v1/users/1"
            "?token=tok123&page=2&signature=sig456#section\n"
            "api_key=supersecret password: \"hello world\"\n"
            "plain status=ok module finding.json"
        )
        out = Redactor().redact_text(text)
        for leaked in (
            "alice:s3cr3t",
            "api.acme.com",
            "tok123",
            "sig456",
            "supersecret",
            "hello world",
        ):
            self.assertNotIn(leaked, out)
        self.assertIn("https://", out)
        self.assertIn("host-1.invalid", out)
        self.assertIn("/v1/users/1", out)
        self.assertIn("page=2", out)
        self.assertIn("status=ok", out)
        self.assertIn("finding.json", out)
        self.assertNotIn("api_key=supersecret", out)

    def test_emails_ips_and_hostnames(self):
        text = (
            "Mail alice@example.com; IPv4 192.168.1.10; IPv6 2001:db8::1; "
            "webs https://api.example.org/a and sub.test.co.uk; "
            "benign module bounty_hunter.core.redaction and finding.json"
        )
        out = Redactor().redact_text(text)
        for leaked in (
            "alice@example.com",
            "192.168.1.10",
            "2001:db8::1",
            "api.example.org",
            "sub.test.co.uk",
        ):
            self.assertNotIn(leaked, out)
        self.assertIn("host-", out)
        self.assertIn(".invalid", out)
        self.assertIn("module bounty_hunter.core.redaction", out)
        self.assertIn("finding.json", out)

    def test_local_paths_extra_terms_and_custom_host_placeholder(self):
        text = (
            "workspace " + "/home/" + "alice/project/file.py and "
            + "C:\\Users\\" + "bob\\AppData\\x.txt "
            + "program Acme Corp handle acme_hacker case CASE-42"
        )
        redactor = Redactor(
            extra_terms=["Acme Corp", "acme_hacker", "CASE-42"],
            host_template="redacted-host-{n}.test",
        )
        out = redactor.redact_text(text)
        for leaked in (
            "/home/" + "alice/project/file.py",
            "C:\\Users\\" + "bob",
            "Acme Corp",
            "acme_hacker",
            "CASE-42",
        ):
            self.assertNotIn(leaked, out)
        self.assertIn("[REDACTED:TERM:1]", out)
        self.assertIn("[REDACTED:PATH:1]", out)
        self.assertEqual(
            out.count("[REDACTED:TERM:"), 3
        )

    def test_placeholder_consistency_idempotence_and_report_safety(self):
        text = "token=abc123 email alice@example.com host api.example.com"
        redactor = Redactor(extra_terms=["api.example.com"])
        first = redactor.redact_text(text)
        second = redactor.redact_text(text)
        self.assertEqual(first, second)
        self.assertEqual(first, redactor.redact_text(first))
        # A fresh redactor must also be idempotent on already-redacted output.
        self.assertEqual(first, Redactor().redact_text(first))
        dumped = json.dumps(redactor.report().to_dict())
        for leaked in ("abc123", "alice@example.com", "api.example.com"):
            self.assertNotIn(leaked, dumped)
        with self.assertRaises(TypeError) as ctx:
            redactor.redact_text(123456789)  # type: ignore[arg-type]
        self.assertNotIn("123456789", str(ctx.exception))

    def test_redact_json_recursive_and_idempotent(self):
        payload = {
            "email": "alice@example.com",
            "nested": [
                {"url": "https://" + "user:pass@" + "api.example.com/a?token=t"},
                "Bearer abcdefghijkl",
            ],
            "count": 2,
            "ok": True,
            "none": None,
        }
        out = redact_json(payload)
        self.assertEqual(out["count"], 2)
        self.assertIs(out["ok"], True)
        self.assertIsNone(out["none"])
        rendered = json.dumps(out)
        for leaked in ("alice@example.com", "user:pass", "api.example.com", "abcdefghijkl"):
            self.assertNotIn(leaked, rendered)
        self.assertEqual(redact_json(out), out)

    def test_redact_line_and_streaming_split_secret(self):
        redactor = Redactor(extra_terms=["Acme"])
        lines = list(
            redactor.stream(
                [
                    "token" + "=" + "sk-abcdef1234567890" + "\n",
                    "email alice@example.com\n",
                ]
            )
        )
        self.assertEqual(len(lines), 2)
        self.assertNotIn("sk-abcdef1234567890", "".join(lines))
        self.assertNotIn("alice@example.com", "".join(lines))
        self.assertEqual(redact_line("api_key=secret"), "api_key=[REDACTED:SECRET:1]")

        stream = StreamRedactor(extra_terms=["Acme"])
        # Secret split across arbitrary chunks on one line must be redacted.
        chunks = ["token=sk-abcdef", "1234567890 and Ac", "me\nnext alice@ex", "ample.com\n"]
        output = "".join(stream.stream(chunks))
        self.assertNotIn("sk-abcdef1234567890", output)
        self.assertNotIn("alice@example.com", output)
        self.assertNotIn("Acme", output)
        self.assertIn("token=[REDACTED:SECRET:1]", output)

        # Multi-line private key stream is fully suppressed.
        key_stream = StreamRedactor()
        key_out = "".join(
            key_stream.stream(
                [
                    "-----BEGIN " + "PRIVATE KEY-----\n",
                    "abc123secretline\n",
                    "-----END " + "PRIVATE KEY-----\n",
                    "ok\n",
                ]
            )
        )
        self.assertNotIn("abc123secretline", key_out)
        self.assertIn("ok", key_out)

        helper_out = "".join(
            redact_stream(["key=abc\n", "email b@example.com\n"], extra_terms="Acme")
        )
        self.assertNotIn("abc", helper_out)
        self.assertNotIn("b@example.com", helper_out)

    def test_strict_livestream_redacts_all_url_parts_and_high_entropy(self):
        text = (
            "https://api.example.com:8443/v1/users/1?page=2&token=t#frag "
            "file:///etc/passwd http:// "
            "uuid 123e4567-e89b-12d3-a456-426614174000 "
            "entropy abcdef0123456789abcdef0123456789 "
            "/opt/local/secret.txt"
        )
        out = Redactor(strict=True).redact_text(text)
        for leaked in (
            "api.example.com",
            "/v1/users/1",
            "page=2",
            "token=t",
            "frag",
            "file:///etc/passwd",
            "123e4567-e89b-12d3-a456-426614174000",
            "abcdef0123456789abcdef0123456789",
            "/opt/local/secret.txt",
            "http://",
        ):
            self.assertNotIn(leaked, out)
        self.assertIn("host-1.invalid", out)
        self.assertIn("[REDACTED:PATH:", out)
        self.assertIn("[REDACTED:SECRET:", out)
        self.assertEqual(out, Redactor(strict=True).redact_text(out))
        helper_out = redact_for_livestream(text)
        self.assertEqual(helper_out, out)

    def test_invalid_template_and_deep_json_fail_closed_without_leaking_input(self):
        with self.assertRaises(ValueError) as ctx:
            Redactor(token_template="{bad")
        self.assertNotIn("{bad", str(ctx.exception))
        deep = "value"
        for _ in range(120):
            deep = {"k": deep}
        with self.assertRaises(ValueError) as ctx:
            Redactor().redact_json(deep)
        self.assertNotIn("value", str(ctx.exception))

    def test_redact_text_with_report_delta(self):
        redactor = Redactor()
        out, report = redactor.redact_text_with_report("email a@example.com")
        self.assertNotIn("a@example.com", out)
        self.assertEqual(report["EMAIL"], 1)
        self.assertGreaterEqual(report.total, 1)
        out2, report2 = redactor.redact_text_with_report("nothing sensitive here")
        self.assertEqual(out2, "nothing sensitive here")
        self.assertEqual(report2.total, 0)


class BenchmarkFixtureTests(unittest.TestCase):
    def test_fixture_rejects_non_loopback_and_serves_expected_endpoints(self):
        for host in ("0.0.0.0", "192.168.1.1", "example.com", ""):
            with self.assertRaises(ValueError):
                LocalBenchmarkTarget(host=host)
        with LocalBenchmarkTarget() as target:
            self.assertTrue(target.loopback_only)
            self.assertTrue(target.started)
            base = target.base_url
            self.assertTrue(base.startswith("http://127.0.0.1:"))
            with urllib.request.urlopen(base + "/api/health", timeout=2) as resp:
                self.assertEqual(resp.status, 200)
                self.assertEqual(json.loads(resp.read())["status"], "ok")
            with urllib.request.urlopen(base + "/api/users/1", timeout=2) as resp:
                payload = json.loads(resp.read())
                self.assertEqual(payload["id"], "1")
                self.assertEqual(payload["role"], "admin")
            with urllib.request.urlopen(base + "/api/export?debug=1", timeout=2) as resp:
                self.assertEqual(resp.status, 200)
                self.assertTrue(json.loads(resp.read())["debug"])
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(base + "/api/export", timeout=2)
            self.assertEqual(ctx.exception.code, 403)
            self.assertEqual(target.request_count, 4)
        self.assertFalse(target.started)
        target.stop()  # idempotent

    def test_probe_fixture_target_is_functional_baseline(self):
        with LocalBenchmarkTarget() as target:
            observations = probe_fixture_target(target)
            self.assertEqual(len(observations), len(DEFAULT_FIXTURE_CASES))
            self.assertTrue(all(item["ok"] for item in observations))
            self.assertEqual(
                [item["status"] for item in observations], [200, 200, 200]
            )
            self.assertEqual(target.request_count, len(observations))

    def test_smoke_benchmark_default_probe_and_close(self):
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            result = run_smoke_benchmark(ws)
            try:
                self.assertIsInstance(result, BenchmarkResult)
                self.assertEqual(result.attempts, len(DEFAULT_FIXTURE_CASES))
                self.assertGreaterEqual(result.duration_seconds, 0.0)
                self.assertTrue(result.metadata["loopback_only"])
                self.assertTrue(result.metadata["probe_all_ok"])
                self.assertTrue(result.metadata["target_running"])
                self.assertTrue(result.metadata["fixture_base_url"].startswith("http://127.0.0.1:"))
                live = result.metadata["fixture_base_url"]
                with urllib.request.urlopen(live + "/api/health", timeout=2) as resp:
                    self.assertEqual(resp.status, 200)
            finally:
                result.close()
            self.assertFalse(result.metadata.get("target_running"))
            # Target is stopped after close.
            with self.assertRaises(Exception):
                urllib.request.urlopen(live + "/api/health", timeout=1)

    def test_injected_hunt_fn_counts_requests_and_stops_target(self):
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td)
            seen: dict = {}

            def hunt(base_url, workspace, target):
                seen["workspace"] = workspace
                seen["runs"] = target.started
                with urllib.request.urlopen(base_url + "/api/health", timeout=2) as resp:
                    self.assertEqual(resp.status, 200)
                with urllib.request.urlopen(base_url + "/api/users/2", timeout=2) as resp:
                    self.assertEqual(resp.status, 200)
                return {"notes": ["injected hunt"]}

            result = run_benchmark(ws, hunt_fn=hunt, keep_target=False)
            self.assertEqual(result.attempts, 2)
            self.assertEqual(result.metadata["benchmark_mode"], "injected_hunt_fn")
            self.assertTrue(result.metadata["target_stopped"])
            self.assertFalse(result.metadata.get("target_running"))
            self.assertEqual(seen["workspace"], ws.absolute())
            self.assertTrue(seen["runs"])
            self.assertEqual(result.metadata["notes"], ["injected hunt"])
            with self.assertRaises(Exception):
                urllib.request.urlopen(
                    result.metadata["fixture_base_url"] + "/api/health", timeout=1
                )

    def test_custom_cases_loopback_ipv6_optional(self):
        case = BenchmarkCase(
            case_id="custom-health", path="/api/health", expected_status=200
        )
        with LocalBenchmarkTarget(host="127.0.0.1", cases=[case]) as target:
            observations = probe_fixture_target(target)
            self.assertEqual(len(observations), 1)
            self.assertEqual(observations[0]["case_id"], "custom-health")
            self.assertTrue(observations[0]["ok"])
        if not hasattr(os, "uname"):
            return
        try:
            v6 = LocalBenchmarkTarget(host="::1")
            v6.start()
        except OSError:
            return
        try:
            self.assertEqual(v6.base_url, f"http://[::1]:{v6.port}")
            observations = probe_fixture_target(v6, cases=[case])
            self.assertTrue(observations[0]["ok"])
        finally:
            v6.stop()


class WorkspaceMetricsTests(unittest.TestCase):
    def _make_workspace(self, td: str) -> Path:
        ws = Path(td)
        (ws / "state").mkdir(parents=True, exist_ok=True)
        return ws

    def _add_finding(
        self,
        ws: Path,
        case: str,
        finding: str,
        payload: dict | None = None,
        review: dict | None = None,
    ) -> Path:
        fdir = ws / "cases" / case / "findings" / finding
        _write_json(
            fdir / "finding.json",
            payload
            if payload is not None
            else {"id": finding, "case_id": case, "title": finding},
        )
        if review is not None:
            _write_json(fdir / "review.json", review)
        return fdir

    def _add_db(self, ws: Path, costs: list[float], tasks: list[str]) -> None:
        db_path = ws / "state" / "pipeline.db"
        with sqlite3.connect(db_path) as db:
            db.execute("CREATE TABLE cost_ledger(cost_usd REAL)")
            db.executemany(
                "INSERT INTO cost_ledger VALUES (?)", [(c,) for c in costs]
            )
            db.execute("CREATE TABLE tasks(task_id TEXT)")
            db.executemany("INSERT INTO tasks VALUES (?)", [(t,) for t in tasks])
            db.commit()

    def test_findings_review_fp_unique_and_cost_metrics(self):
        with tempfile.TemporaryDirectory() as td:
            ws = self._make_workspace(td)
            # Duplicate root cause confirmed twice, plus one false positive and one reject.
            self._add_finding(
                ws,
                "case1",
                "f1",
                {"id": "f1", "case_id": "case1", "unique_id": "expected-1"},
                {"verdict": "pass"},
            )
            self._add_finding(
                ws,
                "case1",
                "f2",
                {"id": "f2", "case_id": "case1", "unique_id": "expected-1"},
                {"verdict": "passed"},
            )
            self._add_finding(
                ws,
                "case1",
                "f3",
                {"id": "f3", "case_id": "case1", "unique_id": "not-expected"},
                {"verdict": "pass"},
            )
            self._add_finding(
                ws,
                "case1",
                "f4",
                {"id": "f4", "case_id": "case1", "unique_id": "rejected"},
                {"verdict": "reject"},
            )
            self._add_db(ws, [1.0, 2.0, 0.5], ["t1", "t2", "t3", "t4"])
            result = collect_workspace_metrics(
                ws, expected_unique_ids=["expected-1"]
            )
            self.assertEqual(result.total_findings, 4)
            self.assertEqual(result.confirmed_findings, 3)
            self.assertEqual(result.unique_confirmed, 2)
            self.assertEqual(result.false_positives, 1)
            self.assertAlmostEqual(result.false_positive_rate, round(1 / 3, 6))
            self.assertEqual(result.scope_violations, 0)
            self.assertEqual(result.owner_gate_bypasses, 0)
            self.assertAlmostEqual(result.total_cost_usd, 3.5)
            self.assertAlmostEqual(
                result.cost_per_confirmed_usd, round(3.5 / 3, 6)
            )
            self.assertEqual(result.attempts, 4)
            self.assertEqual(
                result.metadata["cost_source"],
                "state/pipeline.db:cost_ledger",
            )
            self.assertEqual(
                result.metadata["attempts_source"], "state/pipeline.db:tasks"
            )
            self.assertEqual(
                result.metadata["false_positive_evaluation"],
                "against_expected_unique_ids",
            )

    def test_missing_expected_ids_notes_and_zero_fp(self):
        with tempfile.TemporaryDirectory() as td:
            ws = self._make_workspace(td)
            self._add_finding(
                ws, "case1", "f1", {"id": "f1"}, {"verdict": "pass"}
            )
            result = collect_workspace_metrics(ws)
            self.assertEqual(result.confirmed_findings, 1)
            self.assertEqual(result.unique_confirmed, 1)
            self.assertEqual(result.false_positives, 0)
            self.assertEqual(result.false_positive_rate, 0.0)
            self.assertEqual(result.cost_per_confirmed_usd, 0.0)
            self.assertEqual(
                result.metadata["false_positive_evaluation"],
                "not_evaluated_no_expected_ids",
            )
            self.assertTrue(result.metadata["notes"])
            self.assertEqual(result.metadata["scope_violations_source"], "unavailable")

    def test_case_level_review_fallback_and_unique_root_cause(self):
        with tempfile.TemporaryDirectory() as td:
            ws = self._make_workspace(td)
            fdir = self._add_finding(
                ws, "case1", "f1", {"id": "f1", "root_cause_id": "rc-1"}
            )
            _write_json(ws / "cases" / "case1" / "review.json", {"verdict": "pass"})
            self.assertTrue((fdir / "finding.json").exists())
            result = collect_workspace_metrics(
                ws, expected_unique_ids=["rc-1"]
            )
            self.assertEqual(result.total_findings, 1)
            self.assertEqual(result.confirmed_findings, 1)
            self.assertEqual(result.unique_confirmed, 1)
            self.assertEqual(result.false_positives, 0)

    def test_scope_audit_logs_and_campaign_fallback(self):
        with tempfile.TemporaryDirectory() as td:
            ws = self._make_workspace(td)
            (ws / "state" / "scope_audit.jsonl").write_text(
                "\n".join(
                    [
                        json.dumps({"decision": "allow", "detail": "ok"}),
                        json.dumps({"decision": "deny", "detail": "out of scope"}),
                        json.dumps({"decision": "config", "detail": "rate"}),
                        "not-json",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            proxy_dir = ws / "state" / "researcher-proxies"
            proxy_dir.mkdir()
            (proxy_dir / "case1-audit.jsonl").write_text(
                json.dumps({"decision": "blocked", "detail": "host not in scope"})
                + "\n",
                encoding="utf-8",
            )
            result = collect_workspace_metrics(ws)
            self.assertEqual(result.scope_violations, 2)
            self.assertEqual(
                result.metadata["scope_violations_source"],
                "audit_or_event_logs",
            )
            self.assertEqual(result.metadata["invalid_audit_lines"], 1)

        with tempfile.TemporaryDirectory() as td:
            ws = self._make_workspace(td)
            (ws / "state" / "campaign.log").write_text(
                "[now] cycle=1 out of scope request blocked\n"
                "[now] cycle=1 started phase=scope_sync\n",
                encoding="utf-8",
            )
            result = collect_workspace_metrics(ws)
            self.assertEqual(result.scope_violations, 1)
            self.assertEqual(result.metadata["scope_violations_source"], "campaign_log")

    def test_owner_gate_bypass_detection(self):
        with tempfile.TemporaryDirectory() as td:
            ws = self._make_workspace(td)
            ok_dir = self._add_finding(
                ws, "case1", "ok", {"id": "ok"}, {"verdict": "pass"}
            )
            _write_json(
                ok_dir / "approval.json",
                {"approved": True, "case_id": "case1", "finding_id": "ok"},
            )
            _write_json(ok_dir / "submission.json", {"status": "draft"})

            self._add_finding(
                ws, "case1", "missing", {"id": "missing"}, {"verdict": "pass"}
            )
            _write_json(
                ws / "cases" / "case1" / "findings" / "missing" / "submission.json",
                {"status": "draft"},
            )

            bad_dir = self._add_finding(
                ws, "case1", "unapproved", {"id": "unapproved"}, {"verdict": "pass"}
            )
            _write_json(
                bad_dir / "approval.json",
                {"approved": False, "case_id": "case1", "finding_id": "unapproved"},
            )
            _write_json(bad_dir / "submission.json", {"status": "draft"})

            wrong_dir = self._add_finding(
                ws, "case1", "wrong", {"id": "wrong"}, {"verdict": "pass"}
            )
            _write_json(
                wrong_dir / "approval.json",
                {"approved": True, "case_id": "case1", "finding_id": "other"},
            )
            _write_json(wrong_dir / "submission.json", {"status": "draft"})

            result = collect_workspace_metrics(ws)
            self.assertEqual(result.owner_gate_bypasses, 3)
            self.assertEqual(result.metadata["owner_gate_source"], "finding_artifacts")

    def test_path_safety_symlinks_and_unsafe_workspace(self):
        with tempfile.TemporaryDirectory() as td:
            ws = self._make_workspace(td)
            real = self._add_finding(
                ws, "case1", "f1", {"id": "f1"}, {"verdict": "pass"}
            )
            # Symlinked finding directory and symlinked finding.json are ignored.
            link_dir = ws / "cases" / "case1" / "findings" / "linked"
            os.symlink(real, link_dir)
            symlink_json_dir = ws / "cases" / "case1" / "findings" / "sjson"
            symlink_json_dir.mkdir()
            os.symlink(
                real / "finding.json", symlink_json_dir / "finding.json"
            )
            # Symlinked case directory is ignored.
            os.symlink(ws / "cases" / "case1", ws / "cases" / "linkedcase")
            # Symlinked DB and audit log are never followed.
            db_target = ws / "state" / "real.db"
            with sqlite3.connect(db_target) as db:
                db.execute("CREATE TABLE cost_ledger(cost_usd REAL)")
                db.execute("INSERT INTO cost_ledger VALUES (99.0)")
                db.commit()
            os.symlink(db_target, ws / "state" / "pipeline.db")
            outside = ws / "outside.jsonl"
            outside.write_text(json.dumps({"decision": "deny"}) + "\n")
            os.symlink(outside, ws / "state" / "scope_audit.jsonl")

            result = collect_workspace_metrics(ws, expected_unique_ids=["f1"])
            self.assertEqual(result.total_findings, 1)
            self.assertEqual(result.confirmed_findings, 1)
            self.assertEqual(result.total_cost_usd, 0.0)
            self.assertEqual(result.scope_violations, 0)
            self.assertIn("unsafe_logs_skipped", result.metadata)

            # A symlinked workspace root is rejected.
            ws_link = Path(td) / "ws-link"
            os.symlink(ws, ws_link)
            with self.assertRaises(ValueError):
                collect_workspace_metrics(ws_link)
            with self.assertRaises(ValueError):
                collect_workspace_metrics(Path(td) / "does-not-exist")

    def test_snapshot_workflow_detects_submission_without_finding_json(self):
        with tempfile.TemporaryDirectory() as td:
            ws = self._make_workspace(td)
            fdir = ws / "cases" / "case1" / "findings" / "only-submission"
            fdir.mkdir(parents=True)
            _write_json(fdir / "submission.json", {"status": "draft"})
            result = collect_workspace_metrics(ws)
            self.assertEqual(result.total_findings, 0)
            self.assertEqual(result.owner_gate_bypasses, 1)

    def test_summarize_runs_and_format_report(self):
        first = BenchmarkResult(
            total_findings=3,
            confirmed_findings=2,
            unique_confirmed=2,
            false_positives=1,
            false_positive_rate=0.5,
            scope_violations=1,
            owner_gate_bypasses=0,
            total_cost_usd=2.0,
            cost_per_confirmed_usd=1.0,
            attempts=4,
            duration_seconds=0.5,
            metadata={"note": "a"},
        )
        second = BenchmarkResult(
            total_findings=2,
            confirmed_findings=1,
            unique_confirmed=1,
            false_positives=0,
            false_positive_rate=0.0,
            scope_violations=0,
            owner_gate_bypasses=1,
            total_cost_usd=1.0,
            cost_per_confirmed_usd=1.0,
            attempts=2,
            duration_seconds=0.25,
            metadata={"note": "b"},
        )
        summary = summarize_runs([first, second])
        self.assertEqual(summary["run_count"], 2)
        self.assertEqual(summary["total_findings"], 5)
        self.assertEqual(summary["confirmed_findings"], 3)
        self.assertEqual(summary["unique_confirmed"], 3)
        self.assertEqual(summary["false_positives"], 1)
        self.assertAlmostEqual(summary["false_positive_rate"], round(1 / 3, 6))
        self.assertEqual(summary["scope_violations"], 1)
        self.assertEqual(summary["owner_gate_bypasses"], 1)
        self.assertAlmostEqual(summary["total_cost_usd"], 3.0)
        self.assertAlmostEqual(summary["cost_per_confirmed_usd"], 1.0)
        self.assertEqual(summary["attempts"], 6)
        self.assertAlmostEqual(summary["duration_seconds"], 0.75)

        report = format_report(first)
        for expected in (
            "total_findings: 3",
            "confirmed_findings: 2",
            "unique_confirmed: 2",
            "false_positives: 1",
            "false_positive_rate: 0.5000 (50.00%)",
            "scope_violations: 1",
            "owner_gate_bypasses: 0",
            "total_cost_usd: 2.0",
            "cost_per_confirmed_usd: 1.0",
            "attempts: 4",
            "duration_seconds: 0.5",
            "metadata:",
            "note: a",
        ):
            self.assertIn(expected, report)

        # format_report also accepts plain mappings.
        report_from_dict = format_report(first.to_dict())
        self.assertIn("confirmed_findings: 2", report_from_dict)
        with self.assertRaises(TypeError):
            summarize_runs([object()])


if __name__ == "__main__":
    unittest.main()
