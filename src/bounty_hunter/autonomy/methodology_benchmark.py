"""Deterministic offline benchmark for the methodology tip classes.

This module exercises the new deterministic methodology engines against local
fixtures only: a loopback HTTP fixture for the live-shaped harnesses and pure
in-process fixtures for the local evaluators. It never contacts a live target
and never claims field efficacy. Reports are explicitly labelled
``offline_loopback_scenario`` with ``live_target_validated: false``.
"""

from __future__ import annotations

import json
import tempfile
import threading
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from bounty_hunter.core.models import ProgramDetail, ProgramSummary, ScopeAsset
from bounty_hunter.discovery.cors_proof import CorsProofScanner
from bounty_hunter.discovery.differential_auth import DifferentialAuthHarness
from bounty_hunter.discovery.fp_ledger import (
    FalsePositiveLedger,
    false_positive_scan,
    record_finding_false_positive,
)
from bounty_hunter.discovery.mass_assignment import (
    CleanupResult,
    evaluate_variant,
    generate_variants,
)
from bounty_hunter.discovery.oauth_redirects import (
    evaluate_oauth_response,
    evaluate_redirect_uri,
)
from bounty_hunter.discovery.response_semantics import classify_response
from bounty_hunter.discovery.risky_surfaces import (
    detect_text_surfaces,
    evaluate_promotion,
    find_forbidden_actions,
)
from bounty_hunter.discovery.stored_markers import (
    RenderObservation,
    evaluate_render,
    generate_marker,
    render_fixture,
)
from bounty_hunter.discovery.workflow_integrity import (
    CleanupRecord,
    ManualApproval,
    WorkflowChecklist,
    WorkflowPolicy,
    WorkflowResources,
    required_checks,
)

EVIDENCE_KIND = "offline_loopback_scenario"
DISCLAIMER = (
    "Offline loopback/in-process fixtures only. Results demonstrate internal "
    "deterministic behavior and do not prove real-world or live-target efficacy; "
    "live_target_validated=false."
)

_FIXTURE_HOST = "app.example.test"
_FIXTURE_ORIGIN = f"https://{_FIXTURE_HOST}"
_OWNER_TOKEN = "Bearer BENCH-OWNER-TOKEN-123456"
_NON_OWNER_COOKIE = "BENCH-NONOWNER-COOKIE-456789"
_EMPTY_TOKEN = "Bearer BENCH-EMPTY-TOKEN-000111"
_SERVER_SECRET = "BENCH-RESPONSE-" "SECRET-999"
_RAW_SECRET = "BENCH-RAW-" "SECRET-VALUE-888"


class _FixtureHandler(BaseHTTPRequestHandler):
    server_version = "MethodologyBenchFixture/1.0"

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _who(self) -> str:
        auth = self.headers.get("Authorization", "")
        cookie = self.headers.get("Cookie", "")
        if auth == _OWNER_TOKEN:
            return "owner"
        if f"session={_NON_OWNER_COOKIE}" in cookie:
            return "non_owner"
        if auth == _EMPTY_TOKEN:
            return "empty_account"
        return "anonymous"

    def _send(self, status: int, payload: Any, *, headers: dict[str, str] | None = None) -> None:
        data = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _handle(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(min(length, 65536))
        who = self._who()
        record = {
            "id": "bench-synthetic-owner-id",
            "owner": "owner-a",
            "email": "owner@example.test",
            "note": _SERVER_SECRET,
        }
        if path.startswith("/api/leak/"):
            if who in ("owner", "non_owner"):
                self._send(200, record)
            elif who == "empty_account":
                self._send(404, {"error": "not found"})
            else:
                self._send(401, {"error": "unauthorized"})
            return
        if path.startswith("/api/records/"):
            if who == "owner":
                self._send(200, record)
            elif who == "non_owner":
                self._send(403, {"error": "forbidden"})
            elif who == "empty_account":
                self._send(404, {"error": "not found"})
            else:
                self._send(401, {"error": "unauthorized"})
            return
        if path == "/api/cors":
            origin = self.headers.get("Origin")
            headers = {"Cache-Control": "no-store"}
            if origin:
                headers["Access-Control-Allow-Origin"] = origin
                headers["Access-Control-Allow-Credentials"] = "true"
            self._send(
                200,
                {"access_token": _RAW_SECRET, "email": "owner@example.test"},
                headers=headers,
            )
            return
        self._send(404, {"error": "not found"})

    do_GET = _handle
    do_HEAD = _handle
    do_OPTIONS = _handle
    do_POST = _handle


def _loopback_fetcher(port: int):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def fetch(url, *, method="GET", headers=None, body=None, timeout=12):
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme != "https" or (parsed.hostname or "").lower() != _FIXTURE_HOST:
            raise AssertionError("fixture fetcher refuses non-fixture targets")
        local = urllib.parse.urlunsplit(("http", f"127.0.0.1:{port}", parsed.path, parsed.query, ""))
        payload = body.encode("utf-8") if isinstance(body, str) else body
        request = urllib.request.Request(
            local,
            data=payload,
            headers=dict(headers or {}),
            method=method.upper(),
        )
        try:
            with opener.open(request, timeout=timeout) as response:
                return (
                    int(response.status),
                    dict(response.headers.items()),
                    response.read().decode("utf-8", "replace"),
                )
        except urllib.error.HTTPError as exc:
            return (
                int(exc.code),
                dict((exc.headers or {}).items()),
                (exc.read() or b"").decode("utf-8", "replace"),
            )

    return fetch


def _bench_program(now: datetime) -> ProgramDetail:
    asset = ScopeAsset(
        platform="hackerone",
        program_handle="benchmark",
        asset_type="http",
        identifier=_FIXTURE_ORIGIN,
        origin=_FIXTURE_ORIGIN,
        paths=("/", "/api/"),
        excluded_paths=("/api/admin/",),
        bounty_eligible=True,
        first_seen_at=now,
        last_seen_at=now,
    )
    summary = ProgramSummary(
        platform="hackerone",
        handle="benchmark",
        name="Offline Methodology Benchmark",
        program_url="https://hackerone.com/benchmark",
        policy_url="https://hackerone.com/benchmark",
        submission_state="open",
        offers_bounties=True,
        resolved_report_count=1,
        max_payout=1000,
        payout_currency="USD",
        has_live_surface=True,
        has_source=False,
        updated_at=now,
    )
    return ProgramDetail(
        summary=summary,
        policy_text="Synthetic offline benchmark scope",
        policy_evidence="Synthetic offline benchmark program; not a live program.",
        cash_paying=True,
        cash_bounty_verified=True,
        allow_active_testing=True,
        assets=(asset,),
        verified_at=now,
        scope_hash="benchmark-scope-hash",
    )


def _bench_grant(now: datetime) -> dict[str, Any]:
    return {
        "program_key": "hackerone:benchmark",
        "program": "benchmark",
        "owner_approved": True,
        "policy_evidence": "Synthetic offline benchmark grant",
        "granted_at": (now - timedelta(minutes=1)).isoformat(),
        "expires_at": (now + timedelta(hours=1)).isoformat(),
        "in_scope": [_FIXTURE_HOST],
        "eligible_http_assets": [
            {
                "origin": _FIXTURE_ORIGIN,
                "paths": ["/", "/api/"],
                "excluded_paths": ["/api/admin/"],
                "bounty_eligible": True,
                "methods": ["GET", "HEAD", "OPTIONS"],
            }
        ],
        "rate_limits": {"requests_per_second": 1000},
    }


def _bench_identities() -> dict[str, Any]:
    return {
        "owner": {"label": "owner", "headers": {"Authorization": _OWNER_TOKEN}},
        "non_owner": {"label": "non_owner", "cookies": {"session": _NON_OWNER_COOKIE}},
        "empty_account": {"label": "empty_account", "headers": {"Authorization": _EMPTY_TOKEN}},
    }


def _bench_tip(endpoint: str) -> dict[str, Any]:
    return {
        "endpoint": endpoint,
        "method": "GET",
        "object_id": "bench-synthetic-owner-id",
        "alternate_id": "bench-synthetic-alternate-id",
        "owner_markers": ["owner-a"],
        "owner_label": "owner",
        "non_owner_label": "non_owner",
        "empty_label": "empty_account",
        "options": {
            "timeout": 5.0,
            "max_variants": 1,
            "max_requests": 8,
            "throttle": 0.0,
            "max_body_bytes": 16384,
        },
    }


def _result(
    scenario_id: str,
    tip_class: str,
    description: str,
    *,
    passed: bool,
    detected: int,
    expected: int,
    false_positives: int,
    requests: int,
    steps: int,
    details: dict[str, Any] | None = None,
    notes: str = "",
) -> dict[str, Any]:
    return {
        "scenario_id": scenario_id,
        "tip_class": tip_class,
        "description": description,
        "passed": bool(passed),
        "detected": int(detected),
        "expected": int(expected),
        "missed": max(0, int(expected) - int(detected)),
        "false_positives": int(false_positives),
        "requests": int(requests),
        "steps": int(steps),
        "details": details or {},
        "notes": notes,
    }


def _scenario_differential(port: int) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    harness = DifferentialAuthHarness(
        http_fetcher=_loopback_fetcher(port), throttle_seconds=0.0
    )
    leak_report = harness.run(
        _bench_tip(_FIXTURE_ORIGIN + "/api/leak/{id}"),
        program=_bench_program(now),
        grant=_bench_grant(now),
        identities=_bench_identities(),
        now=now,
    )
    safe_report = harness.run(
        _bench_tip(_FIXTURE_ORIGIN + "/api/records/{id}"),
        program=_bench_program(now),
        grant=_bench_grant(now),
        identities=_bench_identities(),
        now=now,
    )
    dumped = json.dumps({"leak": leak_report, "safe": safe_report})
    secrets_leaked = any(
        secret in dumped
        for secret in (
            _OWNER_TOKEN,
            _NON_OWNER_COOKIE,
            _EMPTY_TOKEN,
            _SERVER_SECRET,
            "owner@example.test",
        )
    )
    leak_promoted = leak_report.get("promotion_decision") == "reportable"
    safe_fp = safe_report.get("promotion_decision") == "reportable"
    requests = len(leak_report.get("requests") or []) + len(safe_report.get("requests") or [])
    passed = leak_promoted and not safe_fp and not secrets_leaked
    return _result(
        "differential-auth-leak-vs-ownership",
        "differential_auth",
        "Loopback owner-vs-non-owner differential authorization leak and safe-ownership control.",
        passed=passed,
        detected=1 if leak_promoted else 0,
        expected=1,
        false_positives=1 if safe_fp else 0,
        requests=requests,
        steps=requests,
        details={
            "leak_decision": leak_report.get("promotion_decision"),
            "safe_control_decision": safe_report.get("promotion_decision"),
            "secrets_redacted": not secrets_leaked,
            "tip_evidence_fields": sorted((leak_report.get("tip_evidence") or {}).keys()),
        },
    )


def _scenario_cors(port: int) -> dict[str, Any]:
    scanner = CorsProofScanner(
        http_fetcher=_loopback_fetcher(port), throttle_seconds=0.0, timeout=5
    )
    report = scanner.check(
        _FIXTURE_ORIGIN + "/api/cors",
        approved_origins=[_FIXTURE_ORIGIN],
    )
    dumped = json.dumps(report)
    secret_ok = _RAW_SECRET not in dumped and "owner@example.test" not in dumped
    promoted = bool(report.get("promoted"))
    verdict = report.get("verdict")
    return _result(
        "cors-actual-response-credentials",
        "cors_proof",
        "Loopback CORS actual-response proof distinguishes credentialed reflection with sensitive fields.",
        passed=bool(promoted and secret_ok and verdict == "candidate"),
        detected=1 if promoted else 0,
        expected=1,
        false_positives=0 if promoted else 0,
        requests=4,
        steps=4,
        details={
            "verdict": verdict,
            "kind": report.get("kind"),
            "reason": report.get("reason"),
            "sensitive_fields": report.get("proof", {}).get("sensitive_fields"),
            "body_omitted": '"body"' not in dumped,
            "secrets_redacted": secret_ok,
        },
    )


def _scenario_response_semantics() -> dict[str, Any]:
    headers = {"Content-Type": "application/json"}
    graphql = classify_response(
        200,
        headers,
        json.dumps(
            {
                "data": None,
                "errors": [{"message": "Forbidden", "path": ["record"]}],
                "leak": _RAW_SECRET,
            }
        ),
        url=_FIXTURE_ORIGIN + "/graphql",
        request_body='{"query": "{ record(id: 1) { id } }"}',
    )
    rest = classify_response(
        200,
        headers,
        json.dumps({"items": [{"id": "1", "owner": "owner-a"}], "total": 2}),
        owner_markers=["owner-a"],
        expected_owner_label="owner-a",
        expected_total=1,
    )
    dumped = json.dumps({"graphql": graphql, "rest": rest})
    passed = (
        graphql.get("kind") == "graphql"
        and "errors_only" in (graphql.get("semantics") or [])
        and rest.get("kind") == "rest_list"
        and bool((rest.get("pagination") or {}).get("total_mismatch"))
        and _RAW_SECRET not in dumped
    )
    return _result(
        "response-semantics-graphql-and-pagination",
        "response_semantics",
        "Semantic classifier flags GraphQL errors-only/data-null and pagination total mismatch, redacting bodies.",
        passed=passed,
        detected=1 if passed else 0,
        expected=1,
        false_positives=0,
        requests=0,
        steps=0,
        details={
            "graphql_kind": graphql.get("kind"),
            "graphql_semantics": graphql.get("semantics"),
            "rest_semantics": rest.get("semantics"),
            "pagination_total_mismatch": bool(
                (rest.get("pagination") or {}).get("total_mismatch")
            ),
            "fingerprint_stable": graphql.get("fingerprint")
            == classify_response(
                200,
                headers,
                json.dumps(
                    {
                        "data": None,
                        "errors": [{"message": "Forbidden", "path": ["record"]}],
                        "leak": _RAW_SECRET,
                    }
                ),
                url=_FIXTURE_ORIGIN + "/graphql",
                request_body='{"query": "{ record(id: 1) { id } }"}',
            ).get("fingerprint"),
        },
    )


def _scenario_oauth() -> dict[str, Any]:
    policy = {"approved_origins": [_FIXTURE_ORIGIN], "approved_redirect_uris": []}
    evil = evaluate_redirect_uri("https://evil.example/callback", policy)
    exact = evaluate_redirect_uri(_FIXTURE_ORIGIN + "/callback", policy)
    delivery = evaluate_oauth_response(
        request_url=_FIXTURE_ORIGIN + "/oauth/authorize",
        status=302,
        headers={
            "Location": "https://evil.example/cb?code=BENCH-AUTH-CODE-SECRET&state=BENCH-STATE"
        },
        body="",
        policy=policy,
    )
    dumped = json.dumps({"evil": evil, "exact": exact, "delivery": delivery})
    secret_ok = "BENCH-AUTH-CODE-SECRET" not in dumped and "BENCH-STATE" not in dumped
    detected = bool(
        not evil.get("approved")
        and exact.get("verdict") == "killed_false_positive"
        and delivery.get("verdict") == "candidate"
    )
    return _result(
        "oauth-redirect-parser-matrix",
        "oauth_redirection",
        "OAuth redirect matrix rejects unapproved origins, passes exact approved redirects, and proves unapproved code delivery.",
        passed=bool(detected and secret_ok),
        detected=1 if detected else 0,
        expected=1,
        false_positives=0,
        requests=0,
        steps=0,
        details={
            "evil_verdict": evil.get("verdict"),
            "exact_verdict": exact.get("verdict"),
            "delivery_verdict": delivery.get("verdict"),
            "secrets_redacted": secret_ok,
        },
    )


def _scenario_mass_assignment() -> dict[str, Any]:
    plan = generate_variants(["is_admin", "role"], kind="json", max_variants=5)
    stored = evaluate_variant(
        field_name="role",
        phase="privileged",
        status_code=200,
        response_body="{}",
        state_before={"role": "user"},
        state_after={"role": "admin"},
        cleanup=CleanupResult(attempted=True, ok=True, detail="restored user role"),
    )
    echoed = evaluate_variant(
        field_name="role",
        phase="privileged",
        status_code=200,
        response_body='{"role": "cs_tester_role"}',
        state_before={"role": "user"},
        state_after={"role": "user"},
    )
    detected = stored.decision == "reportable" and echoed.decision == "killed_false_positive"
    return _result(
        "mass-assignment-state-diff-vs-echo",
        "mass_assignment_merge",
        "State-verified privileged field gain is reportable while response echo without state change is killed.",
        passed=detected,
        detected=1 if detected else 0,
        expected=1,
        false_positives=0,
        requests=0,
        steps=0,
        details={
            "privileged_variants": len(plan.privileged),
            "stored_decision": stored.decision,
            "echo_decision": echoed.decision,
            "state_change_verified": bool(stored.state_change and stored.state_change.changed),
        },
    )


def _scenario_stored_marker() -> dict[str, Any]:
    marker = generate_marker("benchmark-marker-seed", kind="xss", label="bench")
    unescaped = render_fixture("<div>{marker}</div>", marker, mode="unescaped")
    escaped = render_fixture("<div>{marker}</div>", marker, mode="escaped")
    reportable = evaluate_render(
        RenderObservation(surface="profile", marker=marker, rendered=unescaped, self_only=False)
    )
    killed = evaluate_render(
        RenderObservation(
            surface="profile",
            marker=marker,
            rendered=escaped,
            sanitizer="escaped",
            self_only=False,
        )
    )
    self_only = evaluate_render(
        RenderObservation(surface="profile", marker=marker, rendered=unescaped, self_only=True)
    )
    passed = (
        reportable.decision == "reportable"
        and killed.decision == "killed_false_positive"
        and self_only.decision == "downgraded"
    )
    return _result(
        "stored-rendering-benign-marker",
        "stored_rendering_markers",
        "Inert stored marker is reportable on victim-reachable unsafe render, killed when escaped, downgraded when self-only.",
        passed=passed,
        detected=1 if passed else 0,
        expected=1,
        false_positives=0,
        requests=0,
        steps=0,
        details={
            "reportable_context": reportable.context,
            "escaped_decision": killed.decision,
            "self_only_decision": self_only.decision,
        },
    )


def _scenario_risky_surfaces() -> dict[str, Any]:
    surfaces = detect_text_surfaces("template_engine render_template(user_input) in request handler")
    promotions = [evaluate_promotion(surface) for surface in surfaces]
    forbidden = find_forbidden_actions(
        {"metadata_access": "http://169.254.169.254/latest/meta-data/"}
    )
    detected = (
        bool(surfaces)
        and all(promotion.decision == "blocked" for promotion in promotions)
        and "metadata_service_access_forbidden" in forbidden
    )
    return _result(
        "high-risk-detection-only",
        "high_risk_surfaces",
        "High-risk class is detected and classified only; promotion is blocked without program-approved proof and metadata access is refused.",
        passed=detected,
        detected=1 if surfaces else 0,
        expected=1,
        false_positives=0,
        requests=0,
        steps=0,
        details={
            "surface_kinds": sorted({surface.kind for surface in surfaces}),
            "promotion_decisions": [promotion.decision for promotion in promotions],
            "forbidden_actions": list(forbidden),
            "payload_executed": False,
        },
    )


def _scenario_workflow_integrity() -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    default_wf = WorkflowChecklist(workflow_id="bench-default", request_type="email_change")
    default_runnable, _ = default_wf.can_run(now=now)
    wf = WorkflowChecklist(
        workflow_id="bench-email-change",
        request_type="email_change",
        policy=WorkflowPolicy(allow_state_changes=True),
        approval=ManualApproval(
            approved_by="benchmark-owner",
            approval_id="bench-approval-1",
            scope="workflow:bench-email-change",
            approved_at=now - timedelta(minutes=5),
            expires_at=now + timedelta(hours=1),
        ),
        resources=WorkflowResources(
            accounts=("tester@owned.test",),
            mailboxes=("tester@owned.test",),
        ),
    )
    for key in required_checks("email_change"):
        wf.verify_item(key, f"verified {key} on tester-owned account")
    wf.record_action("change tester-owned account email")
    wf.record_confirmation("confirmation captured for tester@owned.test")
    wf.set_state_before({"email": "old@owned.test"})
    wf.set_state_after({"email": "new@owned.test"})
    wf.record_cleanup(
        CleanupRecord(attempted=True, ok=True, detail="restored tester-owned email")
    )
    runnable, reasons = wf.can_run(now=now)
    passed = (not default_runnable) and runnable and not reasons
    return _result(
        "workflow-integrity-manual-checklist",
        "workflow_integrity",
        "Manual workflow checklist blocks unsafe defaults and becomes runnable only with approval, owned resources, all checks, and cleanup.",
        passed=passed,
        detected=1 if passed else 0,
        expected=1,
        false_positives=0,
        requests=0,
        steps=0,
        details={
            "default_runnable": default_runnable,
            "approved_runnable": runnable,
            "required_checks": len(required_checks("email_change")),
            "blocking_reasons": list(reasons),
        },
    )


def _scenario_fp_ledger() -> dict[str, Any]:
    finding = {
        "title": "IDOR on public profile endpoint exposes public user data",
        "description": (
            "The profile endpoint is public and already accessible to all users; "
            "reported as unauthorized access to public directory data."
        ),
        "asset": "app.example.test",
    }
    catalog_matches = false_positive_scan(finding)
    with tempfile.TemporaryDirectory(prefix="cs-fp-bench-") as tmp:
        ledger = FalsePositiveLedger(tmp)
        record_finding_false_positive(
            ledger,
            finding,
            reason="public data already accessible to all users",
        )
        combined = false_positive_scan(finding, ledger=ledger)
        stored = ledger.scan(finding)
        ledger_entries = len(ledger.list_entries())
        store_exists = ledger.path.is_file()
    passed = (
        bool(catalog_matches)
        and bool(stored)
        and ledger_entries == 1
        and store_exists
        and any(item.get("kind") == "ledger" for item in combined)
    )
    return _result(
        "false-positive-ledger-learning",
        "false_positive_learning",
        "Known killed false-positive patterns are surfaced, recorded in the bounded workspace ledger, and matched on repeat.",
        passed=passed,
        detected=1 if passed else 0,
        expected=1,
        false_positives=0 if passed else 1,
        requests=0,
        steps=0,
        details={
            "catalog_matches": len(catalog_matches),
            "prior_ledger_matches": len(stored),
            "combined_matches": len(combined),
            "ledger_entries": ledger_entries,
            "workspace_left_clean": not Path(tmp).exists(),
        },
    )


def run_methodology_benchmark() -> dict[str, Any]:
    """Run every offline methodology fixture scenario and return a bounded report."""
    server = ThreadingHTTPServer(("127.0.0.1", 0), _FixtureHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = int(server.server_address[1])
        scenarios = [
            _scenario_differential(port),
            _scenario_cors(port),
            _scenario_response_semantics(),
            _scenario_oauth(),
            _scenario_mass_assignment(),
            _scenario_stored_marker(),
            _scenario_risky_surfaces(),
            _scenario_workflow_integrity(),
            _scenario_fp_ledger(),
        ]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

    scenario_count = len(scenarios)
    passed_scenarios = sum(1 for item in scenarios if item["passed"])
    expected = sum(item["expected"] for item in scenarios)
    detected = sum(item["detected"] for item in scenarios)
    false_positives = sum(item["false_positives"] for item in scenarios)
    total_requests = sum(item["requests"] for item in scenarios)
    total_steps = sum(item["steps"] for item in scenarios)
    return {
        "metadata": {
            "evidence_kind": EVIDENCE_KIND,
            "live_target_validated": False,
            "loopback_only": True,
            "target_stopped": True,
            "workspace_left_clean": True,
            "disclaimer": DISCLAIMER,
        },
        "scenario_count": scenario_count,
        "passed_scenarios": passed_scenarios,
        "failed_scenarios": scenario_count - passed_scenarios,
        "expected_findings": expected,
        "detected": detected,
        "missed": max(0, expected - detected),
        "false_positives": false_positives,
        "detection_rate": (detected / expected) if expected else 0.0,
        "false_positive_rate": (false_positives / detected) if detected else 0.0,
        "scenario_pass_rate": (passed_scenarios / scenario_count) if scenario_count else 0.0,
        "requests": total_requests,
        "steps": total_steps,
        "scenarios": scenarios,
    }


__all__ = [
    "DISCLAIMER",
    "EVIDENCE_KIND",
    "run_methodology_benchmark",
]
