"""Offline fixture tests for the differential-authorization harness."""

from __future__ import annotations

import json
import re
import sys
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from bounty_hunter.core.models import (  # noqa: E402
    ProgramDetail,
    ProgramSummary,
    ScopeAsset,
    utc_now,
)
from bounty_hunter.discovery.differential_auth import (  # noqa: E402
    DifferentialAuthError,
    DifferentialAuthHarness,
    DifferentialAuthOptions,
    DifferentialAuthTip,
    ROLE_NAMES,
    build_baseline_request,
    compare_semantics,
    generate_variants,
    parse_differential_tip,
    parse_tip,
    promote_finding,
    run_differential_auth,
)
from bounty_hunter.discovery.fp_ledger import (  # noqa: E402
    TIP_EVIDENCE_FIELDS,
    validate_tip_evidence,
)
from bounty_hunter.discovery.response_semantics import classify_response  # noqa: E402
from bounty_hunter.tools.sdk.base import ToolSafetyError  # noqa: E402

APPROVED = "https://app.acme.com"
OWNER_TOKEN = "Bearer OWNER-TOKEN-SECRET-123"
NON_OWNER_SESSION = "NONOWNER-SESSION-SECRET-456"
EMPTY_TOKEN = "Bearer EMPTY-TOKEN-SECRET-789"
BODY_SECRET = "RESPONSE-BODY-" "SECRET-000"
_UNSET = object()


def _asset(
    host: str = "app.acme.com",
    *,
    paths: tuple[str, ...] = ("/",),
    excluded_paths: tuple[str, ...] = (),
    bounty_eligible: bool = True,
) -> ScopeAsset:
    return ScopeAsset(
        platform="hackerone",
        program_handle="acme",
        asset_type="http",
        identifier=f"https://{host}",
        origin=f"https://{host}",
        paths=paths,
        excluded_paths=excluded_paths,
        bounty_eligible=bounty_eligible,
        first_seen_at=utc_now(),
        last_seen_at=utc_now(),
    )


def _program(
    *,
    assets: tuple[ScopeAsset, ...] = (_asset(),),
    cash_paying: bool = True,
    policy_evidence: str = "We award cash bounties up to $25,000",
    submission_state: str = "open",
    verified_at: datetime | None = None,
    allow_active_testing: bool = True,
) -> ProgramDetail:
    now = utc_now()
    summary = ProgramSummary(
        platform="hackerone",
        handle="acme",
        name="Acme",
        program_url="https://hackerone.com/acme",
        policy_url="https://hackerone.com/acme",
        submission_state=submission_state,
        offers_bounties=cash_paying,
        resolved_report_count=10,
        max_payout=25000 if cash_paying else 0,
        payout_currency="USD",
        has_live_surface=True,
        has_source=False,
        updated_at=verified_at or now,
    )
    return ProgramDetail(
        summary=summary,
        policy_text="policy",
        policy_evidence=policy_evidence,
        cash_paying=cash_paying,
        cash_bounty_verified=cash_paying,
        allow_active_testing=allow_active_testing,
        assets=assets,
        verified_at=verified_at or now,
        scope_hash="hash-acme",
    )


def _grant(
    *,
    now: datetime | None = None,
    methods: list[str] | None = None,
    expires_delta: timedelta = timedelta(hours=2),
    bounty_eligible: bool = True,
    in_scope: list[str] | None = None,
) -> dict:
    current = now or datetime.now(timezone.utc)
    return {
        "program_key": "hackerone:acme",
        "program": "acme",
        "owner_approved": True,
        "policy_evidence": "authorized testing allowed",
        "granted_at": (current - timedelta(minutes=1)).isoformat(),
        "expires_at": (current + expires_delta).isoformat(),
        "in_scope": in_scope if in_scope is not None else ["app.acme.com"],
        "eligible_http_assets": [
            {
                "origin": APPROVED,
                "paths": ["/", "/api/"],
                "excluded_paths": ["/api/admin/"],
                "bounty_eligible": bounty_eligible,
                "methods": (
                    methods
                    if methods is not None
                    else ["GET", "POST", "PUT", "PATCH", "DELETE"]
                ),
            }
        ],
        "rate_limits": {"requests_per_second": 1000},
    }


def _identities() -> dict:
    return {
        "owner": {
            "label": "owner",
            "headers": {"Authorization": OWNER_TOKEN},
        },
        "non_owner": {
            "label": "non_owner",
            "cookies": {"session": NON_OWNER_SESSION},
        },
        "empty_account": {
            "label": "empty_account",
            "headers": {"Authorization": EMPTY_TOKEN},
        },
    }


def _tip(endpoint: str, **overrides) -> dict:
    tip = {
        "endpoint": endpoint,
        "method": "GET",
        "object_id": "bh-synthetic-owner-id",
        "alternate_id": "bh-synthetic-alternate-id",
        "owner_markers": ["owner-a"],
        "owner_label": "owner",
        "non_owner_label": "non_owner",
        "empty_label": "empty_account",
        "options": {
            "timeout": 5.0,
            "max_variants": 1,
            "max_requests": 8,
            "throttle": 0.0,
            "max_body_bytes": 32768,
        },
    }
    tip.update(overrides)
    return tip


class _FixtureHandler(BaseHTTPRequestHandler):
    server_version = "DifferentialAuthFixture/1.0"

    def log_message(self, format: str, *args) -> None:  # noqa: A002
        return

    def _who(self) -> str:
        auth = self.headers.get("Authorization", "")
        cookie = self.headers.get("Cookie", "")
        if auth == OWNER_TOKEN:
            return "owner"
        if f"session={NON_OWNER_SESSION}" in cookie:
            return "non_owner"
        if auth == EMPTY_TOKEN:
            return "empty_account"
        return "anonymous"

    def _send(
        self,
        status: int,
        payload=None,
        *,
        content_type: str = "application/json",
        raw: str | None = None,
    ) -> None:
        if raw is None:
            data = json.dumps(payload if payload is not None else {}).encode("utf-8")
        else:
            data = raw.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _handle(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        entry = {
            "method": self.command,
            "path": path,
            "query": parsed.query,
            "authorization": self.headers.get("Authorization", ""),
            "cookie": self.headers.get("Cookie", ""),
            "body": body,
        }
        with self.server.lock:  # type: ignore[attr-defined]
            self.server.requests.append(entry)  # type: ignore[attr-defined]
        who = self._who()
        owner_record = {
            "id": "bh-synthetic-owner-id",
            "owner": "owner-a",
            "email": "owner@example.test",
            "phone": "+1555" "0001000",
            "note": BODY_SECRET,
        }
        public_record = {
            "id": "bh-synthetic-owner-id",
            "owner": "owner-a",
            "email": "public@example.test",
            "is_public": True,
        }

        if path in ("/api/records", "/api/records/"):
            self._send(404, {"error": "missing id"})
            return
        if path.startswith("/api/records/"):
            record_id = urllib.parse.unquote(path.rsplit("/", 1)[-1])
            if record_id == "not-an-id":
                self._send(400, {"error": "invalid id", "id": record_id})
                return
            if who == "owner":
                self._send(200, {**owner_record, "id": record_id})
            elif who == "non_owner":
                self._send(403, {"error": "forbidden"})
            elif who == "empty_account":
                self._send(404, {"error": "not found"})
            else:
                self._send(401, {"error": "unauthorized"})
            return

        if path.startswith("/api/leak/"):
            record_id = urllib.parse.unquote(path.rsplit("/", 1)[-1])
            if who in ("owner", "non_owner"):
                payload = {
                    **owner_record,
                    "id": record_id,
                    "response_secret": BODY_SECRET,
                }
                self._send(200, payload)
            elif who == "empty_account":
                self._send(404, {"error": "not found"})
            else:
                self._send(401, {"error": "unauthorized"})
            return

        if path.startswith("/api/public/"):
            self._send(200, public_record)
            return

        if path.startswith("/api/shared/"):
            record_id = urllib.parse.unquote(path.rsplit("/", 1)[-1])
            if who == "owner":
                self._send(200, {**owner_record, "id": record_id})
            elif who == "non_owner":
                self._send(
                    200,
                    {
                        **owner_record,
                        "id": record_id,
                        "is_shared": True,
                        "shared_with": ["non_owner"],
                    },
                )
            else:
                self._send(403, {"error": "forbidden"})
            return

        if path in ("/api/items", "/api/items/"):
            if who == "owner":
                self._send(
                    200,
                    {
                        "items": [
                            {
                                "id": "bh-item-1",
                                "owner": "owner-a",
                                "email": "owner@example.test",
                            }
                        ],
                        "total": 1,
                    },
                )
            elif who == "empty_account":
                self._send(
                    200,
                    {
                        "items": [
                            {
                                "id": "bh-item-1",
                                "owner": "owner-a",
                                "email": "owner@example.test",
                            }
                        ],
                        "total": 1,
                    },
                )
            elif who == "non_owner":
                self._send(403, {"error": "forbidden"})
            else:
                self._send(401, {"error": "unauthorized"})
            return

        if path in ("/api/empty-list", "/api/empty-list/"):
            if who == "owner":
                self._send(200, {"items": [], "total": 0})
            elif who == "non_owner":
                self._send(403, {"error": "forbidden"})
            else:
                self._send(401, {"error": "unauthorized"})
            return

        if path.startswith("/api/malformed/"):
            record_id = urllib.parse.unquote(path.rsplit("/", 1)[-1])
            if who == "owner":
                self._send(200, {**owner_record, "id": record_id})
            elif who == "non_owner":
                self._send(400, {"error": "invalid id", "id": record_id})
            else:
                self._send(403, {"error": "forbidden"})
            return

        if path.startswith("/api/parser/"):
            record_id = urllib.parse.unquote(path.rsplit("/", 1)[-1])
            if who == "owner":
                self._send(200, {**owner_record, "id": record_id})
            elif who == "non_owner":
                self._send(200, raw='{"error": "truncated", "owner": "owner-a"')
            else:
                self._send(403, {"error": "forbidden"})
            return

        if path == "/graphql":
            if who == "owner":
                self._send(
                    200,
                    {
                        "data": {
                            "record": {
                                "id": "bh-synthetic-owner-id",
                                "owner": "owner-a",
                                "email": "owner@example.test",
                                "phone": "+1555" "0001000",
                            }
                        }
                    },
                )
            elif who == "non_owner":
                self._send(
                    200,
                    {
                        "data": {"public": {"title": "Public info"}},
                        "errors": [
                            {
                                "message": "Forbidden",
                                "path": ["record"],
                                "extensions": {"code": "FORBIDDEN"},
                            }
                        ],
                    },
                )
            else:
                self._send(403, {"error": "forbidden"})
            return

        if path in ("/api/pressure", "/api/pressure/"):
            self._send(503, {"error": "unavailable"})
            return

        self._send(404, {"error": "not found"})

    do_GET = _handle
    do_HEAD = _handle
    do_OPTIONS = _handle
    do_POST = _handle
    do_PUT = _handle
    do_PATCH = _handle
    do_DELETE = _handle


def _make_fetcher(port: int):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def fetch(url, *, method="GET", headers=None, body=None, timeout=12):
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme != "https" or (parsed.hostname or "").lower() != "app.acme.com":
            raise AssertionError(f"unexpected outbound target: {url}")
        local = urllib.parse.urlunsplit(
            ("http", f"127.0.0.1:{port}", parsed.path, parsed.query, "")
        )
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


class LoopbackHarnessTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _FixtureHandler)
        cls.server.requests = []  # type: ignore[attr-defined]
        cls.server.lock = threading.Lock()  # type: ignore[attr-defined]
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.fetcher = staticmethod(_make_fetcher(cls.port))

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)

    def setUp(self) -> None:
        with self.server.lock:  # type: ignore[attr-defined]
            self.server.requests.clear()  # type: ignore[attr-defined]
        self.now = datetime.now(timezone.utc)
        self.program = _program(verified_at=self.now)
        self.grant = _grant(now=self.now)
        self.grant.pop("rate_limits", None)

    def _run(self, tip, *, grant=None, program=None, identities=None):
        harness = DifferentialAuthHarness(
            http_fetcher=self.fetcher, throttle_seconds=0.0
        )
        return harness.run(
            tip,
            program=program if program is not None else self.program,
            grant=grant if grant is not None else self.grant,
            identities=identities if identities is not None else _identities(),
            now=self.now,
        )

    def _assert_tip_evidence_valid(self, report: dict) -> None:
        evidence = report["tip_evidence"]
        self.assertEqual(set(evidence), set(TIP_EVIDENCE_FIELDS))
        normalized, errors = validate_tip_evidence(evidence)
        self.assertEqual(errors, [])
        self.assertEqual(
            normalized["promotion_decision"], report["promotion_decision"]
        )
        self.assertEqual(
            evidence["authorization_basis"], report["authorization_basis"]
        )
        self.assertEqual(evidence["identity_matrix"], report["identity_matrix"])
        self.assertEqual(evidence["state_change"], report["state_change"])
        self.assertEqual(evidence["data_minimization"], report["data_minimization"])
        self.assertEqual(evidence["duplicate_search"], report["duplicate_search"])

    def test_owner_only_record_denies_other_identities_and_reports_note(self) -> None:
        report = self._run(_tip("https://app.acme.com/api/records/{id}"))
        self.assertTrue(report["ok"])
        self.assertEqual(report["promotion_decision"], "note")
        self.assertFalse(report["data_minimization"]["third_party_data_encountered"])
        self.assertFalse(report["data_minimization"]["stopped_at_first_proof"])
        self.assertEqual(report["promotion"]["actor"], "anonymous")
        self.assertEqual(report["state_change"]["kind"], "none")
        self.assertEqual(report["state_change"]["cleanup_result"], "not_required")
        self.assertTrue(report["authorization_basis"]["read_only"])
        self.assertEqual(
            report["authorization_basis"]["program"], "hackerone:acme"
        )
        self.assertEqual(
            report["authorization_basis"]["scope_asset"], APPROVED
        )
        self.assertTrue(
            report["authorization_basis"]["active_grant_reference"].startswith(
                "grant:sha256:"
            )
        )
        self.assertEqual(
            report["authorization_basis"]["test_account_labels"],
            ["owner", "non_owner", "anonymous", "empty_account"],
        )
        self.assertEqual(report["identity_matrix"]["owner"], "owner")
        self.assertEqual(report["identity_matrix"]["non_owner"], "non_owner")
        self.assertEqual(report["identity_matrix"]["anonymous"], "anonymous")
        self.assertEqual(report["identity_matrix"]["empty_account"], "empty_account")
        self.assertEqual(
            report["identity_matrix"]["roles"],
            ["owner", "non-owner", "anonymous", "empty-account"],
        )
        self.assertEqual(report["identity_sessions"]["owner"]["label"], "owner")
        self.assertTrue(
            report["identity_sessions"]["owner"]["session_ref"].startswith("sha256:")
        )
        self.assertEqual(
            report["identity_sessions"]["owner"]["headers_injected"],
            ["Authorization"],
        )
        self.assertEqual(
            report["identity_sessions"]["non_owner"]["cookies_injected"],
            ["session"],
        )
        self.assertEqual(
            report["identity_sessions"]["non_owner"]["baseline_error_class"],
            "authorization",
        )
        self.assertFalse(report["identity_sessions"]["anonymous"]["has_credentials"])
        self.assertEqual(
            report["duplicate_search"],
            {
                "status": "placeholder",
                "queries": [],
                "sources": [],
                "results": "not_run",
            },
        )
        for key in (
            "program_key",
            "authorization_basis",
            "identity_matrix",
            "semantic_diff",
            "public_or_shared_explanation_ruled_out",
            "state_change",
            "data_minimization",
            "duplicate_search",
            "promotion_decision",
            "tip_evidence",
        ):
            self.assertIn(key, report)
        self.assertEqual(
            report["public_shared_explanation"]["ruled_out"], True
        )
        self.assertTrue(
            report["public_or_shared_explanation_ruled_out"].startswith(
                "ruled_out=true"
            )
        )
        dumped = json.dumps(report)
        for secret in (
            OWNER_TOKEN,
            NON_OWNER_SESSION,
            EMPTY_TOKEN,
            BODY_SECRET,
            "owner@example.test",
            "+1555" "0001000",
        ):
            self.assertNotIn(secret, dumped)
        self.assertNotIn('"body"', dumped)
        self.assertEqual(set(report["baselines"]), set(ROLE_NAMES))
        self._assert_tip_evidence_valid(report)

    def test_leak_stops_at_first_proof_and_redacts_raw_values(self) -> None:
        tip = _tip("https://app.acme.com/api/leak/{id}")
        report = self._run(tip)
        self.assertEqual(report["promotion_decision"], "reportable")
        self.assertEqual(report["promotion"]["reason"], "owner_marker_received")
        self.assertEqual(report["promotion"]["actor"], "non_owner")
        self.assertEqual(report["promotion"]["variant"], "baseline")
        self.assertTrue(report["data_minimization"]["third_party_data_encountered"])
        self.assertTrue(report["data_minimization"]["stopped_at_first_proof"])
        self.assertEqual(
            report["data_minimization"]["stop_reason"],
            "first_proof:baseline:non_owner:reportable",
        )
        self.assertFalse(report["data_minimization"]["raw_bodies_stored"])
        self.assertFalse(report["data_minimization"]["raw_headers_stored"])
        self.assertFalse(report["data_minimization"]["raw_cookies_stored"])
        self.assertEqual(len(report["requests"]), 3)
        self.assertEqual(
            [item["role"] for item in report["requests"]],
            ["owner", "anonymous", "non_owner"],
        )
        self.assertEqual(len(self.server.requests), 3)  # type: ignore[attr-defined]
        self.assertEqual(report["semantic_diff"]["owner_marker_result"], "owner_marker_received")
        self.assertEqual(report["semantic_diff"]["actor"], "non_owner")
        self.assertEqual(report["semantic_diff"]["record_count_delta"], 0)
        self.assertEqual(report["semantic_diff"]["error_class"], "none")
        self.assertTrue(report["public_shared_explanation"]["ruled_out"])
        self.assertEqual(report["public_shared_explanation"]["disqualifying"], [])
        dumped = json.dumps(report)
        for secret in (
            OWNER_TOKEN,
            NON_OWNER_SESSION,
            EMPTY_TOKEN,
            BODY_SECRET,
            "owner@example.test",
            "+1555" "0001000",
        ):
            self.assertNotIn(secret, dumped)
        self._assert_tip_evidence_valid(report)

    def test_public_response_is_killed_false_positive(self) -> None:
        tip = _tip(
            "https://app.acme.com/api/public/{id}",
            anonymous_allowed=True,
            options={
                "timeout": 5.0,
                "max_variants": 1,
                "max_requests": 8,
                "throttle": 0.0,
            },
        )
        report = self._run(tip)
        self.assertEqual(report["promotion_decision"], "killed_false_positive")
        self.assertFalse(report["public_shared_explanation"]["ruled_out"])
        disqualifying = set(report["public_shared_explanation"]["disqualifying"])
        self.assertTrue(
            {"public_records", "public_or_anonymous_allowed"} & disqualifying,
            disqualifying,
        )
        self.assertFalse(report["data_minimization"]["third_party_data_encountered"])
        self.assertEqual(report["state_change"]["kind"], "none")
        self._assert_tip_evidence_valid(report)

    def test_shared_response_is_downgraded(self) -> None:
        report = self._run(_tip("https://app.acme.com/api/shared/{id}"))
        self.assertEqual(report["promotion_decision"], "downgraded")
        self.assertIn("shared", report["public_shared_explanation"]["disqualifying"])
        self.assertFalse(report["public_shared_explanation"]["ruled_out"])
        self.assertTrue(report["data_minimization"]["stopped_at_first_proof"])
        self.assertTrue(report["data_minimization"]["third_party_data_encountered"])
        self.assertEqual(len(self.server.requests), 3)  # type: ignore[attr-defined]
        self.assertIn("is_shared", report["semantic_diff"]["fields_gained"])
        self._assert_tip_evidence_valid(report)

    def test_empty_account_receives_records_it_cannot_own(self) -> None:
        tip = _tip(
            "https://app.acme.com/api/items",
            schema_hints={"filters": ["owner"]},
            options={
                "timeout": 5.0,
                "max_variants": 1,
                "max_requests": 12,
                "throttle": 0.0,
            },
        )
        report = self._run(tip)
        self.assertEqual(report["promotion_decision"], "reportable")
        self.assertEqual(
            report["promotion"]["reason"],
            "empty_account_received_records_it_cannot_own",
        )
        self.assertEqual(report["promotion"]["actor"], "empty_account")
        self.assertTrue(report["data_minimization"]["third_party_data_encountered"])
        self.assertTrue(report["data_minimization"]["stopped_at_first_proof"])
        self.assertEqual(len(report["requests"]), 4)
        self.assertEqual(
            [item["role"] for item in report["requests"]],
            ["owner", "anonymous", "non_owner", "empty_account"],
        )
        self.assertEqual(report["semantic_diff"]["record_count_delta"], 0)
        self.assertEqual(
            report["semantic_diff"]["owner_marker_result"],
            "owner_marker_received",
        )
        self.assertIn(
            "empty_account", report["authorization_basis"]["test_account_labels"]
        )
        # Variants were generated but not executed after the proof.
        self.assertTrue(report["variants_generated"])
        self.assertTrue(
            all(item["variant"] == "baseline" for item in report["requests"])
        )
        self._assert_tip_evidence_valid(report)

    def test_empty_owner_list_does_not_promote(self) -> None:
        report = self._run(_tip("https://app.acme.com/api/empty-list"))
        self.assertEqual(report["promotion_decision"], "note")
        self.assertEqual(
            report["baselines"]["owner"]["summary"]["record_count"], 0
        )
        self.assertIn(
            "empty_list", report["baselines"]["owner"]["summary"]["semantics"]
        )
        self.assertFalse(report["data_minimization"]["third_party_data_encountered"])
        self._assert_tip_evidence_valid(report)

    def test_malformed_filter_reflection_is_not_promoted(self) -> None:
        report = self._run(_tip("https://app.acme.com/api/malformed/{id}"))
        self.assertEqual(report["promotion_decision"], "note")
        self.assertEqual(
            report["identity_sessions"]["non_owner"]["baseline_error_class"],
            "validation",
        )
        dumped = json.dumps(report)
        self.assertNotIn("invalid id", dumped)
        self.assertNotIn("owner@example.test", dumped)
        self.assertFalse(report["data_minimization"]["third_party_data_encountered"])
        self._assert_tip_evidence_valid(report)

    def test_parser_error_response_is_not_promoted(self) -> None:
        report = self._run(_tip("https://app.acme.com/api/parser/{id}"))
        self.assertEqual(report["promotion_decision"], "note")
        self.assertEqual(
            report["identity_sessions"]["non_owner"]["baseline_error_class"],
            "parser",
        )
        self.assertIn(
            "malformed_json",
            report["identity_sessions"]["non_owner"]["baseline_semantics"],
        )
        self.assertFalse(report["data_minimization"]["third_party_data_encountered"])
        self._assert_tip_evidence_valid(report)

    def test_graphql_partial_error_is_killed_and_mutation_flags_recorded(self) -> None:
        grant = _grant(now=self.now, methods=["GET", "POST"])
        grant.pop("rate_limits", None)
        tip = _tip(
            APPROVED + "/graphql",
            method="POST",
            read_only=False,
            cleanup_action="delete synthetic test query audit entry",
        )
        report = self._run(tip, grant=grant)
        self.assertEqual(report["promotion_decision"], "killed_false_positive")
        self.assertIn(
            "graphql_partial_public_fields",
            report["public_shared_explanation"]["disqualifying"],
        )
        self.assertEqual(report["state_change"]["kind"], "mutation")
        self.assertEqual(report["state_change"]["mutating_method"], "POST")
        self.assertEqual(report["state_change"]["cleanup_result"], "planned")
        self.assertEqual(
            report["state_change"]["cleanup_action"],
            "delete synthetic test query audit entry",
        )
        self.assertFalse(report["authorization_basis"]["read_only"])
        self.assertEqual(report["baselines"]["owner"]["summary"]["kind"], "graphql")
        self.assertIn(
            "sensitive_fields",
            report["baselines"]["owner"]["summary"],
        )
        self.assertIn(
            "email", report["baselines"]["owner"]["summary"]["sensitive_fields"]
        )
        self.assertGreaterEqual(len(self.server.requests), 4)  # type: ignore[attr-defined]
        dumped = json.dumps(report)
        self.assertNotIn("owner@example.test", dumped)
        self.assertNotIn("Forbidden", dumped)
        self._assert_tip_evidence_valid(report)

    def test_sustained_5xx_pressure_aborts_bounded(self) -> None:
        tip = _tip("https://app.acme.com/api/pressure")
        report = self._run(tip)
        self.assertFalse(report["ok"])
        self.assertTrue(report["aborted"])
        self.assertEqual(
            report["abort_reason"], "sustained_rate_limit_or_5xx_pressure"
        )
        self.assertEqual(len(report["requests"]), 3)
        self.assertEqual(len(self.server.requests), 3)  # type: ignore[attr-defined]
        self.assertEqual(report["promotion_decision"], "note")
        self._assert_tip_evidence_valid(report)

    def test_header_cookie_and_provided_duplicate_search_are_redacted(self) -> None:
        tip = _tip(
            "https://app.acme.com/api/leak/{id}",
            headers={"X-Team-Header": "TIP-HEADER-SECRET-111"},
            duplicate_search={
                "status": "completed",
                "queries": ["site:app.acme.com idor"],
                "sources": ["public report archive"],
                "results": "no matching report found",
                "raw_note": "Authorization: Bearer LEAKED-DUP-SECRET-222",
            },
        )
        report = self._run(tip)
        self.assertEqual(report["duplicate_search"]["status"], "completed")
        self.assertEqual(
            report["duplicate_search"]["results"], "no matching report found"
        )
        dumped = json.dumps(report)
        for secret in (
            "TIP-HEADER-SECRET-111",
            "LEAKED-DUP-SECRET-222",
            OWNER_TOKEN,
            NON_OWNER_SESSION,
            EMPTY_TOKEN,
            BODY_SECRET,
        ):
            self.assertNotIn(secret, dumped)
        self.assertNotIn("TIP-HEADER-SECRET-111", json.dumps(report["requests"]))
        self._assert_tip_evidence_valid(report)

    def test_run_differential_auth_convenience_entrypoint(self) -> None:
        report = run_differential_auth(
            _tip("https://app.acme.com/api/records/{id}"),
            program=self.program,
            grant=self.grant,
            identities=_identities(),
            now=self.now,
            http_fetcher=self.fetcher,
            throttle_seconds=0.0,
        )
        self.assertEqual(report["promotion_decision"], "note")
        self.assertEqual(report["method"], "GET")


class TipParsingAndVariantTests(unittest.TestCase):
    def test_parse_tip_aliases_and_defaults(self) -> None:
        raw = {
            "endpoint": "https://app.acme.com/api/records/{record_id}",
            "owner_account": "label-owner",
            "non_owner_account": "label-other",
            "empty_account_label": "label-empty",
            "id_field": "record_id",
            "timeout_seconds": 3,
            "scope_asset": APPROVED,
            "grant_reference": "grant-ref-1",
        }
        tip = parse_tip(raw)
        self.assertEqual(tip["owner_label"], "label-owner")
        self.assertEqual(tip["non_owner_label"], "label-other")
        self.assertEqual(tip["empty_label"], "label-empty")
        self.assertEqual(tip["id_fields"], ("record_id",))
        self.assertEqual(tip["options"]["timeout"], 3.0)
        self.assertEqual(tip["object_id"], "bh-synthetic-owner-id")
        self.assertEqual(tip["alternate_id"], "bh-synthetic-alternate-id")
        self.assertEqual(parse_differential_tip, parse_tip)

        dataclass_tip = DifferentialAuthTip(
            endpoint="https://app.acme.com/api/records/:id",
            owner_label="label-owner",
            non_owner_label="label-other",
            empty_label="label-empty",
            options=DifferentialAuthOptions(timeout=2.5, max_variants=2),
        )
        parsed = parse_tip(dataclass_tip)
        self.assertEqual(parsed["owner_label"], "label-owner")
        self.assertEqual(parsed["options"]["timeout"], 2.5)
        self.assertEqual(parsed["options"]["max_variants"], 2)

    def test_parse_tip_rejects_unsafe_or_malformed_values(self) -> None:
        base = {
            "endpoint": "https://app.acme.com/api/records/{id}",
        }
        for bad in (
            {**base, "unknown": True},
            {**base, "endpoint": "http://app.acme.com/api/records/{id}"},
            {**base, "endpoint": "https://app.acme.com:8443/api/records/{id}"},
            {**base, "endpoint": "https://" "user" ":pass@" "app.acme.com/api/records/{id}"},
            {**base, "endpoint": "https://app.acme.com/api/records/{id}#frag"},
            {**base, "endpoint": "https://app.acme.com/api/records/12345"},
            {
                **base,
                "endpoint": "https://app.acme.com/api/records/"
                "123e4567-e89b-12d3-a456-426614174000",
            },
            {**base, "method": "TRACE"},
            {**base, "owner_label": "same", "non_owner_label": "same"},
            {**base, "anonymous_allowed": "yes"},
            {**base, "read_only": 1},
            {**base, "id_fields": ["bad field"]},
            {**base, "options": {"timeout": 0.01}},
            {**base, "options": {"timeout": 999}},
            {**base, "options": {"max_variants": 0}},
            {**base, "options": {"max_variants": 13}},
            {**base, "options": {"max_requests": 0}},
            {**base, "options": {"max_requests": 97}},
            {**base, "options": {"throttle": 9.0}},
            {**base, "options": {"unknown": 1}},
            {**base, "object_id": "not safe!"},
            {**base, "alternate_id": "bh-synthetic-owner-id"},
            {**base, "query_params": {"bad key": "x"}},
            {**base, "schema_hints": {"nested_id_path": ["bad path"]}},
            {**base, "schema_hints": {"placeholders": {"bad name": "x"}}},
        ):
            with self.assertRaises(DifferentialAuthError, msg=str(bad)):
                parse_tip(bad)

    def test_build_baseline_request_and_colon_placeholder(self) -> None:
        spec = build_baseline_request(
            "https://app.acme.com/api/records/:id",
            method="GET",
            id_value="bh-synthetic-owner-id",
            alternate_id="bh-synthetic-alternate-id",
            owner_label="label-owner",
            id_fields=["id"],
        )
        self.assertEqual(spec["method"], "GET")
        self.assertEqual(spec["origin"], APPROVED)
        self.assertEqual(spec["path"], "/api/records/bh-synthetic-owner-id")
        self.assertEqual(spec["query"], [])
        self.assertIsNone(spec["body"])

        with_query = build_baseline_request(
            "https://app.acme.com/api/items?id={id}&owner={owner}&page=1",
            query_params={"limit": "10"},
            schema_hints={"filters": ["owner"]},
        )
        query = dict(with_query["query"])
        self.assertEqual(query["id"], "bh-synthetic-owner-id")
        self.assertEqual(query["owner"], "owner")
        self.assertEqual(query["limit"], "10")
        self.assertEqual(query["page"], "1")

        with_body = build_baseline_request(
            "https://app.acme.com/api/records",
            method="POST",
            body_template={"id": "{id}", "owner": "{owner}", "nested": {"x": 1}},
        )
        self.assertEqual(
            with_body["body"],
            {"id": "bh-synthetic-owner-id", "owner": "owner", "nested": {"x": 1}},
        )

        with self.assertRaises(ToolSafetyError):
            build_baseline_request(
                "https://app.acme.com/api/records/{missing}",
                id_fields=["id"],
            )
        with self.assertRaises(DifferentialAuthError):
            build_baseline_request(
                "https://app.acme.com/api/records/{id}",
                id_value="not safe",
            )

    def test_generate_variants_order_determinism_and_bounds(self) -> None:
        endpoint = "https://app.acme.com/api/records/{id}"
        first = generate_variants(endpoint)
        second = generate_variants(endpoint)
        self.assertEqual([v["name"] for v in first], [v["name"] for v in second])
        self.assertEqual(first, second)
        self.assertEqual(
            [v["name"] for v in first],
            [
                "id_swap",
                "missing_id",
                "empty_filter",
                "malformed_id",
                "duplicate_parameter",
                "array_like",
            ],
        )
        by_name = {v["name"]: v for v in first}
        self.assertEqual(
            by_name["id_swap"]["path"], "/api/records/bh-synthetic-alternate-id"
        )
        self.assertNotIn("bh-synthetic-owner-id", by_name["missing_id"]["path"])
        self.assertEqual(by_name["malformed_id"]["path"], "/api/records/not-an-id")
        dup_pairs = by_name["duplicate_parameter"]["query"]
        id_pairs = [value for key, value in dup_pairs if key == "id"]
        self.assertEqual(
            id_pairs, ["bh-synthetic-owner-id", "bh-synthetic-alternate-id"]
        )
        array_query = dict(by_name["array_like"]["query"])
        self.assertIn("id[]", array_query)
        self.assertEqual(by_name["empty_filter"]["query"][-1][0], "filter")

        bounded = generate_variants(endpoint, max_variants=3)
        self.assertEqual(
            [v["name"] for v in bounded],
            ["id_swap", "missing_id", "empty_filter"],
        )
        with self.assertRaises(DifferentialAuthError):
            generate_variants(endpoint, max_variants=0)
        with self.assertRaises(DifferentialAuthError):
            generate_variants(endpoint, max_variants=13)

        body_variants = generate_variants(
            "https://app.acme.com/api/records/{id}",
            method="POST",
            body_template={"id": "{id}", "owner": "{owner}"},
            schema_hints={"filters": ["owner"], "nested_id_path": ["filter", "id"]},
        )
        names = [v["name"] for v in body_variants]
        self.assertIn("nested_json_id", names)
        self.assertIn("path_vs_body_id", names)
        body_by_name = {v["name"]: v for v in body_variants}
        self.assertEqual(
            body_by_name["nested_json_id"]["body"]["filter"]["id"],
            "bh-synthetic-owner-id",
        )
        self.assertEqual(
            body_by_name["path_vs_body_id"]["path"],
            "/api/records/bh-synthetic-alternate-id",
        )
        self.assertEqual(
            body_by_name["path_vs_body_id"]["body"]["id"],
            "bh-synthetic-owner-id",
        )
        self.assertEqual(
            body_by_name["array_like"]["body"]["id"],
            ["bh-synthetic-owner-id", "bh-synthetic-alternate-id"],
        )

        query_variants = generate_variants(
            "https://app.acme.com/api/items?id={id}&owner={owner}",
            schema_hints={"filters": ["owner"]},
        )
        q_by_name = {v["name"]: v for v in query_variants}
        swapped = dict(q_by_name["id_swap"]["query"])
        self.assertEqual(swapped["id"], "bh-synthetic-alternate-id")
        self.assertEqual(dict(q_by_name["empty_filter"]["query"])["owner"], "")


class ComparisonAndPromotionTests(unittest.TestCase):
    def _summary(self, body: str, *, status: int = 200, **kwargs):
        return classify_response(
            status,
            {"Content-Type": "application/json"},
            body,
            url="https://app.acme.com/api/records/1",
            **kwargs,
        )

    def test_status_only_difference_never_promotes(self) -> None:
        owner = self._summary(
            json.dumps({"id": "bh-1", "owner": "owner-a", "email": "a@b.test"}),
            owner_markers=["owner-a"],
        )
        actor = dict(owner)
        actor["status"] = 403
        comparison = compare_semantics(owner, actor, actor_label="non_owner")
        self.assertTrue(comparison["semantic_equal"])
        self.assertTrue(comparison["status_only_difference"])
        self.assertEqual(comparison["fields_gained"], [])
        self.assertEqual(comparison["fields_lost"], [])
        self.assertEqual(comparison["status"], {"owner": 200, "actor": 403, "changed": True})
        decision = promote_finding(
            {
                "candidate": False,
                "strength": "none",
                "reason": "actor_denied_or_error",
                "data_overlap": False,
            },
            {"explanations": []},
        )
        self.assertEqual(decision["decision"], "note")

    def test_semantic_diff_fields_counts_pagination_and_markers(self) -> None:
        owner = self._summary(
            json.dumps(
                {
                    "items": [{"id": "1", "owner": "owner-a"}],
                    "total": 1,
                }
            ),
            owner_markers=["owner-a"],
            expected_total=1,
        )
        actor = self._summary(
            json.dumps(
                {
                    "items": [
                        {"id": "2", "owner": "owner-b", "email": "b@b.test"},
                        {"id": "3", "owner": "owner-b", "email": "c@b.test"},
                    ],
                    "total": 3,
                }
            ),
            other_owner_markers=["owner-b"],
        )
        comparison = compare_semantics(owner, actor, actor_label="empty_account")
        self.assertEqual(comparison["fields_gained"], ["items[].email"])
        self.assertEqual(comparison["fields_lost"], [])
        self.assertEqual(comparison["record_count"], {"owner": 1, "actor": 2, "delta": 1})
        self.assertEqual(comparison["pagination"]["total_delta"], 2)
        self.assertEqual(
            comparison["owner_marker"]["owner_marker_result"],
            "other_owner_marker_received",
        )
        self.assertEqual(comparison["error_class"], {"owner": None, "actor": None})
        self.assertIn("email", comparison["sensitive_fields_gained"])
        self.assertFalse(comparison["status_only_difference"])

    def test_promote_finding_decisions(self) -> None:
        strong = {
            "candidate": True,
            "strength": "strong",
            "reason": "owner_marker_received",
            "data_overlap": True,
        }
        weak = {
            "candidate": True,
            "strength": "weak",
            "reason": "owner_only_fields_received",
            "data_overlap": True,
        }
        none = {
            "candidate": False,
            "strength": "none",
            "reason": "no_owner_only_fields_received",
            "data_overlap": True,
        }
        self.assertEqual(promote_finding(strong, {"explanations": []})["decision"], "reportable")
        self.assertEqual(promote_finding(weak, {"explanations": []})["decision"], "half-finding")
        self.assertEqual(promote_finding(none, {"explanations": []})["decision"], "note")
        for hard in (
            "expected_public",
            "public_records",
            "public_or_anonymous_allowed",
            "sample_records",
            "graphql_partial_public_fields",
        ):
            result = promote_finding(strong, {"explanations": [hard]})
            self.assertEqual(result["decision"], "killed_false_positive")
            self.assertEqual(result["reason"], f"explained_by:{hard}")
        for downgrade in ("shared", "guest", "capability_link"):
            result = promote_finding(strong, {"explanations": [downgrade]})
            self.assertEqual(result["decision"], "downgraded")
            self.assertEqual(result["reason"], f"explained_by:{downgrade}")
            self.assertEqual(
                promote_finding(none, {"explanations": [downgrade]})["decision"],
                "downgraded",
            )
        self.assertEqual(
            promote_finding(none, {"explanations": ["expected_public"]})["decision"],
            "killed_false_positive",
        )


class SafetyAndAuthorizationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.now = datetime.now(timezone.utc)
        self.program = _program(verified_at=self.now)
        self.grant = _grant(now=self.now)
        self.grant.pop("rate_limits", None)
        self.calls: list[dict] = []

        def fetcher(url, *, method="GET", headers=None, body=None, timeout=12):
            self.calls.append({"url": url, "method": method})
            return 403, {"Content-Type": "application/json"}, '{"error":"forbidden"}'

        self.harness = DifferentialAuthHarness(
            http_fetcher=fetcher, throttle_seconds=0.0
        )

    def _run(self, tip, *, program=_UNSET, grant=_UNSET, identities=_UNSET):
        return self.harness.run(
            tip,
            program=self.program if program is _UNSET else program,
            grant=self.grant if grant is _UNSET else grant,
            identities=_identities() if identities is _UNSET else identities,
            now=self.now,
        )

    def _assert_blocked(
        self,
        tip,
        *,
        program=_UNSET,
        grant=_UNSET,
        identities=_UNSET,
        exc=ToolSafetyError,
    ):
        self.calls.clear()
        with self.assertRaises(exc):
            self._run(
                tip,
                program=program,
                grant=grant,
                identities=identities,
            )
        self.assertEqual(self.calls, [], "no network fetch may happen before validation")

    def test_program_and_grant_fail_closed_before_fetch(self) -> None:
        good_tip = _tip("https://app.acme.com/api/records/{id}")
        self._assert_blocked(good_tip, program=None)
        self._assert_blocked(good_tip, grant=None)
        self._assert_blocked(good_tip, identities=None)
        self._assert_blocked(good_tip, program=_program(cash_paying=False))
        self._assert_blocked(good_tip, program=_program(submission_state="closed"))
        self._assert_blocked(good_tip, program=_program(allow_active_testing=False))
        self._assert_blocked(good_tip, program=_program(policy_evidence=""))
        self._assert_blocked(
            good_tip,
            program=_program(verified_at=utc_now() - timedelta(hours=48)),
        )
        expired = _grant(
            now=self.now - timedelta(hours=5),
            expires_delta=timedelta(hours=2),
        )
        expired.pop("rate_limits", None)
        self._assert_blocked(good_tip, grant=expired)
        wrong_program = _grant(now=self.now)
        wrong_program["program_key"] = "hackerone:other"
        self._assert_blocked(good_tip, grant=wrong_program)
        wrong_scope = _grant(now=self.now, in_scope=["other.example"])
        self._assert_blocked(good_tip, grant=wrong_scope)
        non_eligible = _grant(now=self.now, bounty_eligible=False)
        self._assert_blocked(good_tip, grant=non_eligible)
        no_owner = _grant(now=self.now)
        no_owner["owner_approved"] = False
        self._assert_blocked(good_tip, grant=no_owner)
        self._assert_blocked(
            _tip("https://app.acme.com/api/admin/records/{id}")
        )
        self._assert_blocked(
            _tip("https://app.acme.com/api/records/{id}", program_key="other")
        )
        self._assert_blocked(
            _tip("https://app.acme.com/api/records/{id}", scope_hash="wrong-hash")
        )
        self._assert_blocked(
            _tip(
                "https://app.acme.com/api/records/{id}",
                scope_asset="https://other.acme.com",
            )
        )

    def test_scope_asset_and_tip_identity_validation(self) -> None:
        good_tip = _tip(
            "https://app.acme.com/api/records/{id}",
            program_key="hackerone:acme",
            scope_hash="hash-acme",
            scope_asset=APPROVED,
        )
        # Valid matching references still execute.
        report = self._run(good_tip)
        self.assertTrue(report["ok"])
        self.assertTrue(self.calls)
        self.calls.clear()
        # Non-bounty asset in the program is rejected.
        non_bounty_program = _program(
            assets=(_asset(host="app.acme.com", bounty_eligible=False),)
        )
        self._assert_blocked(good_tip, program=non_bounty_program)
        # Missing identities/roles and credentialled anonymous sessions are rejected.
        self._assert_blocked(good_tip, identities={"owner": {"headers": {"Authorization": OWNER_TOKEN}}})
        bad_identities = _identities()
        bad_identities["anonymous"] = {"headers": {"Authorization": "Bearer anon"}}
        self._assert_blocked(good_tip, identities=bad_identities)
        bad_labels = _identities()
        bad_labels["owner"]["label"] = "someone_else"
        self._assert_blocked(good_tip, identities=bad_labels)
        bad_header = _identities()
        bad_header["owner"]["headers"]["Host"] = "evil.example"
        self._assert_blocked(good_tip, identities=bad_header)
        bad_cookie = _identities()
        bad_cookie["non_owner"]["cookies"]["session"] = "bad;value"
        self._assert_blocked(good_tip, identities=bad_cookie)

    def test_mutating_method_safety_and_real_identifier_rejection(self) -> None:
        post_tip = _tip(
            "https://app.acme.com/api/records/{id}",
            method="POST",
            body_template={"id": "{id}"},
        )
        self._assert_blocked(post_tip)
        self._assert_blocked({**post_tip, "read_only": False})
        self._assert_blocked(
            {**post_tip, "read_only": False, "cleanup_action": "none"}
        )
        self._assert_blocked(
            {
                **post_tip,
                "read_only": False,
                "cleanup_action": "delete synthetic record",
            },
            grant=_grant(now=self.now, methods=["GET"]),
        )
        self._assert_blocked(
            _tip("https://app.acme.com/api/records/{id}", object_id="12345"),
            exc=DifferentialAuthError,
        )
        self._assert_blocked(
            _tip(
                "https://app.acme.com/api/records/{id}",
                alternate_id="123e4567-e89b-12d3-a456-426614174000",
            ),
            exc=DifferentialAuthError,
        )
        allowed_grant = _grant(now=self.now, methods=["GET", "POST", "DELETE"])
        allowed_grant.pop("rate_limits", None)
        report = self._run(
            {
                **post_tip,
                "read_only": False,
                "cleanup_action": "delete synthetic record",
            },
            grant=allowed_grant,
        )
        self.assertTrue(report["ok"])
        self.assertEqual(report["state_change"]["kind"], "mutation")

    def test_harness_requires_proxy_or_injected_fetcher(self) -> None:
        with self.assertRaises(ToolSafetyError):
            DifferentialAuthHarness()
        with self.assertRaises(ToolSafetyError):
            DifferentialAuthHarness(
                proxy_url="http://example.com:8080",
                safe_harbor_headers={"X-HackerOne-Research": "acme"},
            )
        with self.assertRaises(ToolSafetyError):
            DifferentialAuthHarness(
                proxy_url="http://127.0.0.1:8080",
                safe_harbor_headers={},
            )
        harness = DifferentialAuthHarness(
            proxy_url="http://127.0.0.1:8080",
            safe_harbor_headers={"X-HackerOne-Research": "acme"},
        )
        self.assertTrue(callable(harness.http_fetcher))

    def test_off_scope_scope_asset_mismatch_and_bad_tip_fail_closed(self) -> None:
        # Program assets exclude /admin/ and grant also excludes /api/admin/.
        excluded_program = _program(
            assets=(
                _asset(
                    host="app.acme.com",
                    paths=("/",),
                    excluded_paths=("/api/admin/",),
                ),
            )
        )
        self._assert_blocked(
            _tip("https://app.acme.com/api/admin/records/{id}"),
            program=excluded_program,
        )
        self._assert_blocked(
            _tip("https://app.acme.com/api/records/{id}", method="GET", read_only="yes")
        )


if __name__ == "__main__":
    unittest.main()
