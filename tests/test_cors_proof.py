"""Offline fixture tests for the CORS actual-response proof engine."""

from __future__ import annotations

import json
import sys
import unittest
from datetime import timedelta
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
from bounty_hunter.discovery.cors_proof import (  # noqa: E402
    CorsProofScanner,
    EVIL_ORIGIN,
    detect_sensitive_fields,
    evaluate_cors_proof,
)
from bounty_hunter.discovery.exposure_scanner import ExposureScanner  # noqa: E402
from bounty_hunter.tools.sdk.base import ToolSafetyError  # noqa: E402

APPROVED = "https://app.acme.com"


def _program() -> ProgramDetail:
    now = utc_now()
    asset = ScopeAsset(
        platform="hackerone",
        program_handle="acme",
        asset_type="http",
        identifier=APPROVED,
        origin=APPROVED,
        bounty_eligible=True,
        first_seen_at=now,
        last_seen_at=now,
    )
    summary = ProgramSummary(
        platform="hackerone",
        handle="acme",
        name="Acme",
        program_url="https://hackerone.com/acme",
        policy_url="https://hackerone.com/acme",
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
        policy_text="cash bounty policy",
        policy_evidence="Cash bounties awarded for valid bugs",
        cash_paying=True,
        cash_bounty_verified=True,
        allow_active_testing=True,
        assets=(asset,),
        verified_at=now,
        scope_hash="hash-acme",
    )


def _fetcher(routes):
    """routes: (method, origin) -> (status, headers, body), fallback key (method, None)."""
    calls = []

    def fetch(url, *, method="GET", headers=None, body=None, timeout=12):
        lower = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
        origin = lower.get("origin")
        calls.append({"url": url, "method": method.upper(), "origin": origin, "headers": lower})
        for key in ((method.upper(), origin), (method.upper(), lower.get("origin")), ("*", None)):
            if key in routes:
                return routes[key]
        return routes.get(("*", None), (200, {}, "{}"))

    return fetch, calls


class CorsProofUnitTests(unittest.TestCase):
    def test_credentialed_actual_response_is_candidate_and_preflight_separated(self):
        fetch, _calls = _fetcher(
            {
                ("OPTIONS", EVIL_ORIGIN): (
                    204,
                    {
                        "Access-Control-Allow-Origin": EVIL_ORIGIN,
                        "Access-Control-Allow-Credentials": "true",
                    },
                    "",
                ),
                ("GET", EVIL_ORIGIN): (
                    200,
                    {
                        "Access-Control-Allow-Origin": EVIL_ORIGIN,
                        "Access-Control-Allow-Credentials": "true",
                        "Cache-Control": "no-store",
                    },
                    '{"access_token":"RAW_SECRET_TOKEN","email":"a@b.test"}',
                ),
                ("GET", APPROVED): (200, {"Access-Control-Allow-Origin": APPROVED}, "{}"),
                ("GET", None): (200, {}, "{}"),
            }
        )
        scanner = CorsProofScanner(http_fetcher=fetch)
        report = scanner.check("https://app.acme.com/api/me", approved_origins=[APPROVED])
        self.assertEqual(report["verdict"], "candidate")
        self.assertTrue(report["promoted"])
        self.assertEqual(report["kind"], "cors-credentials")
        self.assertEqual(report["severity"], "high")
        self.assertEqual(report["reason"], "unapproved_origin_credentialed_read_with_sensitive_fields")
        proof = report["proof"]
        self.assertEqual(proof["preflight"]["method"], "OPTIONS")
        self.assertEqual(proof["actual"]["method"], "GET")
        self.assertTrue(proof["preflight"]["credentialed_read"])
        self.assertTrue(proof["actual"]["credentialed_read"])
        self.assertEqual(proof["sensitive_fields"], ["access_token", "email"])
        self.assertEqual(proof["approved"]["origin"], APPROVED)
        self.assertEqual(proof["no_origin"]["label"], "no_origin")
        self.assertIsNone(proof["no_origin"]["origin"])
        serialized = json.dumps(report)
        self.assertNotIn("RAW_SECRET_TOKEN", serialized)
        self.assertNotIn("a@b.test", serialized)
        self.assertNotIn('"body":', json.dumps(proof["actual"]))

    def test_preflight_allowed_but_actual_denies_is_downgraded(self):
        report = evaluate_cors_proof(
            "https://app.acme.com/api",
            probes={
                "preflight": (
                    204,
                    {"Access-Control-Allow-Origin": EVIL_ORIGIN, "Access-Control-Allow-Credentials": "true"},
                    "",
                ),
                "actual": (200, {"Access-Control-Allow-Origin": APPROVED}, '{"id":1}'),
                "approved": (200, {"Access-Control-Allow-Origin": APPROVED}, '{"id":1}'),
                "no_origin": (200, {}, '{"id":1}'),
            },
            approved_origins=[APPROVED],
        )
        self.assertEqual(report["verdict"], "downgraded")
        self.assertFalse(report["promoted"])
        self.assertEqual(report["reason"], "preflight_allows_actual_denies")
        self.assertTrue(report["proof"]["preflight"]["echo_reflection"])
        self.assertFalse(report["proof"]["actual"]["credentialed_read"])

    def test_wildcard_public_and_reflected_without_credentials_are_notes(self):
        wildcard = evaluate_cors_proof(
            "https://api.acme.com/",
            actual=(200, {"Access-Control-Allow-Origin": "*", "Vary": "Accept-Encoding"}, '{"ok":true}'),
            approved_origins=[APPROVED],
        )
        self.assertEqual(wildcard["verdict"], "note")
        self.assertFalse(wildcard["promoted"])
        self.assertEqual(wildcard["kind"], "cors-wildcard")
        self.assertEqual(wildcard["reason"], "wildcard_public_api")

        reflected = evaluate_cors_proof(
            "https://api.acme.com/",
            actual=(200, {"Access-Control-Allow-Origin": EVIL_ORIGIN}, '{"ok":true}'),
            approved_origins=[APPROVED],
        )
        self.assertEqual(reflected["verdict"], "note")
        self.assertEqual(reflected["kind"], "cors-reflection")
        self.assertFalse(reflected["promoted"])

        wildcard_creds = evaluate_cors_proof(
            "https://api.acme.com/",
            actual=(
                200,
                {"Access-Control-Allow-Origin": "*", "Access-Control-Allow-Credentials": "true"},
                '{"ok":true}',
            ),
            approved_origins=[APPROVED],
        )
        self.assertEqual(wildcard_creds["verdict"], "downgraded")
        self.assertEqual(wildcard_creds["reason"], "wildcard_with_credentials_ignored_by_browser")

    def test_static_approved_origin_and_dead_host_are_killed_false_positive(self):
        static = evaluate_cors_proof(
            "https://app.acme.com/",
            actual=(200, {"Access-Control-Allow-Origin": APPROVED}, "{}"),
            approved_origins=[APPROVED],
        )
        self.assertEqual(static["verdict"], "killed_false_positive")
        self.assertEqual(static["reason"], "static_approved_origin")
        dead = evaluate_cors_proof(
            "https://app.acme.com/",
            actual=(0, {}, ""),
            preflight=(0, {}, ""),
        )
        self.assertEqual(dead["verdict"], "killed_false_positive")
        self.assertEqual(dead["reason"], "no_actual_response")

    def test_cacheable_sensitive_response_without_safe_vary_is_candidate(self):
        body = '{"refresh_token":"CACHE_SECRET_TOKEN","email":"victim@acme.test"}'
        report = evaluate_cors_proof(
            "https://app.acme.com/api/me",
            actual=(
                200,
                {
                    "Access-Control-Allow-Origin": "*",
                    "Cache-Control": "public, max-age=3600",
                    "Content-Type": "application/json",
                },
                body,
            ),
            approved_origins=[APPROVED],
        )
        self.assertEqual(report["verdict"], "candidate")
        self.assertEqual(report["kind"], "cors-cache-leak")
        self.assertTrue(report["proof"]["cache_leak"])
        self.assertEqual(report["proof"]["sensitive_fields"], ["email", "refresh_token"])
        serialized = json.dumps(report)
        self.assertNotIn("CACHE_SECRET_TOKEN", serialized)
        self.assertNotIn("victim@acme.test", serialized)

        vary_wildcard = evaluate_cors_proof(
            "https://app.acme.com/api/me",
            actual=(
                200,
                {
                    "Access-Control-Allow-Origin": EVIL_ORIGIN,
                    "Cache-Control": "public, max-age=600",
                    "Vary": "*",
                },
                body,
            ),
            approved_origins=[APPROVED],
        )
        self.assertEqual(vary_wildcard["verdict"], "candidate")
        self.assertEqual(vary_wildcard["kind"], "cors-cache-leak")

        vary_origin_reflected = evaluate_cors_proof(
            "https://app.acme.com/api/me",
            actual=(
                200,
                {
                    "Access-Control-Allow-Origin": EVIL_ORIGIN,
                    "Cache-Control": "max-age=600",
                    "Vary": "Origin",
                },
                body,
            ),
            approved_origins=[APPROVED],
        )
        # Vary: Origin is a safe cache key; sensitive fields still promote via
        # the non-credentialed sensitive-read rule, not as a cache leak.
        self.assertEqual(vary_origin_reflected["verdict"], "candidate")
        self.assertEqual(vary_origin_reflected["kind"], "cors-sensitive-read")
        self.assertFalse(vary_origin_reflected["proof"]["cache_leak"])
        self.assertFalse(vary_origin_reflected["proof"]["vary_unsafe"])

        private = evaluate_cors_proof(
            "https://app.acme.com/api/me",
            actual=(
                200,
                {
                    "Access-Control-Allow-Origin": "*",
                    "Cache-Control": "private, max-age=60",
                },
                '{"ok":true}',
            ),
            approved_origins=[APPROVED],
        )
        self.assertEqual(private["verdict"], "note")
        self.assertFalse(private["proof"]["cache_leak"])

    def test_headers_alone_without_body_downgraded(self):
        report = evaluate_cors_proof(
            "https://app.acme.com/api",
            actual=(
                204,
                {
                    "Access-Control-Allow-Origin": EVIL_ORIGIN,
                    "Access-Control-Allow-Credentials": "true",
                },
                "",
            ),
            approved_origins=[APPROVED],
        )
        self.assertEqual(report["verdict"], "downgraded")
        self.assertEqual(report["reason"], "credentialed_headers_without_response_body")

    def test_null_origin_tracked_only_when_relevant_and_not_promoted(self):
        fetch, calls = _fetcher(
            {
                ("GET", EVIL_ORIGIN): (200, {}, "{}"),
                ("GET", "null"): (200, {"Access-Control-Allow-Origin": "null"}, "{}"),
                ("GET", APPROVED): (200, {"Access-Control-Allow-Origin": APPROVED}, "{}"),
                ("GET", None): (200, {}, "{}"),
                ("OPTIONS", EVIL_ORIGIN): (204, {}, ""),
            }
        )
        scanner = CorsProofScanner(http_fetcher=fetch)
        report = scanner.check(
            "https://app.acme.com/api", approved_origins=[APPROVED], probe_null_origin=True
        )
        self.assertEqual(report["verdict"], "note")
        self.assertEqual(report["kind"], "cors-null-origin")
        self.assertTrue(report["proof"]["null_origin_allowed"])
        self.assertTrue(any(c["origin"] == "null" for c in calls))

        calls.clear()
        scanner.check("https://app.acme.com/api", approved_origins=[APPROVED])
        self.assertFalse(any(c["origin"] == "null" for c in calls))

        local_calls = []
        local_fetch, local_calls = _fetcher(
            {
                ("GET", EVIL_ORIGIN): (200, {}, "{}"),
                ("GET", "null"): (200, {"Access-Control-Allow-Origin": "null"}, "{}"),
                ("GET", None): (200, {}, "{}"),
                ("OPTIONS", EVIL_ORIGIN): (204, {}, ""),
            }
        )
        local_scanner = CorsProofScanner(http_fetcher=local_fetch)
        local_scanner.check("http://127.0.0.1:8080/api", approved_origins=["http://127.0.0.1:8080"])
        self.assertTrue(any(c["origin"] == "null" for c in local_calls))

    def test_duplicate_acao_headers_are_ambiguous(self):
        report = evaluate_cors_proof(
            "https://app.acme.com/api",
            actual=(
                200,
                [
                    ("Access-Control-Allow-Origin", EVIL_ORIGIN),
                    ("access-control-allow-origin", APPROVED),
                    ("Access-Control-Allow-Credentials", "true"),
                ],
                "{}",
            ),
            approved_origins=[APPROVED],
        )
        self.assertEqual(report["verdict"], "downgraded")
        self.assertEqual(report["reason"], "duplicate_allow_origin_header_ambiguous")
        self.assertTrue(report["proof"]["duplicate_allow_origin"])

        mapping_dup = evaluate_cors_proof(
            "https://app.acme.com/api",
            actual=(
                200,
                {
                    "Access-Control-Allow-Origin": [EVIL_ORIGIN, EVIL_ORIGIN],
                    "Access-Control-Allow-Credentials": "true",
                },
                "{}",
            ),
            approved_origins=[APPROVED],
        )
        self.assertEqual(mapping_dup["verdict"], "downgraded")

    def test_sensitive_field_detection_json_and_form_without_values(self):
        fields = detect_sensitive_fields(
            '{"user":{"password":"VERY_SECRET_PW","session_id":"SECRET_SESSION"},"name":"ok"}'
        )
        self.assertEqual(fields, ["password", "session_id"])
        form_fields = detect_sensitive_fields("email=a@b.test&access_token=SECRET_FORM_TOKEN&theme=dark")
        self.assertEqual(form_fields, ["access_token", "email"])

    def test_public_wildcard_with_proven_sensitive_data_is_promoted(self):
        report = evaluate_cors_proof(
            "https://api.acme.com/",
            actual=(
                200,
                {"Access-Control-Allow-Origin": "*"},
                '{"token":"PUBLIC_SENSITIVE_SECRET"}',
            ),
            approved_origins=[APPROVED],
        )
        self.assertEqual(report["verdict"], "candidate")
        self.assertEqual(report["kind"], "cors-sensitive-read")
        self.assertNotIn("PUBLIC_SENSITIVE_SECRET", json.dumps(report))

    def test_malformed_acao_with_path_is_not_treated_as_echo(self):
        report = evaluate_cors_proof(
            "https://app.acme.com/api",
            actual=(
                200,
                {
                    "Access-Control-Allow-Origin": f"{EVIL_ORIGIN}/",
                    "Access-Control-Allow-Credentials": "true",
                },
                '{"id":1}',
            ),
            approved_origins=[APPROVED],
        )
        self.assertNotEqual(report["verdict"], "candidate")
        self.assertFalse(report["proof"]["credentialed_read"])

        path_report = evaluate_cors_proof(
            "https://app.acme.com/api",
            actual=(
                200,
                {
                    "Access-Control-Allow-Origin": f"{EVIL_ORIGIN}/evil",
                    "Access-Control-Allow-Credentials": "true",
                },
                '{"id":1}',
            ),
            approved_origins=[APPROVED],
        )
        self.assertNotEqual(path_report["verdict"], "candidate")

    def test_duplicate_credentials_header_values_are_ambiguous(self):
        report = evaluate_cors_proof(
            "https://app.acme.com/api",
            actual=(
                200,
                {
                    "Access-Control-Allow-Origin": EVIL_ORIGIN,
                    "Access-Control-Allow-Credentials": "true, true",
                },
                "{}",
            ),
            approved_origins=[APPROVED],
        )
        self.assertEqual(report["verdict"], "downgraded")
        self.assertEqual(report["reason"], "ambiguous_allow_credentials_header")


class CorsExposureScannerIntegrationTests(unittest.TestCase):
    def test_check_cors_preserves_kind_and_scope_gating(self):
        program = _program()
        fetch, calls = _fetcher(
            {
                ("OPTIONS", EVIL_ORIGIN): (
                    204,
                    {"Access-Control-Allow-Origin": EVIL_ORIGIN, "Access-Control-Allow-Credentials": "true"},
                    "",
                ),
                ("GET", EVIL_ORIGIN): (
                    200,
                    {"Access-Control-Allow-Origin": EVIL_ORIGIN, "Access-Control-Allow-Credentials": "true"},
                    "{}",
                ),
                ("GET", APPROVED): (200, {"Access-Control-Allow-Origin": APPROVED}, "{}"),
                ("GET", None): (200, {}, "{}"),
            }
        )
        scanner = ExposureScanner(http_fetcher=fetch, throttle_seconds=0.0)
        hit = scanner.check_cors("https://app.acme.com/api", program=program)
        self.assertIsNotNone(hit)
        assert hit is not None
        self.assertEqual(hit["kind"], "cors-credentials")
        self.assertEqual(hit["url"], "https://app.acme.com/api")
        self.assertEqual(hit["status"], 200)
        self.assertEqual(hit["allow_origin"], EVIL_ORIGIN)
        self.assertEqual(hit["allow_credentials"], "true")
        self.assertTrue(hit["promoted"])
        self.assertEqual(hit["verdict"], "candidate")
        self.assertIn("proof", hit)

        with self.assertRaises(ToolSafetyError):
            scanner.check_cors("https://evil.other.test/api", program=program)
        self.assertTrue(all("evil.other.test" not in c["url"] for c in calls))


if __name__ == "__main__":
    unittest.main()
