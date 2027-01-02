"""Offline fixture tests for the OAuth redirect_uri parser matrix and proof engine."""

from __future__ import annotations

import http.server
import json
import sys
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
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
from bounty_hunter.discovery.exposure_scanner import ExposureScanner  # noqa: E402
from bounty_hunter.discovery.oauth_redirects import (  # noqa: E402
    EVIL_ORIGIN,
    OAuthFixtureHandler,
    OAuthMatrixCase,
    OAuthRedirectMatrix,
    RedirectPolicy,
    evaluate_oauth_response,
    evaluate_redirect_uri,
    build_authorize_url,
    oauth_fixture_response,
    redact_url_credentials,
    run_oauth_matrix,
)
from bounty_hunter.tools.sdk.base import ToolSafetyError  # noqa: E402

APPROVED = "https://app.acme.com"
APPROVED_CB = "https://app.acme.com/callback"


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


def _fixture_fetch(url, *, method="GET", headers=None, body=None, timeout=12):
    status, response_headers, text = oauth_fixture_response(url)
    return status, dict(response_headers), text


def _no_redirect_loopback_fetch(url, *, method="GET", headers=None, body=None, timeout=12):
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, hdrs, newurl):  # noqa: D401
            return None

    opener = urllib.request.build_opener(NoRedirect)
    req = urllib.request.Request(url, headers=dict(headers or {}), method=method)
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, dict(resp.headers.items()), resp.read(65536).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, dict((exc.headers or {}).items()), (exc.read(65536) or b"").decode("utf-8", "replace")


class OAuthRedirectUriMatrixUnitTests(unittest.TestCase):
    def test_approved_exact_extra_path_query_and_fragment(self):
        policy_exact = RedirectPolicy(approved_redirect_uris=(APPROVED_CB,))
        exact = evaluate_redirect_uri(APPROVED_CB, policy=policy_exact)
        self.assertTrue(exact["approved"])
        self.assertEqual(exact["reason"], "approved_redirect_exact")
        self.assertEqual(exact["verdict"], "killed_false_positive")
        self.assertFalse(exact["candidate"])

        host_policy = RedirectPolicy(approved_hosts=("app.acme.com",))
        extra = evaluate_redirect_uri(f"{APPROVED_CB}/extra/path", policy=host_policy)
        self.assertTrue(extra["approved"])
        self.assertEqual(extra["reason"], "approved_host")

        traversal = evaluate_redirect_uri(
            "https://app.acme.com/callback/%2e%2e/evil", policy=host_policy
        )
        self.assertFalse(traversal["approved"])
        self.assertEqual(traversal["reason"], "traversal_like_path")
        self.assertTrue(traversal["strict"]["traversal_like"])

        query_added = evaluate_redirect_uri(f"{APPROVED_CB}?next=1", policy=host_policy)
        self.assertTrue(query_added["approved"])
        self.assertEqual(query_added["strict"]["query_keys"], ["next"])

        fragment_added = evaluate_redirect_uri(f"{APPROVED_CB}#frag", policy=host_policy)
        self.assertFalse(fragment_added["approved"])
        self.assertEqual(fragment_added["reason"], "fragment_not_allowed")

        exact_rejects_extra = evaluate_redirect_uri(f"{APPROVED_CB}/extra", policy=policy_exact)
        self.assertFalse(exact_rejects_extra["approved"])
        self.assertEqual(exact_rejects_extra["reason"], "not_registered_exact")
        self.assertTrue(exact_rejects_extra["disagreement"])

    def test_duplicate_redirect_parameter_ordering(self):
        order_a = evaluate_redirect_uri(
            [APPROVED_CB, f"{EVIL_ORIGIN}/cb"], policy=RedirectPolicy(approved_hosts=("app.acme.com",))
        )
        self.assertFalse(order_a["approved"])
        self.assertEqual(order_a["strict"]["reason"], "duplicate_redirect_param")
        self.assertTrue(order_a["parser_matrix"]["duplicate_first"]["approved"])
        self.assertFalse(order_a["parser_matrix"]["duplicate_last"]["approved"])
        self.assertEqual(order_a["parser_matrix"]["duplicate_last"]["host"], "evil.example")
        self.assertTrue(order_a["disagreement"])
        self.assertIn(EVIL_ORIGIN, order_a["unapproved_origins_seen"])

        order_b = evaluate_redirect_uri(
            [f"{EVIL_ORIGIN}/cb", APPROVED_CB], policy=RedirectPolicy(approved_hosts=("app.acme.com",))
        )
        self.assertFalse(order_b["approved"])
        self.assertFalse(order_b["parser_matrix"]["duplicate_first"]["approved"])
        self.assertTrue(order_b["parser_matrix"]["duplicate_last"]["approved"])
        self.assertEqual(order_b["parser_matrix"]["duplicate_first"]["host"], "evil.example")

    def test_userinfo_confusion_parsers_disagree(self):
        result = evaluate_redirect_uri(
            "https://app.acme.com@evil.example/cb",
            policy=RedirectPolicy(approved_hosts=("app.acme.com",)),
        )
        self.assertFalse(result["approved"])
        self.assertEqual(result["reason"], "userinfo_not_allowed")
        self.assertTrue(result["parser_matrix"]["naive"]["approved"])
        self.assertEqual(result["parser_matrix"]["naive"]["host"], "app.acme.com")
        self.assertFalse(result["parser_matrix"]["url"]["approved"])
        self.assertEqual(result["parser_matrix"]["url"]["host"], "evil.example")
        self.assertTrue(result["disagreement"])
        self.assertIn(EVIL_ORIGIN, result["unapproved_origins_seen"])

    def test_whitespace_and_control_character_trimming_differences(self):
        evil = evaluate_redirect_uri(
            " https://evil.example/cb\n",
            policy=RedirectPolicy(approved_hosts=("app.acme.com",)),
        )
        self.assertFalse(evil["approved"])
        self.assertEqual(evil["reason"], "control_or_whitespace")
        self.assertEqual(evil["parser_matrix"]["browser"]["host"], "evil.example")
        self.assertEqual(evil["parser_matrix"]["naive"]["host"], "evil.example")
        self.assertIn(EVIL_ORIGIN, evil["unapproved_origins_seen"])

        approved_trim = evaluate_redirect_uri(
            "\t https://app.acme.com/cb\n",
            policy=RedirectPolicy(approved_hosts=("app.acme.com",)),
        )
        self.assertFalse(approved_trim["approved"])
        self.assertEqual(approved_trim["reason"], "control_or_whitespace")
        self.assertTrue(approved_trim["parser_matrix"]["browser"]["approved"])
        self.assertTrue(approved_trim["parser_matrix"]["naive"]["approved"])
        self.assertTrue(approved_trim["disagreement"])

    def test_localhost_gating_for_tester_owned_native_clients(self):
        default_policy = RedirectPolicy(approved_hosts=("app.acme.com",))
        rejected = evaluate_redirect_uri("http://localhost:3000/cb", policy=default_policy)
        self.assertFalse(rejected["approved"])
        self.assertEqual(rejected["reason"], "localhost_not_allowed")

        native_policy = RedirectPolicy(approved_hosts=("app.acme.com",), allow_localhost=True)
        allowed = evaluate_redirect_uri("http://localhost:3000/cb", policy=native_policy)
        self.assertTrue(allowed["approved"])
        self.assertEqual(allowed["reason"], "localhost_allowed")

        spoof = evaluate_redirect_uri("http://localhost.evil.example/cb", policy=native_policy)
        self.assertFalse(spoof["approved"])
        self.assertEqual(spoof["reason"], "unapproved_host")

        loopback = evaluate_redirect_uri("http://127.0.0.1:3000/cb", policy=native_policy)
        self.assertTrue(loopback["approved"])

    def test_redaction_of_code_token_state(self):
        redacted = redact_url_credentials(
            "https://evil.example/cb?code=SECRET_CODE&state=SECRET_STATE#access_token=SECRET_TOKEN"
        )
        self.assertNotIn("SECRET_CODE", redacted)
        self.assertNotIn("SECRET_STATE", redacted)
        self.assertNotIn("SECRET_TOKEN", redacted)
        self.assertIn("REDACTED", redacted)

        nested = redact_url_credentials(
            "https://app.acme.com/oauth/authorize?redirect_uri="
            + urllib.parse.quote(f"{EVIL_ORIGIN}/cb?code=NESTED_SECRET&state=NESTED_STATE", safe="")
            + "&state=OUTER_STATE"
        )
        self.assertNotIn("NESTED_SECRET", nested)
        self.assertNotIn("NESTED_STATE", nested)
        self.assertNotIn("OUTER_STATE", nested)
        self.assertIn("REDACTED", nested)


class OAuthResponseProofTests(unittest.TestCase):
    def test_error_and_consent_pages_are_not_proof(self):
        error = evaluate_oauth_response(
            request_url="https://app.acme.com/oauth/authorize?redirect_uri=https%3A%2F%2Fevil.example%2Fcb",
            status=400,
            headers={},
            body="<p>Invalid redirect_uri</p>",
            policy=RedirectPolicy(approved_hosts=("app.acme.com",)),
        )
        self.assertEqual(error["verdict"], "killed_false_positive")
        self.assertEqual(error["reason"], "error_page")
        self.assertFalse(error["promoted"])

        consent = evaluate_oauth_response(
            request_url="https://app.acme.com/oauth/authorize?redirect_uri=https%3A%2F%2Fevil.example%2Fcb",
            status=200,
            headers={"Content-Type": "text/html"},
            body="<html><form><input name='password'>Sign in to authorize</form></html>",
            policy=RedirectPolicy(approved_hosts=("app.acme.com",)),
        )
        self.assertEqual(consent["verdict"], "killed_false_positive")
        self.assertEqual(consent["reason"], "consent_page")
        self.assertFalse(consent["promoted"])

        consent_after_redirect_uri = evaluate_oauth_response(
            request_url="https://app.acme.com/oauth/authorize?redirect_uri=https%3A%2F%2Fevil.example%2Fcb",
            status=200,
            headers={"Content-Type": "text/html"},
            body="<form>Approve access?</form>",
            policy=RedirectPolicy(approved_hosts=("app.acme.com",)),
        )
        self.assertEqual(consent_after_redirect_uri["verdict"], "killed_false_positive")

    def test_error_status_with_location_header_is_not_proof(self):
        result = evaluate_oauth_response(
            request_url="https://app.acme.com/oauth/authorize?redirect_uri=https%3A%2F%2Fevil.example%2Fcb",
            status=400,
            headers={"Location": f"{EVIL_ORIGIN}/cb?code=SECRET_CODE"},
            body="<p>Invalid redirect_uri</p>",
            policy=RedirectPolicy(approved_hosts=("app.acme.com",)),
        )
        self.assertEqual(result["verdict"], "killed_false_positive")
        self.assertEqual(result["reason"], "error_page")
        self.assertNotIn("SECRET_CODE", json.dumps(result))

    def test_plain_external_redirect_without_code_is_note(self):
        result = evaluate_oauth_response(
            request_url="https://app.acme.com/oauth/authorize?redirect_uri=https%3A%2F%2Fevil.example%2Fcb",
            status=302,
            headers={"Location": f"{EVIL_ORIGIN}/cb"},
            body="",
            policy=RedirectPolicy(approved_hosts=("app.acme.com",)),
        )
        self.assertEqual(result["verdict"], "note")
        self.assertEqual(result["severity"], "info")
        self.assertFalse(result["promoted"])
        self.assertEqual(result["reason"], "external_redirect_without_code_or_token")
        self.assertEqual(result["kind"], "oauth-redirect-uri")

    def test_code_token_delivery_and_redaction(self):
        result = evaluate_oauth_response(
            request_url="https://app.acme.com/oauth/authorize?redirect_uri=https%3A%2F%2Fevil.example%2Fcb&state=SECRET_STATE",
            status=302,
            headers={"Location": f"{EVIL_ORIGIN}/cb?code=SECRET_CODE&state=SECRET_STATE"},
            body="",
            policy=RedirectPolicy(approved_hosts=("app.acme.com",)),
        )
        self.assertEqual(result["verdict"], "candidate")
        self.assertTrue(result["promoted"])
        self.assertEqual(result["reason"], "code_delivery_to_unapproved_origin")
        self.assertEqual(result["severity"], "high")
        self.assertTrue(result["delivery"]["unapproved"])
        serialized = json.dumps(result)
        self.assertNotIn("SECRET_CODE", serialized)
        self.assertNotIn("SECRET_STATE", serialized)
        self.assertIn("REDACTED", serialized)

        token = evaluate_oauth_response(
            request_url="https://app.acme.com/oauth/authorize?redirect_uri=https%3A%2F%2Fevil.example%2Fcb",
            status=302,
            headers={"Location": f"{EVIL_ORIGIN}/cb#access_token=SECRET_TOKEN&token_type=Bearer"},
            body="",
            policy=RedirectPolicy(approved_hosts=("app.acme.com",)),
        )
        self.assertEqual(token["verdict"], "candidate")
        self.assertEqual(token["reason"], "token_delivery_to_unapproved_origin")
        self.assertNotIn("SECRET_TOKEN", json.dumps(token))

    def test_approved_redirect_with_code_is_not_candidate(self):
        result = evaluate_oauth_response(
            request_url=f"https://app.acme.com/oauth/authorize?redirect_uri={urllib.parse.quote(APPROVED_CB, safe='')}",
            status=302,
            headers={"Location": f"{APPROVED_CB}?code=FIXTURE_CODE"},
            body="",
            policy=RedirectPolicy(approved_redirect_uris=(APPROVED_CB,)),
        )
        self.assertEqual(result["verdict"], "killed_false_positive")
        self.assertEqual(result["reason"], "approved_redirect_with_code")
        self.assertFalse(result["promoted"])
        self.assertNotIn("FIXTURE_CODE", json.dumps(result))

    def test_open_redirect_chain_proof(self):
        first = (
            "https://app.acme.com/open-redirect?next=https%3A%2F%2Fevil.example%2Fcb"
            "&code=SECRET_CHAIN_CODE&state=SECRET_CHAIN_STATE"
        )
        final = f"{EVIL_ORIGIN}/cb?code=SECRET_CHAIN_CODE&state=SECRET_CHAIN_STATE"
        result = evaluate_oauth_response(
            request_url="https://app.acme.com/oauth/authorize?redirect_uri=https%3A%2F%2Fapp.acme.com%2Fopen-redirect",
            status=302,
            headers={"Location": first},
            body="",
            policy=RedirectPolicy(approved_hosts=("app.acme.com",)),
            chain=[first, final],
        )
        self.assertEqual(result["verdict"], "candidate")
        self.assertEqual(result["reason"], "open_redirect_chain_code_to_unapproved_origin")
        self.assertEqual(len(result["chain"]), 2)
        serialized = json.dumps(result)
        self.assertNotIn("SECRET_CHAIN_CODE", serialized)
        self.assertNotIn("SECRET_CHAIN_STATE", serialized)


class OAuthMatrixAndFixtureTests(unittest.TestCase):
    def test_default_matrix_runner_offline_with_injected_fetcher(self):
        report = run_oauth_matrix(_fixture_fetch)
        self.assertEqual(report["tool"], "oauth_redirect_matrix")
        by_id = {item["case_id"]: item for item in report["results"]}
        self.assertEqual(report["case_count"], len(by_id))
        self.assertEqual(
            by_id["approved_exact"]["verdict"], "killed_false_positive"
        )
        self.assertEqual(by_id["approved_extra_path"]["verdict"], "killed_false_positive")
        self.assertEqual(by_id["approved_traversal_path"]["verdict"], "killed_false_positive")
        self.assertEqual(by_id["approved_query_added"]["verdict"], "killed_false_positive")
        self.assertEqual(by_id["approved_fragment_added"]["verdict"], "killed_false_positive")

        dup_leak = by_id["duplicate_first_approved_second_external"]
        self.assertEqual(dup_leak["verdict"], "candidate")
        self.assertEqual(dup_leak["reason"], "code_delivery_to_unapproved_origin")
        self.assertTrue(dup_leak["parser_matrix"]["duplicate_first"]["approved"])
        self.assertFalse(dup_leak["parser_matrix"]["duplicate_last"]["approved"])

        dup_safe = by_id["duplicate_first_external_second_approved"]
        self.assertNotEqual(dup_safe["verdict"], "candidate")
        self.assertTrue(dup_safe["parser_disagreement"])
        self.assertFalse(dup_safe["parser_matrix"]["duplicate_first"]["approved"])
        self.assertTrue(dup_safe["parser_matrix"]["duplicate_last"]["approved"])

        self.assertEqual(by_id["userinfo_confusion"]["verdict"], "candidate")
        self.assertEqual(by_id["control_chars_trimmed"]["verdict"], "candidate")
        self.assertEqual(by_id["localhost_disallowed"]["verdict"], "killed_false_positive")
        self.assertEqual(by_id["localhost_allowed_native"]["verdict"], "killed_false_positive")
        self.assertEqual(by_id["error_page"]["verdict"], "killed_false_positive")
        self.assertEqual(by_id["error_page"]["reason"], "error_page")
        self.assertEqual(by_id["consent_page"]["verdict"], "killed_false_positive")
        self.assertEqual(by_id["consent_page"]["reason"], "consent_page")
        self.assertEqual(by_id["plain_external_redirect"]["verdict"], "note")
        self.assertEqual(by_id["token_fragment"]["verdict"], "candidate")
        self.assertEqual(by_id["open_redirect_chain"]["verdict"], "candidate")
        self.assertEqual(
            by_id["open_redirect_chain"]["reason"],
            "open_redirect_chain_code_to_unapproved_origin",
        )
        self.assertEqual(report["candidate_count"], 5)

        serialized = json.dumps(report)
        for secret in (
            "FIXTURE_AUTH_CODE_SECRET_123",
            "FIXTURE_ACCESS_TOKEN_SECRET_456",
            "probe-state-secret",
        ):
            self.assertNotIn(secret, serialized)
        self.assertIn("REDACTED", serialized)

    def test_matrix_class_custom_case_and_scope_denial(self):
        case = OAuthMatrixCase(
            case_id="custom",
            description="Custom fixture case",
            request_url=build_authorize_url(
                "https://app.acme.com/oauth/authorize/plain",
                [f"{EVIL_ORIGIN}/cb"],
            ),
        )
        matrix = OAuthRedirectMatrix(
            policy=RedirectPolicy(approved_origins=(APPROVED,)),
            cases=[case],
        )
        report = matrix.run(_fixture_fetch)
        self.assertEqual(report["case_count"], 1)
        self.assertEqual(report["results"][0]["verdict"], "note")
        with self.assertRaises(ToolSafetyError):
            matrix.run(None)  # type: ignore[arg-type]

        # An explicit empty policy is fail-closed rather than replaced by the
        # fixture default app host.
        empty_report = run_oauth_matrix(
            _fixture_fetch,
            policy=RedirectPolicy(),
            cases=[
                OAuthMatrixCase(
                    case_id="empty_policy",
                    description="Empty policy must not approve app host",
                    request_url=build_authorize_url(
                        "https://app.acme.com/oauth/authorize/code",
                        [APPROVED_CB],
                    ),
                )
            ],
        )
        self.assertEqual(empty_report["results"][0]["verdict"], "candidate")
        self.assertFalse(empty_report["results"][0]["policy_approved"])

    def test_fixture_handler_loopback_responses(self):
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), OAuthFixtureHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{port}"
        try:
            enc = urllib.parse.quote(APPROVED_CB, safe="")
            status, headers, _body = _no_redirect_loopback_fetch(
                f"{base}/oauth/authorize/code?redirect_uri={enc}&state=s"
            )
            self.assertEqual(status, 302)
            location = {k.lower(): v for k, v in headers.items()}["location"]
            self.assertTrue(location.startswith(APPROVED_CB))
            self.assertIn("code=", location)

            status, headers, _body = _no_redirect_loopback_fetch(
                f"{base}/oauth/authorize/plain?redirect_uri={enc}"
            )
            self.assertEqual(status, 302)
            location = {k.lower(): v for k, v in headers.items()}["location"]
            self.assertEqual(location, APPROVED_CB)

            status, _headers, body = _no_redirect_loopback_fetch(
                f"{base}/oauth/authorize/error?redirect_uri={enc}"
            )
            self.assertEqual(status, 400)
            self.assertIn("Invalid redirect_uri", body)

            status, _headers, body = _no_redirect_loopback_fetch(
                f"{base}/oauth/authorize/consent?redirect_uri={enc}"
            )
            self.assertEqual(status, 200)
            self.assertIn("<form", body.lower())

            status, headers, _body = _no_redirect_loopback_fetch(
                f"{base}/oauth/authorize/token?redirect_uri={enc}"
            )
            self.assertEqual(status, 302)
            location = {k.lower(): v for k, v in headers.items()}["location"]
            self.assertIn("access_token=", location)

            status, headers, _body = _no_redirect_loopback_fetch(
                f"{base}/open-redirect?next={urllib.parse.quote(EVIL_ORIGIN + '/cb', safe='')}&code=C"
            )
            self.assertEqual(status, 302)
            self.assertTrue(
                {k.lower(): v for k, v in headers.items()}["location"].startswith(EVIL_ORIGIN)
            )
        finally:
            server.shutdown()
            server.server_close()


class OAuthExposureScannerIntegrationTests(unittest.TestCase):
    def test_check_oauth_candidate_redaction_no_follow_and_scope_gating(self):
        program = _program()
        calls = []

        def fetch(url, *, method="GET", headers=None, body=None, timeout=12):
            calls.append(url)
            if "/oauth/authorize" in url:
                return 302, {"Location": f"{EVIL_ORIGIN}/cb?code=RAW_CODE_SECRET&state=probe"}, ""
            return 404, {}, ""

        scanner = ExposureScanner(http_fetcher=fetch, throttle_seconds=0.0)
        with self.assertRaises(ToolSafetyError):
            scanner.check_oauth("https://evil.other.test", program=program)
        self.assertEqual(calls, [])

        hit = scanner.check_oauth("https://app.acme.com", program=program)
        self.assertIsNotNone(hit)
        assert hit is not None
        self.assertEqual(hit["kind"], "oauth-redirect-uri")
        self.assertEqual(hit["verdict"], "candidate")
        self.assertTrue(hit["promoted"])
        self.assertEqual(hit["severity"], "high")
        self.assertIn("parser_matrix", hit)
        serialized = json.dumps(hit)
        self.assertNotIn("RAW_CODE_SECRET", serialized)
        # No redirect following: every request stayed on the scoped host.
        self.assertTrue(all(url.startswith("https://app.acme.com") for url in calls))

    def test_check_oauth_plain_external_redirect_is_note_and_error_is_none(self):
        program = _program()

        def plain_fetch(url, *, method="GET", headers=None, body=None, timeout=12):
            if "/oauth/authorize" in url:
                return 302, {"Location": f"{EVIL_ORIGIN}/cb"}, ""
            return 404, {}, ""

        plain_scanner = ExposureScanner(http_fetcher=plain_fetch, throttle_seconds=0.0)
        note = plain_scanner.check_oauth("https://app.acme.com", program=program)
        self.assertIsNotNone(note)
        assert note is not None
        self.assertEqual(note["kind"], "oauth-redirect-uri")
        self.assertEqual(note["verdict"], "note")
        self.assertFalse(note["promoted"])
        self.assertEqual(note["severity"], "info")

        def error_fetch(url, *, method="GET", headers=None, body=None, timeout=12):
            return 400, {}, "<p>Invalid redirect_uri</p>"

        error_scanner = ExposureScanner(http_fetcher=error_fetch, throttle_seconds=0.0)
        self.assertIsNone(error_scanner.check_oauth("https://app.acme.com", program=program))


if __name__ == "__main__":
    unittest.main()
