"""Offline tests for the deterministic protocol-depth exposure scanner."""

from __future__ import annotations

import http.server
import json
import os
import sys
import threading
import unittest
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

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
from bounty_hunter.discovery import ProtocolScanner  # noqa: E402
from bounty_hunter.discovery.protocol_scanner import (  # noqa: E402
    GRAPHQL_PATHS,
    OIDC_PATHS,
    SECURITY_TXT_PATHS,
)
from bounty_hunter.tools.sdk.base import ToolSafetyError  # noqa: E402


def _asset(
    host: str = "app.acme.com",
    *,
    paths: tuple[str, ...] = ("/",),
    excluded_paths: tuple[str, ...] = (),
    bounty_eligible: bool = True,
    asset_type: str = "http",
) -> ScopeAsset:
    return ScopeAsset(
        platform="hackerone",
        program_handle="acme",
        asset_type=asset_type,
        identifier=f"https://{host}",
        origin=f"https://{host}",
        paths=paths,
        excluded_paths=excluded_paths,
        bounty_eligible=bounty_eligible,
        first_seen_at=utc_now(),
        last_seen_at=utc_now(),
    )


def _make_program(
    *,
    assets: tuple[ScopeAsset, ...],
    cash_paying: bool = True,
    policy_evidence: str = "We award cash bounties up to $25,000",
    submission_state: str = "open",
    verified_at: datetime | None = None,
    handle: str = "acme",
    allow_active_testing: bool = True,
) -> ProgramDetail:
    now = utc_now()
    summary = ProgramSummary(
        platform="hackerone",
        handle=handle,
        name=handle.title(),
        program_url=f"https://hackerone.com/{handle}",
        policy_url=f"https://hackerone.com/{handle}",
        submission_state=submission_state,
        offers_bounties=cash_paying,
        resolved_report_count=10,
        max_payout=25000 if cash_paying else 0,
        payout_currency="USD",
        has_live_surface=any(a.asset_type == "http" for a in assets),
        has_source=False,
        updated_at=verified_at or now,
    )
    return ProgramDetail(
        summary=summary,
        policy_text="We award cash bounties up to $25,000 for valid bugs.",
        policy_evidence=policy_evidence,
        cash_paying=cash_paying,
        cash_bounty_verified=cash_paying,
        allow_active_testing=allow_active_testing,
        assets=assets,
        verified_at=verified_at or now,
        scope_hash="hash-" + handle,
    )


class _Recorder:
    """Fake fetcher that records calls and dispatches on handler callable."""

    def __init__(self, handler):
        self.handler = handler
        self.calls: list[dict] = []

    def __call__(self, url, *, method="GET", headers=None, body=None, timeout=12):
        call = {
            "url": url,
            "method": method,
            "headers": {str(k): str(v) for k, v in (headers or {}).items()},
            "body": body,
            "timeout": timeout,
        }
        self.calls.append(call)
        return self.handler(call)


def _path(url: str) -> str:
    return urllib.parse.urlsplit(url).path


def _openapi_ok():
    return (
        200,
        {"Content-Type": "application/json"},
        json.dumps(
            {
                "openapi": "3.0.3",
                "info": {"title": "Acme Public API", "description": "SECRET_SPEC_DESCRIPTION"},
                "servers": [{"url": "https://api.acme.com"}, {"url": "https://staging.acme.com"}],
                "paths": {"/users": {"get": {}}, "/orders": {"get": {}}},
                "components": {"securitySchemes": {"bearer": {"type": "http"}}},
            }
        ),
    )


def _graphql_ok(paths: tuple[str, ...] = ("Query", "Mutation")):
    return (
        200,
        {"Content-Type": "application/json"},
        json.dumps(
            {
                "data": {
                    "__schema": {
                        "queryType": {"name": paths[0]},
                        "mutationType": {"name": paths[1]} if len(paths) > 1 else None,
                        "subscriptionType": None,
                        "types": [
                            {"name": name, "kind": "OBJECT"} for name in paths
                        ],
                    }
                }
            }
        ),
    )


def _security_txt_ok(expires: str):
    return (
        200,
        {"Content-Type": "text/plain"},
        "\n".join(
            [
                "# security policy",
                "Contact: mailto:security@acme.example",
                "Contact: https://acme.com/security",
                f"Expires: {expires}",
                "Canonical: https://acme.com/.well-known/security.txt",
                "Policy: https://acme.com/policy",
                "Preferred-Languages: en, fr",
                "Hiring: https://acme.com/jobs",
            ]
        ),
    )


def _oidc_ok():
    return (
        200,
        {"Content-Type": "application/json"},
        json.dumps(
            {
                "issuer": "https://" + "user:SECRET_PW@" + "issuer.acme.com/realms/acme?token=SECRET_Q",
                "authorization_endpoint": "https://issuer.acme.com/auth",
                "token_endpoint": "https://issuer.acme.com/token",
                "jwks_uri": "https://issuer.acme.com/jwks",
                "userinfo_endpoint": "/relative-not-valid",
                "scopes_supported": ["openid", "profile", "email"],
                "code_challenge_methods_supported": ["plain", "S256"],
                "registration_endpoint": "https://issuer.acme.com/register",
                "revocation_endpoint": "https://issuer.acme.com/revoke",
            }
        ),
    )


class ProtocolScannerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.program = _make_program(assets=(_asset(),))

    # ------------------------------------------------------------------
    # 1) OpenAPI exposure
    # ------------------------------------------------------------------
    def test_openapi_json_and_yaml_detection(self) -> None:
        rec = _Recorder(
            lambda call: _openapi_ok()
            if _path(call["url"]) == "/openapi.json"
            else (404, {}, "")
        )
        scanner = ProtocolScanner(http_fetcher=rec, throttle_seconds=0.0)
        findings = scanner.check_openapi_exposure("https://app.acme.com/", program=self.program)
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding["kind"], "openapi-spec-exposure")
        self.assertEqual(finding["url"], "https://app.acme.com/openapi.json")
        self.assertEqual(finding["status"], 200)
        self.assertEqual(finding["severity"], "medium")
        self.assertEqual(finding["confidence"], "high")
        self.assertEqual(finding["dedup_key"], f"openapi-spec-exposure:{finding['url']}")
        self.assertEqual(
            set(finding["evidence"]),
            {"spec_version", "title", "path_count", "server_count", "has_security_schemes"},
        )
        ev = finding["evidence"]
        self.assertEqual(ev["spec_version"], "3.0.3")
        self.assertEqual(ev["title"], "Acme Public API")
        self.assertEqual(ev["path_count"], 2)
        self.assertEqual(ev["server_count"], 2)
        self.assertTrue(ev["has_security_schemes"])
        self.assertNotIn("SECRET_SPEC_DESCRIPTION", json.dumps(findings))

        yaml_body = (
            "openapi: 3.0.1\n"
            "info:\n"
            "  title: Acme YAML API\n"
            "paths:\n"
            "  /ping:\n"
            "    get: {}\n"
            "servers:\n"
            "  - url: https://api.acme.com\n"
        )
        rec_yaml = _Recorder(
            lambda call: (200, {"Content-Type": "text/yaml"}, yaml_body)
            if _path(call["url"]) == "/openapi.yaml"
            else (404, {}, "")
        )
        scanner_yaml = ProtocolScanner(http_fetcher=rec_yaml, throttle_seconds=0.0)
        yaml_findings = scanner_yaml.check_openapi_exposure("https://app.acme.com", program=self.program)
        self.assertEqual(len(yaml_findings), 1)
        y_ev = yaml_findings[0]["evidence"]
        self.assertEqual(y_ev["spec_version"], "3.0.1")
        self.assertEqual(y_ev["title"], "Acme YAML API")
        self.assertGreaterEqual(y_ev["path_count"], 1)
        self.assertEqual(yaml_findings[0]["severity"], "medium")

    def test_openapi_empty_paths_low_severity_and_malformed_negative(self) -> None:
        empty_spec = json.dumps({"swagger": "2.0", "info": {"title": "Empty"}, "paths": {}})
        rec = _Recorder(
            lambda call: (200, {}, empty_spec) if _path(call["url"]) == "/api-docs" else (404, {}, "")
        )
        scanner = ProtocolScanner(http_fetcher=rec, throttle_seconds=0.0)
        findings = scanner.check_openapi_exposure("https://app.acme.com", program=self.program)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "low")
        self.assertEqual(findings[0]["evidence"]["path_count"], 0)
        self.assertEqual(findings[0]["evidence"]["spec_version"], "2.0")

        for malformed in ("{not valid json", "openapi: [broken\npaths: nope", '{"foo": "bar"}'):
            rec_bad = _Recorder(lambda call, b=malformed: (200, {}, b))
            bad_scanner = ProtocolScanner(http_fetcher=rec_bad, throttle_seconds=0.0)
            self.assertEqual(
                bad_scanner.check_openapi_exposure("https://app.acme.com", program=self.program),
                [],
            )

        rec_500 = _Recorder(lambda call: (500, {}, json.dumps({"openapi": "3.0.0", "paths": {"/x": {}}})))
        self.assertEqual(
            ProtocolScanner(http_fetcher=rec_500, throttle_seconds=0.0).check_openapi_exposure(
                "https://app.acme.com", program=self.program
            ),
            [],
        )

    # ------------------------------------------------------------------
    # 2) GraphQL introspection
    # ------------------------------------------------------------------
    def test_graphql_get_detection_does_not_post(self) -> None:
        rec = _Recorder(
            lambda call: _graphql_ok() if _path(call["url"]) == "/graphql" else (404, {}, "")
        )
        scanner = ProtocolScanner(http_fetcher=rec, throttle_seconds=0.0)
        findings = scanner.check_graphql_introspection(
            "https://app.acme.com", program=self.program, allow_post=True
        )
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding["kind"], "graphql-introspection")
        self.assertEqual(finding["url"], "https://app.acme.com/graphql")
        self.assertEqual(finding["status"], 200)
        self.assertEqual(finding["severity"], "medium")
        self.assertEqual(finding["dedup_key"], "graphql-introspection:https://app.acme.com/graphql")
        ev = finding["evidence"]
        self.assertEqual(ev["method"], "GET")
        self.assertEqual(ev["query_type"], "Query")
        self.assertEqual(ev["mutation_type"], "Mutation")
        self.assertIsNone(ev["subscription_type"])
        self.assertEqual(ev["type_count"], 2)
        self.assertEqual(ev["type_names"], ["Query", "Mutation"])
        self.assertFalse(any(call["method"] == "POST" for call in rec.calls))
        get_calls = [c for c in rec.calls if _path(c["url"]) == "/graphql"]
        self.assertEqual(len(get_calls), 1)
        self.assertIn("__schema", urllib.parse.unquote(get_calls[0]["url"]))

    def test_graphql_errors_only_negative_and_post_when_allowed(self) -> None:
        error_body = json.dumps({"errors": [{"message": "introspection is disabled"}]})

        def handler(call):
            if call["method"] == "POST" and call["url"] == "https://app.acme.com/graphql":
                return _graphql_ok(("QueryOnly",))
            if call["method"] == "GET":
                return 200, {"Content-Type": "application/json"}, error_body
            return 404, {}, ""

        rec = _Recorder(handler)
        scanner = ProtocolScanner(http_fetcher=rec, throttle_seconds=0.0)
        no_post = scanner.check_graphql_introspection(
            "https://app.acme.com", program=self.program, allow_post=False
        )
        self.assertEqual(no_post, [])
        self.assertFalse(any(call["method"] == "POST" for call in rec.calls))

        rec_post = _Recorder(handler)
        post_scanner = ProtocolScanner(http_fetcher=rec_post, throttle_seconds=0.0)
        findings = post_scanner.check_graphql_introspection(
            "https://app.acme.com", program=self.program, allow_post=True
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["evidence"]["method"], "POST")
        self.assertEqual(findings[0]["evidence"]["query_type"], "QueryOnly")
        self.assertIsNone(findings[0]["evidence"]["mutation_type"])
        post_calls = [call for call in rec_post.calls if call["method"] == "POST"]
        self.assertEqual(len(post_calls), len(GRAPHQL_PATHS))
        for call in post_calls:
            hdrs = {k.lower(): v for k, v in call["headers"].items()}
            self.assertEqual(hdrs.get("accept"), "application/json")
            self.assertEqual(hdrs.get("content-type"), "application/json")
            payload = json.loads(call["body"])
            self.assertIn("__schema", payload["query"])

        malformed = _Recorder(lambda call: (200, {}, "{broken"))
        self.assertEqual(
            ProtocolScanner(http_fetcher=malformed, throttle_seconds=0.0).check_graphql_introspection(
                "https://app.acme.com", program=self.program, allow_post=True
            ),
            [],
        )

    # ------------------------------------------------------------------
    # 3) security.txt
    # ------------------------------------------------------------------
    def test_security_txt_positive_and_no_contact_leak(self) -> None:
        rec = _Recorder(
            lambda call: _security_txt_ok("2035-01-01T00:00:00Z")
            if _path(call["url"]) == "/.well-known/security.txt"
            else (404, {}, "")
        )
        scanner = ProtocolScanner(http_fetcher=rec, throttle_seconds=0.0)
        finding = scanner.check_security_txt("https://app.acme.com/api", program=self.program)
        self.assertIsNotNone(finding)
        assert finding is not None
        self.assertEqual(finding["kind"], "security-txt")
        self.assertEqual(finding["url"], "https://app.acme.com/.well-known/security.txt")
        self.assertEqual(finding["status"], 200)
        self.assertEqual(finding["severity"], "info")
        self.assertEqual(finding["dedup_key"], f"security-txt:{finding['url']}")
        ev = finding["evidence"]
        self.assertEqual(
            set(ev),
            {
                "contact_count",
                "contact_schemes",
                "expires",
                "expired",
                "has_canonical",
                "has_policy",
                "preferred_languages",
                "has_hiring",
            },
        )
        self.assertEqual(ev["contact_count"], 2)
        self.assertEqual(ev["contact_schemes"], ["https", "mailto"])
        self.assertFalse(ev["expired"])
        self.assertEqual(ev["expires"], "2035-01-01T00:00:00Z")
        self.assertTrue(ev["has_canonical"])
        self.assertTrue(ev["has_policy"])
        self.assertEqual(ev["preferred_languages"], ["en", "fr"])
        self.assertTrue(ev["has_hiring"])
        serialized = json.dumps(finding)
        self.assertNotIn("security@acme.example", serialized)
        self.assertNotIn("https://acme.com/policy", serialized)
        self.assertNotIn("https://acme.com/jobs", serialized)

    def test_security_txt_expired_no_contact_and_fallback(self) -> None:
        rec = _Recorder(
            lambda call: _security_txt_ok("2020-01-01T00:00:00Z")
            if _path(call["url"]) == "/.well-known/security.txt"
            else (404, {}, "")
        )
        scanner = ProtocolScanner(http_fetcher=rec, throttle_seconds=0.0)
        finding = scanner.check_security_txt("https://app.acme.com", program=self.program)
        self.assertIsNotNone(finding)
        assert finding is not None
        self.assertTrue(finding["evidence"]["expired"])
        self.assertEqual(finding["severity"], "medium")

        no_contact = "Expires: 2035-01-01T00:00:00Z\nPolicy: https://acme.com/policy\n"

        def fallback_handler(call):
            if _path(call["url"]) == "/.well-known/security.txt":
                return 200, {}, no_contact
            if _path(call["url"]) == "/security.txt":
                return _security_txt_ok("2035-01-01T00:00:00Z")
            return 404, {}, ""

        rec_fallback = _Recorder(fallback_handler)
        fallback_scanner = ProtocolScanner(http_fetcher=rec_fallback, throttle_seconds=0.0)
        got = fallback_scanner.check_security_txt("https://app.acme.com", program=self.program)
        self.assertIsNotNone(got)
        assert got is not None
        self.assertEqual(got["url"], "https://app.acme.com/security.txt")
        # Stop at first valid path.
        self.assertEqual(
            [_path(call["url"]) for call in rec_fallback.calls],
            ["/.well-known/security.txt", "/security.txt"],
        )

        rec_none = _Recorder(lambda call: (200, {}, no_contact))
        self.assertIsNone(
            ProtocolScanner(http_fetcher=rec_none, throttle_seconds=0.0).check_security_txt(
                "https://app.acme.com", program=self.program
            )
        )

    # ------------------------------------------------------------------
    # 4) OIDC configuration
    # ------------------------------------------------------------------
    def test_oidc_configuration_detection_and_redaction(self) -> None:
        rec = _Recorder(
            lambda call: _oidc_ok()
            if _path(call["url"]) == "/.well-known/openid-configuration"
            else (404, {}, "")
        )
        scanner = ProtocolScanner(http_fetcher=rec, throttle_seconds=0.0)
        findings = scanner.check_oidc_configuration("https://app.acme.com/deep/path", program=self.program)
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding["kind"], "oidc-configuration")
        self.assertEqual(finding["url"], "https://app.acme.com/.well-known/openid-configuration")
        self.assertEqual(finding["status"], 200)
        self.assertEqual(finding["severity"], "low")
        self.assertEqual(finding["dedup_key"], f"oidc-configuration:{finding['url']}")
        ev = finding["evidence"]
        self.assertEqual(
            set(ev),
            {
                "issuer",
                "endpoints_present",
                "scopes_count",
                "supports_pkce",
                "has_dynamic_registration",
                "has_revocation",
            },
        )
        self.assertEqual(
            ev["endpoints_present"],
            ["authorization_endpoint", "jwks_uri", "token_endpoint"],
        )
        self.assertEqual(ev["scopes_count"], 3)
        self.assertTrue(ev["supports_pkce"])
        self.assertTrue(ev["has_dynamic_registration"])
        self.assertTrue(ev["has_revocation"])
        serialized = json.dumps(finding)
        self.assertNotIn("SECRET_PW", serialized)
        self.assertNotIn("SECRET_Q", serialized)
        self.assertNotIn("/token", serialized)
        self.assertIn("https://issuer.acme.com/realms/acme", ev["issuer"])

    def test_oidc_incomplete_and_both_paths(self) -> None:
        def both_handler(call):
            if _path(call["url"]) == "/.well-known/oauth-authorization-server":
                return _oidc_ok()
            return 404, {}, ""

        rec = _Recorder(both_handler)
        findings = ProtocolScanner(http_fetcher=rec, throttle_seconds=0.0).check_oidc_configuration(
            "https://app.acme.com", program=self.program
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(
            findings[0]["url"], "https://app.acme.com/.well-known/oauth-authorization-server"
        )

        incomplete_docs = [
            json.dumps({"issuer": "https://issuer.acme.com"}),  # no endpoint
            json.dumps({"issuer": "https://issuer.acme.com", "token_endpoint": "/relative"}),
            json.dumps({"authorization_endpoint": "https://issuer.acme.com/auth"}),
            json.dumps({"issuer": 123, "token_endpoint": "https://issuer.acme.com/token"}),
            "{not json",
        ]
        for body in incomplete_docs:
            rec_bad = _Recorder(lambda call, b=body: (200, {}, b))
            self.assertEqual(
                ProtocolScanner(http_fetcher=rec_bad, throttle_seconds=0.0).check_oidc_configuration(
                    "https://app.acme.com", program=self.program
                ),
                [],
            )

    # ------------------------------------------------------------------
    # 5) Security headers
    # ------------------------------------------------------------------
    def test_security_headers_issues_and_safe_case(self) -> None:
        insecure_headers = {
            "Content-Security-Policy": "default-src 'self' 'unsafe-inline'",
            "Server": "Apache/2.4.18 (Ubuntu)",
            "X-Powered-By": "PHP/8.1.2",
        }
        rec = _Recorder(
            lambda call: (200, insecure_headers, "<html>SECRET_BODY</html>")
            if call["url"] == "https://app.acme.com"
            else (404, {}, "")
        )
        scanner = ProtocolScanner(http_fetcher=rec, throttle_seconds=0.0)
        finding = scanner.check_security_headers("https://app.acme.com", program=self.program)
        self.assertIsNotNone(finding)
        assert finding is not None
        self.assertEqual(finding["kind"], "security-headers")
        self.assertEqual(finding["url"], "https://app.acme.com")
        self.assertEqual(finding["status"], 200)
        self.assertEqual(finding["severity"], "medium")
        self.assertEqual(finding["dedup_key"], "security-headers:https://app.acme.com")
        ev = finding["evidence"]
        self.assertEqual(
            set(ev),
            {
                "missing",
                "weak",
                "server_disclosure",
                "powered_by",
                "csp_has_frame_ancestors",
            },
        )
        self.assertEqual(ev["missing"], sorted(ev["missing"]))
        self.assertIn("strict-transport-security", ev["missing"])
        self.assertIn("x-content-type-options", ev["missing"])
        self.assertIn("referrer-policy", ev["missing"])
        self.assertIn("permissions-policy", ev["missing"])
        self.assertIn("frame-protection", ev["missing"])
        self.assertIn("cross-origin-opener-policy", ev["missing"])
        self.assertIn("content-security-policy", ev["weak"])
        self.assertIn("csp-unsafe-inline", ev["weak"])
        self.assertTrue(ev["server_disclosure"])
        self.assertTrue(ev["powered_by"])
        self.assertFalse(ev["csp_has_frame_ancestors"])
        serialized = json.dumps(finding)
        self.assertNotIn("Apache/2.4.18", serialized)
        self.assertNotIn("PHP/8.1.2", serialized)
        self.assertNotIn("SECRET_BODY", serialized)

    def test_security_headers_secure_negative_and_http_hsts(self) -> None:
        secure_headers = {
            "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "geolocation=()",
            "Cross-Origin-Opener-Policy": "same-origin",
            "Server": "nginx",
        }
        rec = _Recorder(lambda call: (200, secure_headers, "ok"))
        scanner = ProtocolScanner(http_fetcher=rec, throttle_seconds=0.0)
        self.assertIsNone(scanner.check_security_headers("https://app.acme.com", program=self.program))

        # Plain HTTP is refused outright rather than sending safe-harbor headers
        # in cleartext.
        http_prog = _make_program(assets=(_asset(),))
        http_scanner = ProtocolScanner(http_fetcher=rec, throttle_seconds=0.0)
        with self.assertRaises(ToolSafetyError):
            http_scanner.check_security_headers("http://app.acme.com", program=http_prog)

        dead = _Recorder(lambda call: (0, {}, ""))
        self.assertIsNone(
            ProtocolScanner(http_fetcher=dead, throttle_seconds=0.0).check_security_headers(
                "https://app.acme.com", program=self.program
            )
        )

        # List-like headers are supported.
        list_headers = [
            ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'self'"),
            ("X-Content-Type-Options", "nosniff"),
            ("Referrer-Policy", "no-referrer"),
            ("Permissions-Policy", "geolocation=()"),
            ("Cross-Origin-Opener-Policy", "same-origin"),
            ("Strict-Transport-Security", "max-age=3600"),
            ("Server", "nginx"),
        ]
        rec_list = _Recorder(lambda call: (200, list_headers, "ok"))
        self.assertIsNone(
            ProtocolScanner(http_fetcher=rec_list, throttle_seconds=0.0).check_security_headers(
                "https://app.acme.com", program=self.program
            )
        )

    # ------------------------------------------------------------------
    # 6) Cookie security
    # ------------------------------------------------------------------
    def test_cookie_security_issues_and_no_value_leak(self) -> None:
        headers = {
            "Set-Cookie": [
                "session=SUPER_SECRET_COOKIE_VALUE; Path=/; SameSite=None",
                "theme=ANOTHER_SECRET_VALUE; Path=/; Secure; HttpOnly; SameSite=Lax",
            ]
        }
        rec = _Recorder(lambda call: (200, headers, "SECRET_RESPONSE_BODY"))
        scanner = ProtocolScanner(http_fetcher=rec, throttle_seconds=0.0)
        finding = scanner.check_cookie_security("https://app.acme.com", program=self.program)
        self.assertIsNotNone(finding)
        assert finding is not None
        self.assertEqual(finding["kind"], "cookie-security")
        self.assertEqual(finding["url"], "https://app.acme.com")
        self.assertEqual(finding["status"], 200)
        self.assertEqual(finding["severity"], "low")
        self.assertEqual(finding["dedup_key"], "cookie-security:https://app.acme.com")
        ev = finding["evidence"]
        self.assertEqual(set(ev), {"cookie_count", "issue_names", "issues"})
        self.assertEqual(ev["cookie_count"], 2)
        self.assertEqual(ev["issue_names"], ["session"])
        self.assertEqual(
            ev["issues"],
            {
                "session": [
                    "missing_httponly",
                    "missing_secure",
                    "samesite_none_no_secure",
                ]
            },
        )
        serialized = json.dumps(finding)
        self.assertNotIn("SUPER_SECRET_COOKIE_VALUE", serialized)
        self.assertNotIn("ANOTHER_SECRET_VALUE", serialized)
        self.assertNotIn("SECRET_RESPONSE_BODY", serialized)

        crafted = "Cookie: RAWCOOKIEVALUE123=1; Path=/"
        rec_crafted = _Recorder(lambda call: (200, {"Set-Cookie": crafted}, "ok"))
        crafted_finding = ProtocolScanner(
            http_fetcher=rec_crafted, throttle_seconds=0.0
        ).check_cookie_security("https://app.acme.com", program=self.program)
        self.assertIsNotNone(crafted_finding)
        crafted_serialized = json.dumps(crafted_finding)
        self.assertNotIn("RAWCOOKIEVALUE123", crafted_serialized)
        self.assertIn("[REDACTED:COOKIE]", crafted_serialized)

    def test_cookie_comma_split_and_secure_negative(self) -> None:
        joined = "a=SECRET_A; HttpOnly; Secure; SameSite=Lax, b=SECRET_B; Path=/; SameSite=None"
        rec = _Recorder(lambda call: (200, {"set-cookie": joined}, "ok"))
        finding = ProtocolScanner(http_fetcher=rec, throttle_seconds=0.0).check_cookie_security(
            "https://app.acme.com", program=self.program
        )
        self.assertIsNotNone(finding)
        assert finding is not None
        self.assertEqual(finding["evidence"]["cookie_count"], 2)
        self.assertEqual(finding["evidence"]["issue_names"], ["b"])
        self.assertNotIn("SECRET_A", json.dumps(finding))
        self.assertNotIn("SECRET_B", json.dumps(finding))

        secure = {
            "Set-Cookie": "sid=ZZZ; Path=/; Secure; HttpOnly; SameSite=Strict"
        }
        rec_secure = _Recorder(lambda call: (200, secure, "ok"))
        self.assertIsNone(
            ProtocolScanner(http_fetcher=rec_secure, throttle_seconds=0.0).check_cookie_security(
                "https://app.acme.com", program=self.program
            )
        )
        rec_none = _Recorder(lambda call: (200, {}, "ok"))
        self.assertIsNone(
            ProtocolScanner(http_fetcher=rec_none, throttle_seconds=0.0).check_cookie_security(
                "https://app.acme.com", program=self.program
            )
        )

    # ------------------------------------------------------------------
    # Orchestration and dedup
    # ------------------------------------------------------------------
    def _full_handler(self):
        def handler(call):
            path = _path(call["url"])
            if path == "/openapi.json":
                return _openapi_ok()
            if path == "/graphql":
                return _graphql_ok()
            if path == "/.well-known/security.txt":
                return _security_txt_ok("2035-01-01T00:00:00Z")
            if path == "/.well-known/openid-configuration":
                return _oidc_ok()
            if call["url"].rstrip("/") == "https://app.acme.com":
                return (
                    200,
                    {
                        "Content-Security-Policy": "default-src 'self' 'unsafe-eval'",
                        "Server": "Apache/2.4",
                        "Set-Cookie": "sid=SECRET_SID; Path=/",
                    },
                    "<html>body</html>",
                )
            return 404, {}, ""

        return handler

    def test_scan_combines_checks_in_deterministic_order_and_dedups(self) -> None:
        rec = _Recorder(self._full_handler())
        scanner = ProtocolScanner(http_fetcher=rec, throttle_seconds=0.0)
        first = scanner.scan("https://app.acme.com/", program=self.program)
        kinds = [f["kind"] for f in first]
        self.assertEqual(
            kinds,
            [
                "openapi-spec-exposure",
                "graphql-introspection",
                "security-txt",
                "oidc-configuration",
                "security-headers",
                "cookie-security",
            ],
        )
        expected_keys = [f"{f['kind']}:{f['url']}" for f in first]
        self.assertEqual([f["dedup_key"] for f in first], expected_keys)
        self.assertEqual(len(set(expected_keys)), len(expected_keys))
        for finding in first:
            self.assertTrue(
                {"kind", "url", "status", "severity", "confidence", "title", "evidence", "dedup_key"}.issubset(
                    finding
                )
            )
            self.assertNotIn("SECRET_", json.dumps(finding))
        # A second scan is deterministic (cache reset, same findings/order).
        second = scanner.scan("https://app.acme.com/", program=self.program)
        self.assertEqual(first, second)

    def test_scan_origin_and_scan_host_normalization(self) -> None:
        rec = _Recorder(self._full_handler())
        scanner = ProtocolScanner(http_fetcher=rec, throttle_seconds=0.0)
        via_origin = scanner.scan_origin("https://app.acme.com/some/path", program=self.program)
        via_host = scanner.scan_host("app.acme.com", program=self.program)
        self.assertEqual([f["kind"] for f in via_origin], [f["kind"] for f in via_host])
        self.assertEqual(
            [f["kind"] for f in via_origin],
            [
                "openapi-spec-exposure",
                "graphql-introspection",
                "security-txt",
                "oidc-configuration",
                "security-headers",
                "cookie-security",
            ],
        )
        # Defaults to https when scheme is omitted.
        rec_bare = _Recorder(self._full_handler())
        bare = ProtocolScanner(http_fetcher=rec_bare, throttle_seconds=0.0).scan_origin(
            "app.acme.com", program=self.program
        )
        self.assertTrue(all(f["url"].startswith("https://app.acme.com") for f in bare))

    # ------------------------------------------------------------------
    # Safety and scope gating
    # ------------------------------------------------------------------
    def test_constructor_safety_requirements(self) -> None:
        with self.assertRaises(ToolSafetyError):
            ProtocolScanner()
        with self.assertRaises(ToolSafetyError):
            ProtocolScanner(proxy_url="http://127.0.0.1:18080")  # missing safe harbor
        with self.assertRaises(ToolSafetyError):
            ProtocolScanner(
                proxy_url="http://10.0.0.5:8080",
                safe_harbor_headers={"X-Bounty": "ok"},
            )
        with self.assertRaises(ToolSafetyError):
            ProtocolScanner(
                proxy_url="http://127.0.0.1",
                safe_harbor_headers={"X-Bounty": "ok"},
            )
        with self.assertRaises(ToolSafetyError):
            ProtocolScanner(
                proxy_url="ftp://127.0.0.1:8080",
                safe_harbor_headers={"X-Bounty": "ok"},
            )
        # Injected fetcher bypasses live transport requirements.
        scanner = ProtocolScanner(http_fetcher=lambda *a, **k: (0, {}, ""), throttle_seconds=0.0)
        self.assertIsInstance(scanner, ProtocolScanner)

    def test_live_proxy_ignores_no_proxy_environment(self) -> None:
        seen_paths: list[str] = []

        class ProxyHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                seen_paths.append(self.path)
                body = b"proxied-ok"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format, *args):  # noqa: A002
                return

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), ProxyHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            proxy_url = f"http://127.0.0.1:{server.server_address[1]}"
            with mock.patch.dict(
                os.environ,
                {"NO_PROXY": "*", "no_proxy": "*"},
                clear=False,
            ):
                fetcher = ProtocolScanner._proxied_fetcher(proxy_url)
                status, _headers, body = fetcher(
                    "http://proxy-check.invalid/path",
                    headers={"X-Test": "1"},
                )
            self.assertEqual(status, 200)
            self.assertEqual(body, "proxied-ok")
            self.assertTrue(seen_paths)
            self.assertIn("proxy-check.invalid", seen_paths[0])
        finally:
            server.shutdown()
            server.server_close()

    def test_scope_eligibility_and_stale_program_fail_closed(self) -> None:
        rec = _Recorder(lambda call: (200, {}, "ok"))
        scanner = ProtocolScanner(http_fetcher=rec, throttle_seconds=0.0)

        with self.assertRaises(ToolSafetyError):
            scanner.scan("https://evil.other.com", program=self.program)
        with self.assertRaises(ToolSafetyError):
            scanner.scan_host("evil.other.com", program=self.program)
        with self.assertRaises(ToolSafetyError):
            scanner.scan_origin("https://evil.other.com", program=self.program)
        with self.assertRaises(ToolSafetyError):
            scanner.check_security_headers("https://evil.other.com", program=self.program)
        for unsafe_url in (
            "https://" + "user:pass@" + "app.acme.com/",
            "https://app.acme.com:8443/",
            "https://app.acme.com/#fragment",
            "https://app.acme.com/ bad",
            "http://app.acme.com/",
            "https://app.acme.com/../secret",
            "https://app.acme.com/api/%2e%2e/secret",
            "https://app.acme.com/api//x",
            "https://app.acme.com/api;param/",
            "https://app.acme.com/api\\x/",
        ):
            with self.assertRaises(ToolSafetyError, msg=unsafe_url):
                scanner.scan(unsafe_url, program=self.program)
        self.assertEqual(rec.calls, [])

        no_active = _make_program(assets=(_asset(),), allow_active_testing=False)
        with self.assertRaises(ToolSafetyError):
            scanner.scan("https://app.acme.com", program=no_active)
        self.assertEqual(rec.calls, [])

        stale = _make_program(
            assets=(_asset(),), verified_at=utc_now() - timedelta(hours=30)
        )
        with self.assertRaises(ToolSafetyError):
            scanner.scan_origin("https://app.acme.com", program=stale)

        future = _make_program(
            assets=(_asset(),), verified_at=utc_now() + timedelta(hours=1)
        )
        with self.assertRaises(ToolSafetyError):
            scanner.scan("https://app.acme.com", program=future)

        unpaid = _make_program(assets=(_asset(),), cash_paying=False)
        with self.assertRaises(ToolSafetyError):
            scanner.scan("https://app.acme.com", program=unpaid)

        no_evidence = _make_program(assets=(_asset(),), policy_evidence="")
        with self.assertRaises(ToolSafetyError):
            scanner.scan("https://app.acme.com", program=no_evidence)

        closed = _make_program(assets=(_asset(),), submission_state="closed")
        with self.assertRaises(ToolSafetyError):
            scanner.scan("https://app.acme.com", program=closed)

        no_tz = _make_program(
            assets=(_asset(),), verified_at=utc_now().replace(tzinfo=None)
        )
        with self.assertRaises(ToolSafetyError):
            scanner.scan("https://app.acme.com", program=no_tz)

    def test_out_of_scope_candidate_paths_are_skipped_without_requests(self) -> None:
        scoped_program = _make_program(assets=(_asset(paths=("/api/",)),))
        rec = _Recorder(lambda call: (404, {}, ""))
        scanner = ProtocolScanner(http_fetcher=rec, throttle_seconds=0.0)

        # Root asset path is out of scope for a /api/-only program.
        with self.assertRaises(ToolSafetyError):
            scanner.scan("https://app.acme.com/", program=scoped_program)
        self.assertEqual(rec.calls, [])

        scanner.scan("https://app.acme.com/api", program=scoped_program)
        requested_paths = {_path(call["url"]) for call in rec.calls}
        for path in SECURITY_TXT_PATHS + OIDC_PATHS:
            self.assertNotIn(path, requested_paths)
        self.assertNotIn("/openapi.json", requested_paths)
        for path in requested_paths:
            self.assertTrue(path == "/api" or path.startswith("/api/"), path)

        # A candidate path excluded by scope is not requested even when base is in scope.
        excluded_program = _make_program(
            assets=(_asset(paths=("/",), excluded_paths=("/graphql",)),)
        )
        rec_ex = _Recorder(lambda call: (404, {}, ""))
        ProtocolScanner(http_fetcher=rec_ex, throttle_seconds=0.0).check_graphql_introspection(
            "https://app.acme.com", program=excluded_program, allow_post=True
        )
        requested_ex = {_path(call["url"]) for call in rec_ex.calls}
        self.assertNotIn("/graphql", requested_ex)
        self.assertIn("/api/graphql", requested_ex)

    def test_safe_harbor_headers_on_all_get_and_post_and_post_rules(self) -> None:
        safe = {
            "X-Bounty": "safe-token-123",
            "X-Case-Sensitive": "SAFE",
            "Accept": "application/safe+json",
        }

        secure_base_headers = {
            "Strict-Transport-Security": "max-age=63072000",
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "geolocation=()",
            "Cross-Origin-Opener-Policy": "same-origin",
            "Server": "nginx",
        }

        def handler(call):
            if call["method"] == "POST" and call["url"] == "https://app.acme.com/graphql":
                return _graphql_ok()
            if call["method"] == "GET" and call["url"] == "https://app.acme.com":
                return 200, secure_base_headers, "ok"
            return 404, {}, ""

        rec = _Recorder(handler)
        scanner = ProtocolScanner(
            http_fetcher=rec, safe_harbor_headers=safe, throttle_seconds=0.0
        )
        findings = scanner.scan(
            "https://app.acme.com", program=self.program, allow_post=True
        )
        self.assertEqual([f["kind"] for f in findings], ["graphql-introspection"])
        self.assertTrue(any(call["method"] == "POST" for call in rec.calls))
        self.assertTrue(any(call["method"] == "GET" for call in rec.calls))
        for call in rec.calls:
            lower = {k.lower(): v for k, v in call["headers"].items()}
            self.assertEqual(lower.get("x-bounty"), "safe-token-123")
            self.assertEqual(lower.get("x-case-sensitive"), "SAFE")
            # Safe-harbor Accept wins case-insensitively over probe Accept.
            self.assertEqual(lower.get("accept"), "application/safe+json")
        post_calls = [call for call in rec.calls if call["method"] == "POST"]
        for call in post_calls:
            lower = {k.lower(): v for k, v in call["headers"].items()}
            self.assertEqual(lower.get("content-type"), "application/json")

        # Safe harbor supplying Content-Type is not overridden by POST probe header.
        rec_ct = _Recorder(handler)
        scanner_ct = ProtocolScanner(
            http_fetcher=rec_ct,
            safe_harbor_headers={"Content-Type": "application/safe+json"},
            throttle_seconds=0.0,
        )
        scanner_ct.check_graphql_introspection(
            "https://app.acme.com", program=self.program, allow_post=True
        )
        for call in rec_ct.calls:
            if call["method"] == "POST":
                lower = {k.lower(): v for k, v in call["headers"].items()}
                self.assertEqual(lower.get("content-type"), "application/safe+json")

        # allow_post=False sends zero POSTs.
        rec_no_post = _Recorder(lambda call: (200, {}, json.dumps({"errors": [{"message": "no"}]})))
        ProtocolScanner(http_fetcher=rec_no_post, throttle_seconds=0.0).scan(
            "https://app.acme.com", program=self.program, allow_post=False
        )
        self.assertFalse(any(call["method"] == "POST" for call in rec_no_post.calls))

    def test_findings_never_leak_secrets_contacts_or_cookie_values(self) -> None:
        secret = "SUPER_SECRET_SHOULD_NOT_LEAK_" + "98765"

        def handler(call):
            path = _path(call["url"])
            if not path or path == "/":
                return (
                    200,
                    {
                        "Server": f"nginx/{secret}",
                        "Set-Cookie": f"sid={secret}; Path=/",
                        "Authorization": f"Bearer {secret}",
                    },
                    secret,
                )
            if path == "/openapi.json":
                return (
                    200,
                    {},
                    json.dumps(
                        {
                            "openapi": "3.1.0",
                            "info": {"title": "API", "description": secret},
                            "paths": {"/x": {"description": secret}},
                        }
                    ),
                )
            if path == "/.well-known/security.txt":
                return (
                    200,
                    {},
                    f"Contact: mailto:{secret}@acme.com\nExpires: 2035-01-01T00:00:00Z\n",
                )
            if path == "/.well-known/openid-configuration":
                return (
                    200,
                    {},
                    json.dumps(
                        {
                            "issuer": f"https://{secret}@issuer.acme.com/?q={secret}",
                            "token_endpoint": f"https://issuer.acme.com/{secret}",
                        }
                    ),
                )
            if path == "/graphql":
                return (
                    200,
                    {},
                    json.dumps(
                        {
                            "data": {
                                "__schema": {
                                    "queryType": {"name": "Query"},
                                    "types": [{"name": "Query", "kind": "OBJECT"}],
                                }
                            }
                        }
                    ),
                )
            return 404, {}, ""

        rec = _Recorder(handler)
        scanner = ProtocolScanner(
            http_fetcher=rec,
            safe_harbor_headers={"Authorization": f"Bearer {secret}"},
            throttle_seconds=0.0,
        )
        findings = scanner.scan("https://app.acme.com", program=self.program)
        self.assertTrue(findings)
        serialized = json.dumps(findings)
        self.assertNotIn(secret, serialized)
        self.assertNotIn("Bearer", serialized)

        token = "ghp_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"

        def token_handler(call):
            if _path(call["url"]) == "/openapi.json":
                return (
                    200,
                    {},
                    json.dumps(
                        {
                            "openapi": "3.0.3",
                            "info": {"title": f"API {token}"},
                            "paths": {"/x": {}},
                        }
                    ),
                )
            return 404, {}, ""

        token_findings = ProtocolScanner(
            http_fetcher=_Recorder(token_handler), throttle_seconds=0.0
        ).scan("https://app.acme.com", program=self.program)
        token_serialized = json.dumps(token_findings)
        self.assertNotIn(token, token_serialized)
        self.assertIn("[REDACTED:GITHUB_TOKEN]", token_serialized)


if __name__ == "__main__":
    unittest.main()
