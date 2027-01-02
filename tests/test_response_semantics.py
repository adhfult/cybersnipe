"""Offline tests for the bounded response-semantics classifier."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from bounty_hunter.discovery.response_semantics import (  # noqa: E402
    MAX_BODY_BYTES,
    classify_auth_flow,
    classify_cors,
    classify_error,
    classify_graphql,
    classify_response,
    classify_rest_list,
    semantic_fingerprint,
    size_bucket,
)


def _json_headers() -> dict[str, str]:
    return {"Content-Type": "application/json"}


def _const(value: str) -> str:
    return "X" + value


class GraphQLTests(unittest.TestCase):
    def test_data_null_errors_only_and_error_paths(self) -> None:
        body = json.dumps(
            {
                "data": None,
                "errors": [
                    {
                        "message": "Forbidden for record",
                        "path": ["record", "email"],
                        "extensions": {"code": "FORBIDDEN"},
                    },
                    {
                        "message": "Field owner-secret-aad3 failed",
                        "path": ["record", "owner"],
                    },
                ],
            }
        )
        summary = classify_graphql(
            200, _json_headers(), body, extra_secrets=["owner-secret-aad3"]
        )
        self.assertEqual(summary["kind"], "graphql")
        self.assertIn("data_null", summary["semantics"])
        self.assertIn("errors_only", summary["semantics"])
        self.assertEqual(summary["error_class"], "authorization")
        self.assertEqual(summary["error_paths"], ["record.email", "record.owner"])
        self.assertEqual(summary["error_codes"], ["FORBIDDEN"])
        self.assertFalse(summary["data_present"])
        self.assertIsNone(summary["record_count"])
        # Raw messages and extra secrets are never stored.
        dumped = json.dumps(summary)
        self.assertNotIn("Forbidden for record", dumped)
        self.assertNotIn("owner-secret-aad3", dumped)

    def test_data_object_data_list_field_nulls_and_sensitive_names(self) -> None:
        object_summary = classify_graphql(
            200,
            _json_headers(),
            json.dumps(
                {
                    "data": {
                        "record": {
                            "id": "rec-1",
                            "owner": "owner-a",
                            "email": "a@b.test",
                            "phone": None,
                        }
                    }
                }
            ),
        )
        self.assertIn("data_object", object_summary["semantics"])
        self.assertIn("field_level_nulls", object_summary["semantics"])
        self.assertIn("email", object_summary["sensitive_fields"])
        self.assertIn("phone", object_summary["sensitive_fields"])
        self.assertEqual(object_summary["null_fields"], ["record.phone"])
        self.assertTrue(object_summary["data_present"])
        self.assertNotIn("a@b.test", json.dumps(object_summary))

        list_summary = classify_graphql(
            200,
            _json_headers(),
            json.dumps({"data": {"items": [{"id": "1", "owner": "owner-a"}]}}),
        )
        self.assertIn("data_list", list_summary["semantics"])
        self.assertEqual(list_summary["record_count"], 1)
        self.assertTrue(list_summary["data_present"])

        empty_summary = classify_graphql(
            200, _json_headers(), json.dumps({"data": {"items": []}})
        )
        self.assertIn("data_empty_list", empty_summary["semantics"])
        self.assertEqual(empty_summary["record_count"], 0)
        self.assertFalse(empty_summary["data_present"])

    def test_partial_data_with_errors_and_malformed_json(self) -> None:
        partial = classify_graphql(
            200,
            _json_headers(),
            json.dumps(
                {
                    "data": {"publicInfo": {"title": "Public"}, "privateRecord": None},
                    "errors": [
                        {
                            "message": "Forbidden",
                            "path": ["privateRecord"],
                            "extensions": {"code": "FORBIDDEN"},
                        }
                    ],
                }
            ),
        )
        self.assertIn("partial_data_with_errors", partial["semantics"])
        self.assertIn("field_level_nulls", partial["semantics"])
        self.assertTrue(partial["data_present"])
        self.assertTrue(partial["graphql"]["partial"])
        self.assertEqual(partial["error_paths"], ["privateRecord"])

        malformed = classify_graphql(200, _json_headers(), '{"data": {"record":')
        self.assertEqual(malformed["error_class"], "parser")
        self.assertIn("malformed_json", malformed["semantics"])
        self.assertFalse(malformed["data_present"])

    def test_fingerprint_is_value_independent(self) -> None:
        one = classify_graphql(
            200,
            _json_headers(),
            json.dumps({"data": {"record": {"id": "1", "owner": "owner-a"}}}),
        )
        two = classify_graphql(
            200, _json_headers(), json.dumps({"data": {"record": {"id": "2", "owner": "owner-b"}}})
        )
        self.assertEqual(one["fingerprint"], two["fingerprint"])
        self.assertEqual(one["fingerprint"], semantic_fingerprint(one))


class RestListTests(unittest.TestCase):
    def test_top_level_and_envelope_lists_empty_and_own(self) -> None:
        top = classify_response(
            200,
            _json_headers(),
            json.dumps([{"id": "1", "owner": "owner-a"}]),
            owner_markers=["owner-a"],
        )
        self.assertEqual(top["kind"], "rest_list")
        self.assertIn("own_records", top["semantics"])
        self.assertEqual(top["record_count"], 1)

        enveloped = classify_response(
            200,
            _json_headers(),
            json.dumps({"data": {"results": [{"id": "1", "owner": "owner-a"}], "total": 1}}),
            expected_owner_label="owner-a",
            expected_total=1,
        )
        self.assertEqual(enveloped["kind"], "rest_list")
        self.assertEqual(enveloped["record_count"], 1)
        self.assertEqual(enveloped["owner_presence"]["own_records"], 1)
        self.assertFalse(enveloped["pagination"]["total_mismatch"])

        edges = classify_rest_list(
            200,
            _json_headers(),
            json.dumps({"edges": [{"node": {"id": "1"}}, {"node": {"id": "2"}}]}),
        )
        self.assertEqual(edges["record_count"], 2)
        self.assertEqual(edges["list_key"], "edges")

        empty_top = classify_rest_list(200, _json_headers(), "[]")
        self.assertIn("empty_list", empty_top["semantics"])
        self.assertEqual(empty_top["record_count"], 0)
        self.assertFalse(empty_top["data_present"])

        empty_envelope = classify_rest_list(200, _json_headers(), '{"items": []}')
        self.assertIn("empty_list", empty_envelope["semantics"])

    def test_other_owner_public_sample_shared_and_guest_markers(self) -> None:
        body = json.dumps(
            {
                "items": [
                    {"id": "1", "owner": "owner-a"},
                    {"id": "2", "owner": "owner-b"},
                    {"id": "3", "owner": "owner-a", "is_public": True},
                    {"id": "4", "owner": "owner-a", "is_sample": True},
                    {"id": "5", "owner": "owner-a", "is_shared": True},
                    {"id": "6", "owner": "owner-a", "role": "guest"},
                ],
                "total": 6,
            }
        )
        summary = classify_rest_list(
            200,
            _json_headers(),
            body,
            owner_markers=["owner-a"],
            other_owner_markers=["owner-b"],
            expected_total=6,
        )
        presence = summary["owner_presence"]
        self.assertEqual(presence["own_records"], 5)
        self.assertEqual(presence["other_owner_markers"], 1)
        self.assertEqual(presence["public_records"], 1)
        self.assertEqual(presence["sample_records"], 1)
        self.assertEqual(presence["shared_records"], 1)
        self.assertEqual(presence["guest_records"], 1)
        semantics = set(summary["semantics"])
        for expected in (
            "non_empty_list",
            "own_records",
            "other_owner_markers",
            "public_records",
            "sample_records",
            "shared_records",
            "guest_records",
        ):
            self.assertIn(expected, semantics)
        self.assertEqual(summary["record_count"], 6)

    def test_pagination_total_mismatch_and_next_hint(self) -> None:
        mismatch = classify_rest_list(
            200, _json_headers(), json.dumps({"items": [{"id": "1"}], "total": 5})
        )
        self.assertTrue(mismatch["pagination"]["total_mismatch"])
        self.assertIn("pagination_total_mismatch", mismatch["semantics"])

        next_hint = classify_rest_list(
            200,
            _json_headers(),
            json.dumps({"items": [{"id": "1"}], "total": 5, "next": "/items?page=2"}),
        )
        self.assertFalse(next_hint["pagination"]["total_mismatch"])
        self.assertTrue(next_hint["pagination"]["has_next"])

        expected_mismatch = classify_rest_list(
            200,
            _json_headers(),
            json.dumps({"items": [{"id": "1"}], "total": 1}),
            expected_total=3,
        )
        self.assertTrue(expected_mismatch["pagination"]["total_mismatch"])

        meta = classify_rest_list(
            200,
            _json_headers(),
            json.dumps(
                {
                    "items": [{"id": "1"}],
                    "meta": {"page": 1, "page_size": 1, "total": 2, "total_mismatch": True},
                }
            ),
        )
        # meta.total=2, has page hint, total > count -> next page allowed, no mismatch
        self.assertFalse(meta["pagination"]["total_mismatch"])

    def test_huge_body_is_bounded_and_salvaged(self) -> None:
        huge = (
            '{"items":['
            + ",".join(
                json.dumps({"id": str(i), "owner": "owner-a", "email": f"u{i}@x.test"})
                for i in range(4000)
            )
            + "]}"
        )
        self.assertGreater(len(huge), MAX_BODY_BYTES)
        summary = classify_response(
            200,
            _json_headers(),
            huge,
            owner_markers=["owner-a"],
            max_body_bytes=2048,
        )
        self.assertEqual(summary["kind"], "rest_list")
        self.assertTrue(summary["truncated"])
        self.assertGreater(summary["response_bytes"], MAX_BODY_BYTES)
        self.assertGreater(summary["record_count"], 0)
        self.assertEqual(summary["semantics"][0], "non_empty_list")
        self.assertLess(len(json.dumps(summary)), 4000)
        self.assertNotIn("u3999@x.test", json.dumps(summary))
        self.assertEqual(summary["size_bucket"], size_bucket(summary["response_bytes"]))

    def test_malformed_and_non_json_lists(self) -> None:
        malformed = classify_rest_list(200, _json_headers(), '{"items": [')
        self.assertEqual(malformed["error_class"], "parser")
        self.assertIn("not_a_list", malformed["semantics"])

        not_list = classify_rest_list(200, _json_headers(), '{"ok": true}')
        self.assertIn("not_a_list", not_list["semantics"])

        text = classify_rest_list(200, {"Content-Type": "text/plain"}, "hello")
        self.assertIn("not_a_list", text["semantics"])
        self.assertFalse(text["data_present"])


class ErrorTests(unittest.TestCase):
    def test_error_classes(self) -> None:
        validation = classify_error(
            400, _json_headers(), json.dumps({"error": "invalid field value"})
        )
        self.assertEqual(validation["error_class"], "validation")
        self.assertIn("validation_error", validation["semantics"])

        auth = classify_error(403, _json_headers(), json.dumps({"detail": "Forbidden"}))
        self.assertEqual(auth["error_class"], "authorization")

        not_found = classify_error(
            404, {"Content-Type": "text/plain"}, "Record does not exist"
        )
        self.assertEqual(not_found["error_class"], "not_found")

        parser = classify_error(200, _json_headers(), '{"broken":')
        self.assertEqual(parser["error_class"], "parser")
        self.assertIn("malformed_json", parser["semantics"])

        normalized = classify_response(
            200, _json_headers(), json.dumps({"error": "invalid id", "id": "synthetic-x"})
        )
        self.assertEqual(normalized["kind"], "error")
        self.assertEqual(normalized["error_class"], "validation")

    def test_reflected_input_only_is_not_data(self) -> None:
        marker = "BH-REFLECT-9911"
        summary = classify_response(
            400,
            _json_headers(),
            json.dumps({"error": "invalid id", "id": marker}),
            url="https://app.acme.com/api/records/x",
            request_inputs=[marker],
        )
        self.assertEqual(summary["kind"], "error")
        self.assertTrue(summary["reflected_input"])
        self.assertTrue(summary["reflected_only"])
        self.assertFalse(summary["data_present"])
        self.assertEqual(summary["fields"], [])
        self.assertEqual(summary["record_count"], 0)
        self.assertIn("reflected_input_only", summary["semantics"])
        self.assertNotIn(marker, json.dumps(summary["semantics"]))

        text_reflection = classify_response(
            400,
            {"Content-Type": "text/plain"},
            f"Invalid record: {marker}",
            request_inputs=[marker],
        )
        self.assertTrue(text_reflection["reflected_only"])
        self.assertFalse(text_reflection["data_present"])

        real_data = classify_response(
            200,
            _json_headers(),
            json.dumps({"id": marker, "data": {"email": "real@x.test"}}),
            request_inputs=[marker],
        )
        self.assertFalse(real_data["reflected_only"])
        self.assertIn("email", real_data["sensitive_fields"])
        self.assertTrue(real_data["data_present"])


class AuthFlowTests(unittest.TestCase):
    def test_approved_and_external_redirects_redact_code_and_state(self) -> None:
        approved = classify_auth_flow(
            302,
            {"Location": "https://app.acme.com/cb?code=AUTHCODE-SECRET-1&state=STATE-SECRET-2"},
            "",
            request_url="https://app.acme.com/oauth/authorize",
            approved_hosts=["app.acme.com"],
        )
        self.assertEqual(approved["kind"], "auth_flow")
        self.assertIn("redirect_approved_host", approved["semantics"])
        self.assertIn("code_issued", approved["semantics"])
        self.assertTrue(approved["redirect"]["approved_host"])
        self.assertFalse(approved["redirect"]["external_host"])
        self.assertTrue(approved["redirect"]["query_redacted"])
        dumped = json.dumps(approved)
        for secret in ("AUTHCODE-SECRET-1", "STATE-SECRET-2"):
            self.assertNotIn(secret, dumped)

        external = classify_auth_flow(
            302,
            {"Location": "https://evil.example/cb?access_token=TOKEN-SECRET-3&state=S4"},
            "",
            request_url="https://app.acme.com/oauth/authorize",
            approved_hosts=["app.acme.com"],
        )
        self.assertIn("redirect_external_host", external["semantics"])
        self.assertIn("token_issued", external["semantics"])
        self.assertTrue(external["redirect"]["external_host"])
        self.assertNotIn("TOKEN-SECRET-3", json.dumps(external))

        no_code = classify_auth_flow(
            302,
            {"Location": "https://app.acme.com/login"},
            "",
            request_url="https://app.acme.com/oauth/authorize",
            approved_hosts=["app.acme.com"],
        )
        self.assertIn("code_not_issued", no_code["semantics"])
        self.assertNotIn("code_issued", no_code["semantics"])

    def test_consent_and_error_pages(self) -> None:
        consent_html = (
            "<html><title>Authorize Acme</title><form method='post'>"
            "<p>Allow access to your profile</p>"
            "<button name='consent' value='approve'>Authorize</button>"
            "</form></html>"
        )
        consent = classify_auth_flow(
            200,
            {"Content-Type": "text/html"},
            consent_html,
            request_url="https://app.acme.com/oauth/authorize",
            approved_hosts=["app.acme.com"],
        )
        self.assertIn("consent_page", consent["semantics"])
        self.assertTrue(consent["auth"]["consent_page"])
        self.assertFalse(consent["auth"]["code_issued"])

        error_page = classify_auth_flow(
            200,
            {"Content-Type": "text/html"},
            "<html><p>Access denied</p></html>",
            request_url="https://app.acme.com/oauth/authorize",
            approved_hosts=["app.acme.com"],
        )
        self.assertIn("error_page", error_page["semantics"])
        self.assertEqual(error_page["error_class"], "authorization")

        error_redirect = classify_auth_flow(
            302,
            {"Location": "https://app.acme.com/cb?error=access_denied&code=SHOULD-REDACT"},
            "",
            request_url="https://app.acme.com/oauth/authorize",
            approved_hosts=["app.acme.com"],
        )
        self.assertIn("error_page", error_redirect["semantics"])
        self.assertNotIn("SHOULD-REDACT", json.dumps(error_redirect))

    def test_token_json_issues_token_but_stores_no_value(self) -> None:
        summary = classify_response(
            200,
            _json_headers(),
            json.dumps({"access_token": "TOKEN-VALUE-SECRET", "token_type": "Bearer"}),
            url="https://app.acme.com/oauth/token",
        )
        self.assertEqual(summary["kind"], "auth_flow")
        self.assertTrue(summary["auth"]["token_issued"])
        self.assertIn("code_not_issued", summary["semantics"])
        self.assertFalse(summary["auth"]["code_value_stored"])
        self.assertNotIn("TOKEN-VALUE-SECRET", json.dumps(summary))


class CorsTests(unittest.TestCase):
    def test_preflight_allowed_and_denied(self) -> None:
        allowed = classify_cors(
            204,
            {
                "Access-Control-Allow-Origin": "https://app.acme.com",
                "Access-Control-Allow-Methods": "GET, POST",
                "Access-Control-Allow-Headers": "Authorization, X-Test",
                "Access-Control-Allow-Credentials": "true",
                "Vary": "Origin",
            },
            "",
            method="OPTIONS",
            request_origin="https://app.acme.com",
            request_headers={
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "authorization, x-test",
            },
        )
        self.assertEqual(allowed["kind"], "cors")
        self.assertIn("preflight_allowed", allowed["semantics"])
        self.assertIn("credentials_allowed", allowed["semantics"])
        self.assertIn("vary_present", allowed["semantics"])
        self.assertIn("vary_origin_present", allowed["semantics"])

        denied = classify_cors(
            204,
            {
                "Access-Control-Allow-Origin": "https://app.acme.com",
                "Access-Control-Allow-Methods": "GET",
                "Access-Control-Allow-Headers": "Authorization",
                "Vary": "Accept-Encoding",
            },
            "",
            method="OPTIONS",
            request_origin="https://app.acme.com",
            request_headers={
                "Access-Control-Request-Method": "DELETE",
                "Access-Control-Request-Headers": "authorization, x-forbidden",
            },
        )
        self.assertIn("preflight_denied", denied["semantics"])
        self.assertNotIn("preflight_allowed", denied["semantics"])
        self.assertIn("vary_present", denied["semantics"])
        self.assertNotIn("vary_origin_present", denied["semantics"])

    def test_actual_response_credentials_cacheability_and_wildcard_conflict(self) -> None:
        actual = classify_cors(
            200,
            {
                "Access-Control-Allow-Origin": "https://app.acme.com",
                "Access-Control-Allow-Credentials": "true",
                "Cache-Control": "public, max-age=120",
            },
            json.dumps({"email": "a@b.test"}),
            method="GET",
            request_origin="https://app.acme.com",
            authenticated=True,
        )
        self.assertIn("actual_allowed", actual["semantics"])
        self.assertIn("credentials_allowed", actual["semantics"])
        self.assertIn("cors_reflected_origin", actual["semantics"])
        self.assertIn("cacheable_authenticated_response", actual["semantics"])
        self.assertTrue(actual["cors"]["cacheable_authenticated_response"])

        wildcard = classify_cors(
            200,
            {
                "Access-Control-Allow-Origin": "*",
                "Access-Control-Allow-Credentials": "true",
                "Cache-Control": "no-store",
            },
            "",
            method="GET",
            request_origin="https://evil.example",
            authenticated=True,
        )
        self.assertIn("allow_origin_wildcard", wildcard["semantics"])
        self.assertIn("credentials_wildcard_conflict", wildcard["semantics"])
        self.assertNotIn("credentials_allowed", wildcard["semantics"])
        self.assertNotIn("cacheable_authenticated_response", wildcard["semantics"])

        evil_reflection = classify_cors(
            200,
            {
                "Access-Control-Allow-Origin": "https://evil.example",
                "Access-Control-Allow-Credentials": "true",
                "Vary": "Origin",
            },
            "",
            method="GET",
            request_origin="https://evil.example",
            authenticated=True,
        )
        self.assertIn("cors_reflected_origin", evil_reflection["semantics"])
        self.assertIn("credentials_allowed", evil_reflection["semantics"])
        self.assertNotIn("cacheable_authenticated_response", evil_reflection["semantics"])


class GenericClassifierTests(unittest.TestCase):
    def test_dispatch_and_no_raw_body_or_secret_leakage(self) -> None:
        secret_body = json.dumps(
            {
                "id": "rec-1",
                "owner": "owner-a",
                "email": "victim@example.test",
                "token": "ghp_" "abcdefghijklmnopqrstuvwxyz1234567890",
                "session": "raw-session-value",
            }
        )
        summary = classify_response(
            200,
            _json_headers(),
            secret_body,
            url="https://app.acme.com/api/me",
            owner_markers=["owner-a"],
            extra_secrets=["owner-a-secret-value"],
        )
        self.assertEqual(summary["kind"], "json_object")
        self.assertIn("email", summary["sensitive_fields"])
        dumped = json.dumps(summary)
        for forbidden in (
            "victim@example.test",
            "ghp_" "abcdefghijklmnopqrstuvwxyz1234567890",
            "raw-session-value",
            "owner-a-secret-value",
        ):
            self.assertNotIn(forbidden, dumped)
        self.assertNotIn("body", summary)

        text = classify_response(200, {"Content-Type": "text/html"}, "<html>ok</html>")
        self.assertEqual(text["kind"], "text")
        self.assertIn("non_json_text", text["semantics"])

        empty = classify_response(204, {}, "")
        self.assertEqual(empty["kind"], "text")
        self.assertIn("empty_body", empty["semantics"])

        malformed = classify_response(200, _json_headers(), '{"id": ')
        self.assertEqual(malformed["kind"], "error")
        self.assertEqual(malformed["error_class"], "parser")

    def test_bounded_options_and_size_buckets(self) -> None:
        self.assertEqual(size_bucket(0), "0")
        self.assertEqual(size_bucket(10), "1-256")
        self.assertEqual(size_bucket(500), "257-1024")
        self.assertEqual(size_bucket(4000), "1025-8192")
        self.assertEqual(size_bucket(20000), "8193-65536")
        self.assertEqual(size_bucket(999999), "65537+")

        big = "A" * 500
        summary = classify_response(
            200,
            {"Content-Type": "text/plain"},
            big,
            max_body_bytes=16,
            max_fields=1,
        )
        # max_body_bytes is clamped to at least 256 bytes.
        self.assertEqual(summary["response_bytes"], 500)
        self.assertTrue(summary["truncated"])
        self.assertLess(len(json.dumps(summary)), 1000)

        small = classify_response(
            200, {"Content-Type": "text/plain"}, "A" * 200, max_body_bytes=16
        )
        self.assertFalse(small["truncated"])
        self.assertEqual(small["response_bytes"], 200)

        # Fingerprints are deterministic and status-independent for same semantics.
        first = classify_response(200, _json_headers(), json.dumps({"id": "1"}))
        second = classify_response(201, _json_headers(), json.dumps({"id": "2"}))
        self.assertEqual(first["fingerprint"], second["fingerprint"])
        self.assertNotEqual(
            first["fingerprint"],
            classify_response(
                200, _json_headers(), json.dumps({"id": "1", "email": "a@b.test"})
            )["fingerprint"],
        )


if __name__ == "__main__":
    unittest.main()
