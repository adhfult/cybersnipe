"""Offline tests for deterministic mass-assignment / JSON-merge guardrails."""

from __future__ import annotations

import json
import sys
import threading
import unittest
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from bounty_hunter.discovery.mass_assignment import (  # noqa: E402
    CleanupResult,
    MassAssignmentError,
    MassAssignmentPolicy,
    MassAssignmentTester,
    MassAssignmentVariant,
    PolicyViolation,
    build_field_inventory,
    build_request_payload,
    diff_state,
    evaluate_variant,
    extract_form_fields,
    extract_graphql_schema_fields,
    extract_js_fields,
    extract_json_object_keys,
    extract_openapi_fields,
    generate_variants,
    redact_evidence,
)
from bounty_hunter.tools.sdk.base import ToolSafetyError  # noqa: E402


def _grant(**overrides):
    now = datetime.now(timezone.utc)
    grant = {
        "owner_approved": True,
        "program_key": "hackerone:acme",
        "expires_at": (now + timedelta(hours=2)).isoformat(),
    }
    grant.update(overrides)
    return grant


def _live_policy(**overrides):
    data = {
        "mode": "live",
        "owner_approved": True,
        "grant": _grant(),
        "min_interval": 0.0,
        "max_requests": 10,
    }
    data.update(overrides)
    return MassAssignmentPolicy(**data)


class InventoryTests(unittest.TestCase):
    def test_extract_all_sources_and_inventory(self):
        html = '<form><input name="display_name"><input name=\'role\'><textarea name=tenant_id></textarea></form>'
        js = 'const payload = {"role": "user", "is_admin": false}; fd.append("bio", "x"); if (x) { return y; }'
        openapi = {
            "paths": {
                "/users": {
                    "post": {
                        "parameters": [{"name": "owner_id", "in": "query"}],
                        "requestBody": {
                            "content": {"application/json": {"schema": {"properties": {"email": {}, "role": {}}}}}
                        },
                    }
                }
            }
        }
        graphql = {
            "data": {
                "__schema": {
                    "types": [
                        {"name": "UserInput", "kind": "INPUT_OBJECT", "inputFields": [{"name": "tenant_id"}, {"name": "permissions"}]},
                        {"name": "Mutation", "kind": "OBJECT", "fields": [{"name": "updateUser", "args": [{"name": "input"}]}]},
                    ]
                }
            }
        }
        self.assertEqual(extract_form_fields(html), ("display_name", "role", "tenant_id"))
        self.assertIn("role", extract_js_fields(js))
        self.assertIn("bio", extract_js_fields(js))
        self.assertNotIn("if", extract_js_fields(js))
        self.assertIn("owner_id", extract_openapi_fields(openapi))
        self.assertIn("email", extract_openapi_fields(openapi))
        self.assertIn("tenant_id", extract_graphql_schema_fields(graphql))
        self.assertIn("input", extract_graphql_schema_fields(graphql))
        self.assertEqual(extract_json_object_keys({"a": {"b": 1}, "c": [{"d": 2}]}), ("a", "b", "c", "d"))

        inv = build_field_inventory(html=html, js=js, openapi=openapi, graphql_schema=graphql, json_samples=[{"custom_field": 1}])
        self.assertIn("role", inv.fields)
        self.assertIn("custom_field", inv.fields)
        self.assertIn("owner_id", inv.privileged_fields())
        self.assertIn("html", inv.sources["role"])

    def test_bounds_enforced(self):
        with self.assertRaises(MassAssignmentError):
            extract_form_fields("x" * (262144 + 1))
        with self.assertRaises(MassAssignmentError):
            build_field_inventory(openapi={"paths": {}}, json_samples=[{}] * 21)


class VariantTests(unittest.TestCase):
    def test_variants_harmless_first_and_benign_values(self):
        plan = generate_variants(["role", "is_admin", "tenant_id", "owner_id", "harmless_field"], kind="json")
        self.assertEqual(plan.harmless[0].field, "cs_benign_probe")
        self.assertEqual(plan.harmless[0].phase, "harmless")
        fields = [v.field for v in plan.privileged]
        self.assertEqual(fields, ["role", "is_admin", "tenant_id", "owner_id"])
        for variant in plan.privileged:
            self.assertEqual(variant.phase, "privileged")
            self.assertNotIn(variant.value, ("admin", "root", "superuser"))
        capped = generate_variants(["role", "is_admin", "tenant_id"], max_variants=2)
        self.assertEqual(len(capped.all_variants()), 2)

    def test_request_payloads(self):
        ct, body = build_request_payload("form", "role", "cs_tester_role", base={"name": "a"})
        self.assertIn("application/x-www-form-urlencoded", ct)
        self.assertIn("role=cs_tester_role", body)
        ct, body = build_request_payload("graphql", "tenant_id", "cs-tester-tenant")
        self.assertEqual(ct, "application/json")
        doc = json.loads(body)
        self.assertIn("mutation CsProbe", doc["query"])
        self.assertEqual(doc["variables"]["input"]["tenant_id"], "cs-tester-tenant")
        ct, body = build_request_payload("merge", "cs_merge_probe", "ok")
        self.assertEqual(ct, "application/merge-patch+json")
        self.assertEqual(json.loads(body), {"cs_merge_probe": "ok"})
        with self.assertRaises(MassAssignmentError):
            build_request_payload("xml", "role", "x")


class EvaluationTests(unittest.TestCase):
    def test_ignored_field_is_killed(self):
        ev = evaluate_variant(field_name="role", phase="privileged", status_code=400, response_body="invalid", state_before={"role": "user"}, state_after={"role": "user"})
        self.assertEqual(ev.decision, "killed_false_positive")
        self.assertIn("rejected", ev.reason)
        self.assertTrue(ev.to_tip_fields()["killed_false_positive"])

    def test_echoed_but_ignored_is_killed(self):
        ev = evaluate_variant(
            field_name="role", phase="privileged", status_code=200,
            response_body='{"role": "cs_tester_role"}',
            state_before={"role": "user", "tenant_id": "t1"},
            state_after={"role": "user", "tenant_id": "t1"},
        )
        self.assertEqual(ev.decision, "killed_false_positive")
        self.assertEqual(ev.reason, "echoed_but_ignored")
        tip = ev.to_tip_fields()
        self.assertTrue(tip["echoed"])
        self.assertFalse(tip["reportable"])
        self.assertFalse(tip["state_change"]["changed"])

    def test_accepted_null_or_noop_not_impact(self):
        ev = evaluate_variant(
            field_name="is_admin", phase="privileged", status_code=200, response_body="{}",
            state_before={"is_admin": False}, state_after={"is_admin": False},
        )
        self.assertEqual(ev.decision, "killed_false_positive")
        self.assertEqual(ev.reason, "accepted_without_state_change")

    def test_stored_role_gain_is_reportable(self):
        ev = evaluate_variant(
            field_name="role", phase="privileged", status_code=200, response_body="{}",
            state_before={"role": "user"}, state_after={"role": "admin"},
        )
        self.assertEqual(ev.decision, "reportable")
        self.assertTrue(ev.to_tip_fields()["reportable"])
        self.assertIn("role_gain", ev.note)
        self.assertTrue(ev.state_change.role_gain)

    def test_stored_privileged_field_without_gain_is_half_finding(self):
        ev = evaluate_variant(
            field_name="role", phase="privileged", status_code=200, response_body="{}",
            state_before={"role": "user"}, state_after={"role": "cs_tester_role"},
        )
        self.assertEqual(ev.decision, "half_finding")
        self.assertTrue(ev.to_tip_fields()["half_finding"])

    def test_harmless_stored_field_downgraded(self):
        ev = evaluate_variant(
            field_name="cs_benign_probe", phase="harmless", status_code=200,
            state_before={"cs_benign_probe": None}, state_after={"cs_benign_probe": "cs_probe_ok"},
        )
        self.assertEqual(ev.decision, "downgraded")

    def test_tenant_and_owner_changes_reportable(self):
        tenant = evaluate_variant(
            field_name="tenant_id", phase="privileged", status_code=200,
            state_before={"tenant_id": "t1"}, state_after={"tenant_id": "t2"},
        )
        self.assertEqual(tenant.decision, "reportable")
        self.assertIn("tenant_changed", tenant.note)
        owner = evaluate_variant(
            field_name="owner_id", phase="privileged", status_code=200,
            state_before={"owner_id": "u1"}, state_after={"owner_id": "u2"},
        )
        self.assertEqual(owner.decision, "reportable")
        self.assertIn("owner_changed", owner.note)

    def test_cleanup_failure_downgrades_reportable_and_redacts(self):
        cleanup = CleanupResult(attempted=True, ok=False, detail="cleanup failed token=supersecretvalue")
        ev = evaluate_variant(
            field_name="role", phase="privileged", status_code=200,
            state_before={"role": "user"}, state_after={"role": "admin"}, cleanup=cleanup,
        )
        self.assertEqual(ev.decision, "half_finding")
        self.assertIn("cleanup_failed", ev.reason)
        payload = json.dumps(ev.to_tip_fields())
        self.assertNotIn("supersecretvalue", payload)
        self.assertIn("[REDACTED]", payload)

    def test_redaction_helper(self):
        text = redact_evidence("Authorization: Bearer abcdefghijklmnop Cookie: sessionid=topsecret123")
        self.assertNotIn("abcdefghijklmnop", text)
        self.assertNotIn("topsecret123", text)


class PolicyAndTesterTests(unittest.TestCase):
    def _fetcher(self, recorder, state, *, set_after=None):
        def fetch(url, *, method="GET", headers=None, body=None, timeout=12):
            recorder.append({"url": url, "method": method, "headers": dict(headers or {}), "body": body})
            if set_after:
                state.update(set_after)
            return 200, {"Content-Type": "application/json"}, json.dumps({"ok": True})
        return fetch

    def test_default_policy_is_read_only_and_dry_run_denied(self):
        for policy in (MassAssignmentPolicy(), MassAssignmentPolicy(mode="dry_run")):
            tester = MassAssignmentTester(policy, fetcher=lambda *a, **k: (200, {}, "{}"))
            variant = generate_variants(["role"]).privileged[0]
            with self.assertRaises(PolicyViolation):
                tester.run_variant("https://app.acme.com/users", variant)

    def test_live_without_grant_or_owner_approval_denied(self):
        for policy in (
            _live_policy(grant=None),
            _live_policy(owner_approved=False),
            _live_policy(grant=_grant(owner_approved=False)),
            _live_policy(grant=_grant(expires_at=(datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat())),
        ):
            tester = MassAssignmentTester(policy, fetcher=lambda *a, **k: (200, {}, "{}"))
            with self.assertRaises(PolicyViolation):
                tester.run_variant("https://app.acme.com/users", MassAssignmentVariant("role", "cs_tester_role", "privileged", "role", "test"))

    def test_graphql_mutation_and_state_callback(self):
        calls = []
        state = {"tenant_id": "cs-tenant-original"}
        fetcher = self._fetcher(calls, state, set_after={"tenant_id": "cs-tester-tenant"})
        tester = MassAssignmentTester(_live_policy(), fetcher=fetcher, state_callback=lambda stage: dict(state))
        variant = generate_variants(["tenant_id"], kind="graphql").privileged[0]
        ev = tester.run_variant("https://app.acme.com/graphql", variant, kind="graphql")
        self.assertEqual(ev.decision, "reportable")
        self.assertIn("tenant_changed", ev.note)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["method"], "POST")
        payload = json.loads(calls[0]["body"])
        self.assertEqual(payload["variables"]["input"]["tenant_id"], "cs-tester-tenant")
        self.assertIn("mutation", payload["query"])

    def test_stale_callback_echo_does_not_promote(self):
        calls = []
        state = {"role": "user", "is_admin": False}
        fetcher = lambda url, **kw: (200, {}, '{"role":"cs_tester_role","is_admin":true}')
        tester = MassAssignmentTester(_live_policy(), fetcher=fetcher, state_callback=lambda stage: dict(state))
        ev = tester.run_variant("https://app.acme.com/users", generate_variants(["role"], kind="json").privileged[0])
        self.assertEqual(ev.decision, "killed_false_positive")
        self.assertEqual(ev.reason, "echoed_but_ignored")

    def test_json_merge_requires_merge_grant_and_reversible_field(self):
        variant = MassAssignmentVariant("cs_merge_probe", "owned", "harmless", "harmless", "merge")
        # Live policy without explicit merge grant/flag is denied.
        denied = _live_policy()
        with self.assertRaises(PolicyViolation):
            MassAssignmentTester(denied, fetcher=lambda *a, **k: (200, {}, "{}")).run_merge("https://app.acme.com/profile", "cs_merge_probe", "owned")
        # Explicit merge grant but non-reversible field denied.
        granted = _live_policy(allow_merge=True, merge_granted=True, grant=_grant(merge_granted=True), reversible_tester_fields=("cs_merge_probe",))
        with self.assertRaises(PolicyViolation):
            MassAssignmentTester(granted, fetcher=lambda *a, **k: (200, {}, "{}")).run_merge("https://app.acme.com/profile", "role", "cs_tester_role")
        # Granted reversible tester-owned field works with injected transport.
        calls = []
        state = {"cs_merge_probe": "old"}
        fetcher = self._fetcher(calls, state, set_after={"cs_merge_probe": "owned"})
        tester = MassAssignmentTester(granted, fetcher=fetcher, state_callback=lambda stage: dict(state))
        ev = tester.run_merge("https://app.acme.com/profile", "cs_merge_probe", "owned")
        self.assertEqual(ev.decision, "downgraded")
        self.assertEqual(calls[0]["method"], "PATCH")
        self.assertEqual(calls[0]["headers"]["Content-Type"], "application/merge-patch+json")

    def test_cleanup_failure_and_rate_limit(self):
        state = {"role": "user"}
        def fetch(url, **kw):
            state["role"] = "admin"
            return 200, {}, "{}"
        def bad_cleanup(ctx):
            raise RuntimeError("cleanup token=supersecretvalue")
        tester = MassAssignmentTester(_live_policy(), fetcher=fetch, state_callback=lambda stage: dict(state), cleanup_callback=bad_cleanup)
        ev = tester.run_variant("https://app.acme.com/users", generate_variants(["role"]).privileged[0])
        self.assertEqual(ev.decision, "half_finding")
        self.assertFalse(ev.cleanup.ok)
        self.assertNotIn("supersecretvalue", json.dumps(ev.to_tip_fields()))

        limited = MassAssignmentTester(_live_policy(max_requests=1), fetcher=lambda *a, **k: (200, {}, "{}"))
        v = generate_variants(["role"]).privileged[0]
        limited.run_variant("https://app.acme.com/users", v)
        with self.assertRaises(PolicyViolation):
            limited.run_variant("https://app.acme.com/users", v)

    def test_rate_limit_sleeps_with_injected_sleeper(self):
        sleep_calls = []
        clock_values = iter([0.0, 0.1, 0.6])
        policy = _live_policy(min_interval=1.0, max_requests=2)
        tester = MassAssignmentTester(
            policy, fetcher=lambda *a, **k: (200, {}, "{}"),
            clock=lambda: next(clock_values), sleeper=lambda s: sleep_calls.append(round(s, 3)),
            state_callback=lambda stage: {"role": "user"},
        )
        v = MassAssignmentVariant("role", "cs_tester_role", "privileged", "role", "test")
        tester.run_variant("https://app.acme.com/users", v)
        tester.run_variant("https://app.acme.com/users", v)
        self.assertEqual(len(sleep_calls), 1)
        self.assertGreater(sleep_calls[0], 0.0)

    def test_local_loopback_fixture_server_merge(self):
        received = []

        class Handler(BaseHTTPRequestHandler):
            def do_PATCH(self):  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length).decode("utf-8")
                received.append((self.command, self.path, self.headers.get("Content-Type"), body))
                out = b'{"ok":true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

            def log_message(self, format, *args):  # noqa: A003
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{server.server_address[1]}/profile"
            state = {"cs_merge_probe": "old"}

            def fetch(target, *, method="GET", headers=None, body=None, timeout=12):
                req = urllib.request.Request(target, data=(body or "").encode(), method=method, headers=dict(headers or {}))
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    text = resp.read().decode()
                state["cs_merge_probe"] = "owned"
                return 200, {"Content-Type": "application/json"}, text

            policy = _live_policy(
                allow_merge=True,
                merge_granted=True,
                grant=_grant(merge_granted=True),
                reversible_tester_fields=("cs_merge_probe",),
            )
            tester = MassAssignmentTester(policy, fetcher=fetch, state_callback=lambda stage: dict(state))
            ev = tester.run_merge(url, "cs_merge_probe", "owned")
            self.assertEqual(ev.decision, "downgraded")
            self.assertEqual(received[0][0], "PATCH")
            self.assertEqual(received[0][1], "/profile")
            self.assertEqual(received[0][2], "application/merge-patch+json")
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
