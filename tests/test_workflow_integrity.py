"""Offline tests for the approval-gated workflow-integrity checklist machine."""

from __future__ import annotations

import json
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from bounty_hunter.discovery.workflow_integrity import (  # noqa: E402
    CHECKLIST_KEYS,
    ApprovalRequiredError,
    CleanupRecord,
    ManualApproval,
    StopConditionError,
    WorkflowChecklist,
    WorkflowPolicy,
    WorkflowResources,
    WorkflowSafetyError,
    detect_stop_conditions,
    redact_workflow_text,
    required_checks,
    sanitize_state,
)
from bounty_hunter.tools.sdk.base import ToolSafetyError  # noqa: E402


def _approval(now=None, scope="workflow:wf-1", expires_delta=timedelta(hours=1)):
    current = now or datetime.now(timezone.utc)
    return ManualApproval(
        approved_by="owner@tester.test",
        approval_id="APPROVAL-1",
        scope=scope,
        approved_at=current - timedelta(minutes=5),
        expires_at=None if expires_delta is None else current + expires_delta,
    )


def _resources(*, orders=("order-test-1",), sandbox=True, mailboxes=("tester@owned.test",)):
    return WorkflowResources(
        accounts=("tester@owned.test",),
        mailboxes=mailboxes,
        orders=orders,
        payment_sandbox=sandbox,
    )


def _workflow(request_type="email_change", *, policy=None, approval="default", resources="default", workflow_id="wf-1"):
    policy = policy or WorkflowPolicy(allow_state_changes=True)
    if approval == "default":
        approval = _approval(scope=f"workflow:{workflow_id}")
    if resources == "default":
        resources = _resources()
    return WorkflowChecklist(
        workflow_id=workflow_id,
        request_type=request_type,
        policy=policy,
        approval=approval,
        resources=resources,
    )


def _verify_all(wf, *, skip=None):
    for key in required_checks(wf.request_type):
        if key == skip:
            continue
        wf.verify_item(key, f"verified {key} on tester-owned account")


def _running_wf(request_type="email_change", **kw):
    wf = _workflow(request_type, **kw)
    wf.start()
    wf.record_action("perform tester-owned state change")
    wf.record_confirmation("confirmation code sent to tester@owned.test token=supersecret123")
    wf.set_state_before({"email": "old@owned.test", "account_status": "active"})
    wf.set_state_after({"email": "old@owned.test", "account_status": "active"})
    _verify_all(wf)
    wf.record_cleanup(CleanupRecord(attempted=True, ok=True, detail="removed tester fixture"))
    return wf


class ApprovalAndPolicyTests(unittest.TestCase):
    def test_default_policy_is_non_state_changing(self):
        wf = WorkflowChecklist(workflow_id="wf-default", request_type="email_change")
        ok, reasons = wf.can_run()
        self.assertFalse(ok)
        self.assertIn("state_changes_disabled_default_read_only", reasons)
        self.assertIn("manual_approval_required", reasons)
        self.assertIn("tester_owned_resources_required", reasons)
        with self.assertRaises(ApprovalRequiredError):
            wf.start()
        with self.assertRaises(ApprovalRequiredError):
            wf.mark_runnable()
        with self.assertRaises(WorkflowSafetyError):
            wf.complete()

    def test_manual_approval_required_and_validated(self):
        resources = _resources()
        wf = _workflow(approval=None, resources=resources)
        ok, reasons = wf.can_run()
        self.assertFalse(ok)
        self.assertIn("manual_approval_required", reasons)
        with self.assertRaises(ApprovalRequiredError):
            wf.start()

        now = datetime.now(timezone.utc)
        for approval, expected in (
            (_approval(now=now, expires_delta=timedelta(minutes=-1)), "approval_expired"),
            (_approval(now=now, scope="workflow:other"), "approval_scope_mismatch"),
        ):
            wf = _workflow(approval=approval, resources=resources)
            ok, reasons = wf.can_run(now=now)
            self.assertFalse(ok)
            self.assertIn(f"manual_approval_invalid:{expected}", reasons)

        with self.assertRaises(WorkflowSafetyError):
            ManualApproval(
                approved_by="owner", approval_id="A", scope="*",
                approved_at=datetime(2027, 1, 1, 0, 0, 0),
            )

    def test_tester_owned_resources_required_per_type(self):
        approval = _approval()
        wf = _workflow(resources=None)
        ok, reasons = wf.can_run()
        self.assertFalse(ok)
        self.assertIn("tester_owned_resources_required", reasons)
        empty = WorkflowResources(accounts=(), mailboxes=(), orders=(), payment_sandbox=False)
        wf = _workflow(resources=empty)
        ok, reasons = wf.can_run()
        self.assertIn("tester_owned_account_required", reasons)
        self.assertIn("tester_owned_mailbox_required", reasons)
        payment = _workflow(request_type="payment_return", resources=_resources(orders=(), sandbox=False))
        ok, reasons = payment.can_run()
        self.assertIn("tester_owned_order_required", reasons)
        self.assertIn("payment_sandbox_required", reasons)
        valid = _workflow(request_type="payment_return", approval=approval, resources=_resources())
        self.assertTrue(valid.can_run()[0])

    def test_mark_runnable_and_structured_state_machine(self):
        wf = _workflow(approval=_approval(), resources=_resources())
        self.assertTrue(wf.mark_runnable())
        self.assertEqual(wf.status, "ready")
        wf.start()
        self.assertEqual(wf.status, "running")
        with self.assertRaises(ApprovalRequiredError):
            wf.complete()
        wf2 = _workflow()
        with self.assertRaises(ApprovalRequiredError):
            wf2.complete()


class ChecklistVerificationTests(unittest.TestCase):
    def test_each_verification_item_required_for_completion(self):
        self.assertEqual(set(CHECKLIST_KEYS), set(required_checks("email_change")))
        for key in CHECKLIST_KEYS:
            with self.subTest(key=key):
                wf = _running_wf()
                wf.items[key] = wf.items[key].__class__(
                    key=key,
                    description=wf.items[key].description,
                    required=True,
                    verified=False,
                    evidence="",
                )
                with self.assertRaises(ApprovalRequiredError) as ctx:
                    wf.complete()
                self.assertIn(f"missing_check:{key}", str(ctx.exception))
                wf.verify_item(key, f"checked {key}")
                result = wf.complete()
                self.assertEqual(result["status"], "completed")
                self.assertTrue(all(item["verified"] for item in result["checks"] if item["required"]))

    def test_mark_failed_and_redaction_of_check_evidence(self):
        wf = _running_wf()
        wf.items["token_binding"] = wf.items["token_binding"].__class__(
            key="token_binding", description="x", required=True, verified=False, evidence=""
        )
        wf.mark_item_failed("token_binding", "token=supersecretvalue")
        ok, reasons = wf.can_run()
        self.assertFalse(wf.items["token_binding"].verified)
        self.assertNotIn("supersecretvalue", wf.items["token_binding"].evidence)
        wf.verify_item("token_binding", "bound to tester@owned.test token=supersecret123")
        self.assertNotIn("supersecret123", wf.items["token_binding"].evidence)
        self.assertNotIn("tester@owned.test", wf.items["token_binding"].evidence)

    def test_non_required_items_for_payment_return(self):
        wf = _workflow(request_type="payment_return")
        self.assertNotIn("session_invalidation", required_checks("payment_return"))
        self.assertFalse(wf.items["session_invalidation"].required)
        self.assertTrue(wf.items["confirmation"].required)


class StopConditionTests(unittest.TestCase):
    def _trigger(self, request_type, before, after, *, verify_confirmation=False):
        wf = _workflow(request_type=request_type)
        wf.start()
        wf.record_action("manual tester-owned action")
        wf.set_state_before(before)
        if verify_confirmation:
            wf.verify_item("confirmation", "explicit confirmation received")
        wf.set_state_after(after)
        return wf

    def test_deletion_scheduled_stops(self):
        wf = self._trigger("privacy_request", {"status": "active"}, {"status": "deletion_scheduled"})
        self.assertEqual(wf.status, "stopped")
        codes = {c.code for c in wf.stop_conditions}
        self.assertIn("deletion_scheduled", codes)
        with self.assertRaises(StopConditionError):
            wf.complete()
        self.assertEqual(wf.to_dict()["stop_conditions"][0]["code"], "deletion_scheduled")

    def test_real_payment_captured_stops_but_sandbox_allowed(self):
        real = self._trigger("payment_return", {"paid": False}, {"payment_captured": True, "payment_mode": "live"})
        self.assertIn("real_payment_captured", {c.code for c in real.stop_conditions})
        wf = _workflow(request_type="payment_return")
        wf.start()
        wf.set_state_before({"paid": False})
        wf.set_state_after({"payment_captured": True, "payment_mode": "sandbox"})
        self.assertNotIn("real_payment_captured", {c.code for c in wf.stop_conditions})
        self.assertNotEqual(wf.status, "stopped")

    def test_email_changed_without_confirmation_stops(self):
        wf = self._trigger(
            "email_change",
            {"email": "old@owned.test"},
            {"email": "new@owned.test"},
        )
        self.assertIn("email_changed_without_confirmation", {c.code for c in wf.stop_conditions})
        with self.assertRaises(StopConditionError):
            wf.complete()
        confirmed = self._trigger(
            "email_change",
            {"email": "old@owned.test"},
            {"email": "new@owned.test"},
            verify_confirmation=True,
        )
        self.assertNotIn("email_changed_without_confirmation", {c.code for c in confirmed.stop_conditions})

    def test_another_user_data_stops(self):
        for after in (
            {"other_user_data": {"email": "victim@example.test"}},
            {"orders": [{"buyer_email": "victim@example.test"}]},
        ):
            wf = self._trigger("account_lifecycle", {"account_status": "active"}, after)
            self.assertIn("another_user_data_appears", {c.code for c in wf.stop_conditions})
            self.assertEqual(wf.status, "stopped")
        self.assertEqual(
            detect_stop_conditions({"status": "active"}, {"status": "active"}, items={}, resources=_resources()),
            [],
        )


class EvidenceRedactionAndCleanupTests(unittest.TestCase):
    def test_completion_requires_state_action_confirmation_cleanup(self):
        wf = _running_wf()
        wf.cleanup = None
        self.assertIn("missing_cleanup", str(self._complete_error(wf)))
        wf.record_cleanup({"attempted": True, "ok": False, "detail": "failed to remove fixture"})
        self.assertIn("cleanup_failed", str(self._complete_error(wf)))
        wf.record_cleanup({"attempted": True, "ok": True, "detail": "removed token=supersecretvalue"})
        result = wf.complete()
        self.assertTrue(result["cleanup"]["ok"])
        self.assertNotIn("supersecretvalue", json.dumps(result))
        self.assertEqual(result["status"], "completed")
        with self.assertRaises(WorkflowSafetyError):
            wf.verify_item("expiry", "after completion")

    def _complete_error(self, wf):
        try:
            wf.complete()
        except Exception as exc:  # noqa: BLE001
            return exc
        self.fail("expected completion failure")

    def test_confirmation_and_state_evidence_are_redacted(self):
        secret = "ghp_" "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
        wf = _workflow()
        wf.start()
        wf.record_action("change email for tester@owned.test via https://app.acme.test/confirm?token=supersecret")
        wf.record_confirmation(f"code 123456 for tester@owned.test link https://app.acme.test/c?token={secret}")
        wf.set_state_before({"email": "old@owned.test", "password": "plaintext-password", "session": "sid=abc123"})
        wf.set_state_after({"email": "old@owned.test", "account_status": "active"})
        _verify_all(wf)
        wf.record_cleanup(CleanupRecord(attempted=True, ok=True, detail=f"removed using token={secret}"))
        result = wf.complete()
        blob = json.dumps(result)
        for leaked in (secret, "supersecret", "plaintext-password", "sid=abc123", "tester@owned.test", "old@owned.test"):
            self.assertNotIn(leaked, blob)
        self.assertNotIn(leaked, blob)
        self.assertIn("[REDACTED", blob)
        direct = redact_workflow_text(f"mail tester@owned.test token={secret} https://x.test/?t=1")
        self.assertNotIn("tester@owned.test", direct)
        self.assertNotIn(secret, direct)

    def test_sanitize_state_bounds_and_redacts(self):
        state = sanitize_state({"token": "abc", "nested": {"email": "a@b.test", "items": list(range(30))}})
        self.assertEqual(state["token"], "[REDACTED]")
        self.assertEqual(state["nested"]["email"], "[REDACTED:EMAIL]")
        self.assertEqual(len(state["nested"]["items"]), 21)


if __name__ == "__main__":
    unittest.main()
