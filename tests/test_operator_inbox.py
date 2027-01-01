"""Offline tests for the durable operator inbox and steering queue."""

from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import threading
import unittest
from datetime import datetime
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from bounty_hunter.autonomy.operator_inbox import (  # noqa: E402
    ALLOWED_DECISIONS,
    MAX_BODY_CHARS,
    MAX_STEERING_CHARS,
    MAX_TITLE_CHARS,
    OperatorInbox,
    OperatorInboxError,
    ParkedItem,
    SteeringMessage,
)


class OperatorInboxTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.workspace = Path(self.tmp.name) / "workspace"
        self.workspace.mkdir()
        self.inbox = OperatorInbox(self.workspace)

    def _assert_utc_iso(self, value: str) -> None:
        self.assertTrue(value.endswith("Z"), value)
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
        self.assertEqual(parsed.utcoffset().total_seconds(), 0)

    def test_park_list_get_and_newest_first(self) -> None:
        first = self.inbox.park(
            title="  Review finding  ",
            body="line one\nline two",
            kind="submit",
            action_needed="Decide whether to submit",
            recommendation="Hold until duplicate check",
            case_id="case-1",
            task_id="task-2",
            metadata={"severity": "high", "nested": {"count": 2}},
        )
        second = self.inbox.park(title="Rotate VPN", kind="change_vpn")
        self.assertNotEqual(first.id, second.id)
        self.assertRegex(first.id, r"^item_[0-9a-f]{32}$")
        self.assertRegex(second.id, r"^item_[0-9a-f]{32}$")
        self.assertEqual(first.status, "open")
        self.assertEqual(first.decision, "")
        self.assertEqual(first.kind, "submit")
        self.assertEqual(first.title, "Review finding")
        self.assertEqual(first.case_id, "case-1")
        self.assertEqual(first.task_id, "task-2")
        self.assertEqual(first.metadata["nested"]["count"], 2)
        self._assert_utc_iso(first.created_at)

        items = self.inbox.list_items()
        self.assertEqual({item.id for item in items}, {first.id, second.id})
        # Same-microsecond timestamps are possible on fast systems; check sorted key.
        keys = [(item.created_at, item.id) for item in items]
        self.assertEqual(keys, sorted(keys, reverse=True))

        loaded = self.inbox.get(first.id)
        self.assertEqual(loaded, first)
        self.assertEqual(self.inbox.list_items(status="open")[0].status, "open")
        self.assertEqual(self.inbox.list_items(status="resolved"), [])

        stored = self.inbox.inbox_dir / f"{first.id}.json"
        self.assertTrue(stored.is_file())
        self.assertEqual(stat.S_IMODE(stored.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.inbox.inbox_dir.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(self.inbox.root.stat().st_mode), 0o700)

    def test_park_validates_kind_title_metadata(self) -> None:
        with self.assertRaises(OperatorInboxError):
            self.inbox.park(title="x", kind="auto_submit")
        with self.assertRaises(OperatorInboxError):
            self.inbox.park(title="   ")
        with self.assertRaises(OperatorInboxError):
            self.inbox.park(
                title="x", metadata={f"k{i}": "a" * 900 for i in range(10)}
            )
        with self.assertRaises(OperatorInboxError):
            self.inbox.park(title="x", metadata={"deep": [[[[[[["x"]]]]]]]})
        with self.assertRaises(OperatorInboxError):
            self.inbox.park(title="x", metadata={"bad": float("nan")})
        with self.assertRaises(OperatorInboxError):
            self.inbox.park(title="x", metadata="not-a-mapping")  # type: ignore[arg-type]
        self.assertEqual(self.inbox.list_items(), [])
        truncated_meta = self.inbox.park(
            title="x", metadata={"long": "m" * 1500}
        )
        self.assertEqual(len(truncated_meta.metadata["long"]), 1000)

    def test_resolve_records_decision_and_rejects_reresolve(self) -> None:
        item = self.inbox.park(title="Submit report", kind="submit")
        resolved = self.inbox.resolve(
            item.id, "approve", note="Owner looked at the draft", actor="owner"
        )
        self.assertEqual(resolved.status, "resolved")
        self.assertEqual(resolved.decision, "approve")
        self.assertEqual(resolved.resolution_note, "Owner looked at the draft")
        self.assertEqual(resolved.actor, "owner")
        self._assert_utc_iso(resolved.resolved_at)
        self.assertEqual(self.inbox.list_items(status="open"), [])
        self.assertEqual(
            [entry.id for entry in self.inbox.list_items(status="resolved")],
            [item.id],
        )
        with self.assertRaises(OperatorInboxError) as ctx:
            self.inbox.resolve(item.id, "ack")
        self.assertIn("already resolved", str(ctx.exception))
        # The original decision is not overwritten by the failed attempt.
        self.assertEqual(self.inbox.get(item.id).decision, "approve")

    def test_decision_allowlist_and_consistency(self) -> None:
        item = self.inbox.park(title="Scope question", kind="scope")
        for bad in ("", "approved", "yes", "maybe", None, "APPROVE ALL"):
            with self.assertRaises(OperatorInboxError):
                self.inbox.resolve(item.id, bad)  # type: ignore[arg-type]
        self.assertEqual(self.inbox.get(item.id).status, "open")
        for decision in sorted(ALLOWED_DECISIONS):
            fresh = self.inbox.park(title=f"Decision {decision}")
            resolved = self.inbox.resolve(fresh.id, decision)
            self.assertEqual(resolved.decision, decision)
            self.assertEqual(resolved.status, "resolved")

        data = item.to_dict()
        data["status"] = "resolved"
        with self.assertRaises(OperatorInboxError):
            ParkedItem.from_dict(data)
        data["decision"] = "bogus"
        data["resolved_at"] = "2026-01-01T00:00:00Z"
        data["actor"] = "owner"
        with self.assertRaises(OperatorInboxError):
            ParkedItem.from_dict(data)
        data["decision"] = "ack"
        roundtrip = ParkedItem.from_dict(data)
        self.assertEqual(roundtrip.status, "resolved")
        open_with_decision = item.to_dict()
        open_with_decision["decision"] = "ack"
        with self.assertRaises(OperatorInboxError):
            ParkedItem.from_dict(open_with_decision)

    def test_default_kind_and_dataclass_roundtrip(self) -> None:
        item = self.inbox.park(title="Needs operator action")
        self.assertEqual(item.kind, "operator_action")
        again = ParkedItem.from_dict(item.to_dict())
        self.assertEqual(again, item)
        steering = self.inbox.add_steering("Focus on auth flows")
        self.assertEqual(SteeringMessage.from_dict(steering.to_dict()), steering)

    def test_secret_redaction_and_truncation(self) -> None:
        secrets = [
            "ghp_" + "A" * 30,
            "sk-" + "B" * 24,
            "supersecrettoken123456",
            "hunter2password",
            "AKIA" + "ABCDEFGHIJKLMNOP",
        ]
        body = (
            "github " + secrets[0] + "\n"
            "api " + secrets[1] + "\n"
            "token=" + secrets[2] + "\n"
            "password: " + secrets[3] + "\n"
            "aws " + secrets[4] + "\n"
            "https://" + "user:pass@" + "example.test/path\n"
            "Authorization: Bearer abcdef1234567890\n"
            + "-----BEGIN " + "PRIVATE KEY-----abc123-----END " + "PRIVATE KEY-----"
        )
        item = self.inbox.park(
            title="Secret " + secrets[0],
            body=body,
            recommendation="use password:" + secrets[3],
            metadata={
                "note": "token=" + secrets[2],
                "password": secrets[3],
                "nested": {"api_key": "plain-metadata-secret"},
            },
        )
        rendered = json.dumps(item.to_dict())
        for secret in secrets:
            self.assertNotIn(secret, rendered)
        self.assertNotIn("plain-metadata-secret", rendered)
        self.assertEqual(item.metadata["password"], "[REDACTED]")
        self.assertEqual(item.metadata["nested"]["api_key"], "[REDACTED]")
        self.assertNotIn("abc123", item.body)
        self.assertNotIn("user:pass", item.body)
        self.assertNotIn("abcdef1234567890", item.body)
        self.assertIn("[REDACTED]", item.body)
        self.assertIn("[REDACTED]", item.metadata["note"])
        self.assertNotIn("pass", item.body.split("//")[1].split("@")[0])

        long_item = self.inbox.park(
            title="T" * (MAX_TITLE_CHARS + 500),
            body="B" * (MAX_BODY_CHARS + 500),
        )
        self.assertEqual(len(long_item.title), MAX_TITLE_CHARS)
        self.assertEqual(len(long_item.body), MAX_BODY_CHARS)

        steering = self.inbox.add_steering(
            "steer token=" + secrets[2] + " " + "s" * (MAX_STEERING_CHARS + 500)
        )
        self.assertEqual(len(steering.text), MAX_STEERING_CHARS)
        self.assertNotIn(secrets[2], steering.text)

    def test_steering_scoping_and_one_time_drain(self) -> None:
        case_a = self.inbox.add_steering("case a only", case_id="case-a")
        case_b = self.inbox.add_steering("case b only", case_id="case-b")
        task_a2 = self.inbox.add_steering(
            "task a2 strict", case_id="case-a", task_id="task-a2"
        )
        global_msg = self.inbox.add_steering("global steering")
        self.assertEqual(case_a.source, "owner")
        self.assertEqual(case_a.status, "pending")
        self._assert_utc_iso(case_a.created_at)
        self.assertRegex(case_a.id, r"^steer_[0-9a-f]{32}$")

        pending = self.inbox.list_steering()
        self.assertEqual(
            {m.id for m in pending},
            {case_a.id, case_b.id, task_a2.id, global_msg.id},
        )

        drained = self.inbox.drain_steering(case_id="case-a", task_id="task-a1")
        self.assertEqual({m.id for m in drained}, {case_a.id, global_msg.id})
        self.assertTrue(all(m.status == "consumed" for m in drained))
        self.assertTrue(all(m.consumed_at for m in drained))
        # Second drain returns nothing: each message is delivered once.
        self.assertEqual(
            self.inbox.drain_steering(case_id="case-a", task_id="task-a1"), []
        )

        remaining = self.inbox.list_steering()
        self.assertEqual({m.id for m in remaining}, {task_a2.id, case_b.id})
        delivered = self.inbox.drain_steering(case_id="case-a", task_id="task-a2")
        self.assertEqual([m.id for m in delivered], [task_a2.id])

        all_consumed = self.inbox.list_steering(include_consumed=True)
        self.assertEqual(len(all_consumed), 4)
        self.assertEqual(self.inbox.summarize()["pending_steering"], 1)
        remaining = self.inbox.drain_steering()
        self.assertEqual([m.id for m in remaining], [case_b.id])
        self.assertEqual(self.inbox.drain_steering(), [])

    def test_steering_scope_matching_exact(self) -> None:
        own = self.inbox.add_steering("own", case_id="c1", task_id="t1")
        other = self.inbox.add_steering("other", case_id="c2", task_id="t2")
        result = self.inbox.drain_steering(case_id="c1", task_id="t1")
        self.assertEqual([m.id for m in result], [own.id])
        self.assertEqual(
            [m.id for m in self.inbox.list_steering()], [other.id]
        )

    def test_malformed_ids_rejected_without_path_escape(self) -> None:
        outside = Path(self.tmp.name) / "outside.json"
        bad_ids = [
            "",
            "../outside",
            "item_../../outside",
            "item_1234",
            "item_" + "g" * 32,
            "item_" + "a" * 31,
            "steer_" + "a" * 32,
            "item_" + "a" * 32 + "/x",
            "item_" + "a" * 32 + "\x00",
            None,
        ]
        for bad in bad_ids:
            with self.assertRaises(OperatorInboxError):
                self.inbox.get(bad)  # type: ignore[arg-type]
            with self.assertRaises(OperatorInboxError):
                self.inbox.resolve(bad, "ack")  # type: ignore[arg-type]
        self.assertFalse(outside.exists())
        self.assertEqual(self.inbox.list_items(), [])

    def test_symlinks_rejected_for_dirs_and_files(self) -> None:
        outside = Path(self.tmp.name) / "outside"
        outside.mkdir()

        # state/operator symlink
        ws1 = Path(self.tmp.name) / "ws1"
        (ws1 / "state").mkdir(parents=True)
        os.symlink(outside, ws1 / "state" / "operator")
        with self.assertRaises(OperatorInboxError):
            OperatorInbox(ws1).park(title="x")
        self.assertEqual(list(outside.iterdir()), [])

        # inbox dir symlink
        ws2 = Path(self.tmp.name) / "ws2"
        root2 = ws2 / "state" / "operator"
        root2.mkdir(parents=True)
        os.symlink(outside, root2 / "inbox")
        with self.assertRaises(OperatorInboxError):
            OperatorInbox(ws2).list_items()
        with self.assertRaises(OperatorInboxError):
            OperatorInbox(ws2).park(title="x")
        self.assertEqual(list(outside.iterdir()), [])

        # steering dir symlink
        ws3 = Path(self.tmp.name) / "ws3"
        root3 = ws3 / "state" / "operator"
        (root3 / "inbox").mkdir(parents=True)
        os.symlink(outside, root3 / "steering")
        with self.assertRaises(OperatorInboxError):
            OperatorInbox(ws3).add_steering("hello")
        self.assertEqual(list(outside.iterdir()), [])

        # item file symlink
        item = self.inbox.park(title="real item")
        item_path = self.inbox.inbox_dir / f"{item.id}.json"
        target = outside / "target.json"
        target.write_text(json.dumps(item.to_dict()), encoding="utf-8")
        item_path.unlink()
        os.symlink(target, item_path)
        with self.assertRaises(OperatorInboxError):
            self.inbox.get(item.id)
        with self.assertRaises(OperatorInboxError):
            self.inbox.list_items()
        with self.assertRaises(OperatorInboxError):
            self.inbox.resolve(item.id, "ack")
        item_path.unlink()

        # steering file symlink
        message = self.inbox.add_steering("real steering")
        message_path = self.inbox.steering_dir / f"{message.id}.json"
        message_path.unlink()
        os.symlink(target, message_path)
        with self.assertRaises(OperatorInboxError):
            self.inbox.list_steering()
        with self.assertRaises(OperatorInboxError):
            self.inbox.drain_steering()
        message_path.unlink()

    def test_atomic_write_leaves_no_temp_on_success_or_failure(self) -> None:
        item = self.inbox.park(title="atomic")
        self.inbox.resolve(item.id, "ack")
        self.inbox.add_steering("atomic steering")
        self.inbox.drain_steering()
        leftovers = [
            path
            for directory in (self.inbox.inbox_dir, self.inbox.steering_dir)
            for path in directory.iterdir()
            if path.name.startswith(".tmp-")
        ]
        self.assertEqual(leftovers, [])

        with mock.patch(
            "bounty_hunter.autonomy.operator_inbox.os.replace",
            side_effect=OSError("simulated replace failure"),
        ):
            with self.assertRaises(OSError):
                self.inbox.park(title="should not leave temp")
        self.assertEqual(
            [
                path.name
                for path in self.inbox.inbox_dir.iterdir()
                if path.name.startswith(".tmp-")
            ],
            [],
        )
        self.assertEqual(len(self.inbox.list_items()), 1)

        # Failed resolve must keep the item open and leave no temp file.
        open_item = self.inbox.park(title="still open")
        with mock.patch(
            "bounty_hunter.autonomy.operator_inbox.os.replace",
            side_effect=OSError("simulated replace failure"),
        ):
            with self.assertRaises(OSError):
                self.inbox.resolve(open_item.id, "deny")
        self.assertEqual(self.inbox.get(open_item.id).status, "open")
        self.assertEqual(
            [
                path.name
                for path in self.inbox.inbox_dir.iterdir()
                if path.name.startswith(".tmp-")
            ],
            [],
        )

    def test_corrupt_and_mismatched_records_fail_closed(self) -> None:
        item = self.inbox.park(title="valid")
        path = self.inbox.inbox_dir / f"{item.id}.json"
        path.write_text("{not json", encoding="utf-8")
        with self.assertRaises(OperatorInboxError):
            self.inbox.get(item.id)
        with self.assertRaises(OperatorInboxError):
            self.inbox.list_items()

        # filename/content id mismatch
        other_id = "item_" + "0" * 32
        path.write_text(json.dumps(item.to_dict()), encoding="utf-8")
        mismatched = self.inbox.inbox_dir / f"{other_id}.json"
        mismatched.write_text(json.dumps(item.to_dict()), encoding="utf-8")
        with self.assertRaises(OperatorInboxError):
            self.inbox.list_items()
        mismatched.unlink()
        path.unlink()

    def test_summarize_counts(self) -> None:
        first = self.inbox.park(title="one")
        second = self.inbox.park(title="two")
        self.inbox.resolve(first.id, "deny", note="not now")
        self.inbox.add_steering("pending one", case_id="other")
        pending_two = self.inbox.add_steering("pending two", case_id="c")
        self.assertEqual(
            self.inbox.summarize(),
            {"open": 1, "resolved": 1, "pending_steering": 2},
        )
        self.inbox.drain_steering(case_id="c")
        self.assertEqual(
            self.inbox.summarize(),
            {"open": 1, "resolved": 1, "pending_steering": 1},
        )
        self.assertNotEqual(second.id, pending_two.id)

    def test_concurrent_drain_delivers_each_message_once(self) -> None:
        messages = [
            self.inbox.add_steering(f"steering {i}", case_id="shared")
            for i in range(20)
        ]
        barrier = threading.Barrier(5)
        results: list[list[str]] = [[] for _ in range(5)]
        errors: list[BaseException] = []

        def worker(index: int) -> None:
            try:
                barrier.wait(timeout=5)
                drained = self.inbox.drain_steering(case_id="shared")
                results[index].extend(m.id for m in drained)
                # A follow-up drain must not redeliver anything.
                results[index].extend(
                    m.id for m in self.inbox.drain_steering(case_id="shared")
                )
            except BaseException as exc:  # pragma: no cover - failure path
                errors.append(exc)

        threads = [
            threading.Thread(target=worker, args=(index,)) for index in range(5)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=10)
        self.assertEqual(errors, [])
        delivered = [message_id for group in results for message_id in group]
        self.assertEqual(len(delivered), len(messages))
        self.assertEqual(set(delivered), {m.id for m in messages})
        self.assertEqual(self.inbox.list_steering(), [])

    def test_concurrent_resolve_allows_single_transition(self) -> None:
        item = self.inbox.park(title="single use")
        barrier = threading.Barrier(4)
        outcomes: list[str] = []
        errors: list[BaseException] = []
        lock = threading.Lock()

        def worker(decision: str) -> None:
            try:
                barrier.wait(timeout=5)
                try:
                    self.inbox.resolve(item.id, decision)
                    with lock:
                        outcomes.append("ok:" + decision)
                except OperatorInboxError as exc:
                    with lock:
                        outcomes.append("err:" + str(exc))
            except BaseException as exc:  # pragma: no cover - failure path
                errors.append(exc)

        decisions = ["approve", "deny", "ack", "steer"]
        threads = [
            threading.Thread(target=worker, args=(decision,))
            for decision in decisions
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=10)
        self.assertEqual(errors, [])
        successes = [entry for entry in outcomes if entry.startswith("ok:")]
        failures = [entry for entry in outcomes if entry.startswith("err:")]
        self.assertEqual(len(successes), 1)
        self.assertEqual(len(failures), 3)
        self.assertTrue(all("already resolved" in entry for entry in failures))
        self.assertEqual(self.inbox.get(item.id).status, "resolved")


if __name__ == "__main__":
    unittest.main()
