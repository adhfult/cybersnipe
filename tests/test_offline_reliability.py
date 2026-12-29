"""Synthetic, disk-backed checks for approval and notification durability."""

import itertools
import json
import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from bounty_hunter.core.models import ApprovalRecord
from bounty_hunter.core.notifications import NotificationDispatcher, NotificationOutbox, validate_webhook_url
from bounty_hunter.core.store import CORE_SCHEMA_SQL, SCHEMA_VERSION, Store, StoreBindingError

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)


class OfflineReliability(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = Path(tmp.name) / "state.db"
        self.log = self.db.with_suffix(".jsonl")

    def open_store(self):
        store = Store(self.db)
        self.addCleanup(store.close)
        return store

    def test_upgrade_keeps_old_rows_and_runs_once(self):
        db = sqlite3.connect(self.db)
        db.executescript(CORE_SCHEMA_SQL)
        db.execute("INSERT INTO notifications_outbox(event_id,kind,fingerprint,payload_json,created_at) "
                   "VALUES ('e','test','unique','{}',?)", (NOW.isoformat(),))
        db.commit()
        db.close()
        for _ in range(2):
            store = self.open_store()
            self.assertEqual(store.conn.execute("PRAGMA user_version").fetchone()[0], SCHEMA_VERSION)
            self.assertEqual(store.list_notifications()[0].event_id, "e")
            self.assertEqual(store.conn.execute("SELECT attempts FROM notifications_outbox").fetchone()[0], 0)
            self.assertEqual(store.conn.execute("PRAGMA integrity_check").fetchone()[0], "ok")
            store.close()

    def test_failed_migration_rolls_back_and_future_schema_refused(self):
        with patch("bounty_hunter.core.store.CORE_SCHEMA_SQL", "CREATE TABLE transient(x);\nBAD SQL;"):
            with self.assertRaises(sqlite3.DatabaseError):
                Store(self.db)
        db = sqlite3.connect(self.db)
        self.assertFalse(db.execute("SELECT 1 FROM sqlite_master WHERE name='transient'").fetchall())
        self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 0)
        db.execute("PRAGMA user_version = 999")
        db.close()
        with self.assertRaises(StoreBindingError):
            Store(self.db)

    def test_stale_claim_and_crash_recovery(self):
        first = NotificationOutbox(self.open_store(), retry_after_seconds=30)
        second = NotificationOutbox(self.open_store(), retry_after_seconds=30)
        event = first.enqueue("test", "once", {})
        snapshot = second.list_pending()
        self.assertEqual(first.mark_inflight(event.event_id, execution_id="old", now=NOW), 1)
        with patch.object(second, "list_pending", return_value=snapshot):
            result = NotificationDispatcher(second, alerts_log=self.log).flush(now=NOW)
        self.assertEqual(result.delivered, 0)
        self.assertFalse(self.log.exists())
        first.store.close()
        later = NOW + timedelta(seconds=31)
        self.assertEqual(second.reconcile({}, now=later), (0, 1))
        self.assertEqual(second.mark_inflight(event.event_id, execution_id="new", now=later), 2)
        self.assertFalse(second.finish_attempt(event.event_id, "old", True, later))
        self.assertTrue(second.finish_attempt(event.event_id, "new", True, later))
        self.assertEqual(len(second.store.list_notifications("acked")), 1)

    def test_attempts_are_distinct_and_clock_is_deterministic(self):
        outbox = NotificationOutbox(self.open_store())
        outbox.enqueue("test", "unique", {})
        responses = iter([False, True])
        dispatcher = NotificationDispatcher(outbox, alerts_log=self.log, webhook_url="https://example.invalid",
                                            webhook_sender=lambda *_: next(responses))
        self.assertEqual(dispatcher.flush(now=NOW).requeued, 1)
        self.assertEqual(dispatcher.flush(now=NOW).delivered, 1)
        self.assertEqual(dispatcher.flush(now=NOW).delivered, 0)
        records = [json.loads(line) for line in self.log.read_text().splitlines()]
        self.assertEqual([r["attempt"] for r in records], [1, 2])
        self.assertEqual({r["record_type"] for r in records}, {"delivery_attempt"})
        self.assertEqual(len({r["event_id"] for r in records}), 1)
        self.assertEqual(len({r["execution_id"] for r in records}), 2)
        self.assertEqual(outbox.store.list_notifications()[0].sent_at, NOW)

    def test_missing_sink_and_linked_log_cannot_ack(self):
        box = NotificationOutbox(self.open_store())
        box.enqueue("test", "unique", {})
        self.assertEqual(NotificationDispatcher(box).flush().failed, 1)
        other = self.log.with_suffix(".other")
        self.log.symlink_to(other)
        self.assertEqual(NotificationDispatcher(box, alerts_log=self.log).flush().failed, 1)
        self.assertFalse(other.exists())
        self.assertEqual(len(box.list_pending()), 1)
        with self.assertRaises(ValueError) as error:
            validate_webhook_url("http://example.invalid/private-canary")
        self.assertNotIn("private-canary", str(error.exception))

    def test_owner_approval_truth_table_and_replay(self):
        store = self.open_store()
        db = store.conn
        db.execute("INSERT INTO programs(program_key,platform,handle,name,program_url,policy_url,"
                   "submission_state,updated_at,scope_hash,detail_json) VALUES ('p','test','test','test','','','',?,'s','{}')",
                   (NOW.isoformat(),))
        db.execute("INSERT INTO cases(case_id,program_key,workspace_path,scope_hash,status,created_at,updated_at) "
                   "VALUES ('c','p','','s','test',?,?)", (NOW.isoformat(), NOW.isoformat()))
        db.execute("UPDATE programs SET submission_state='open', offers_bounties=1, cash_paying=1, "
                   "cash_bounty_verified=1, verified_at=?", (NOW.isoformat(),))
        cases = itertools.product([-1, 0, 86400, 86401], *([(False, True)] * 4))
        for n, (age, owner, approved, consumed, bound) in enumerate(cases):
            with self.subTest(n=n):
                store.save_approval(ApprovalRecord(str(n), "c", "f", "owner" if owner else "other",
                    "submit-public-report", approved, consumed, "s", NOW - timedelta(seconds=age)))
                params = dict(case_id="c", finding_id="f", scope_hash="s" if bound else "other", now=NOW)
                expected = 0 <= age <= 86400 and owner and approved and not consumed and bound
                self.assertEqual(store.consume_approval_atomic(str(n), **params), expected)
                self.assertFalse(store.consume_approval_atomic(str(n), **params))

    def test_receipts_omit_untrusted_content_and_reject_hardlinks(self):
        box = NotificationOutbox(self.open_store())
        box.enqueue("private-canary", "private-canary", {"body": "private-canary"})
        sent = []
        dispatcher = NotificationDispatcher(box, alerts_log=self.log, webhook_url="https://example.invalid",
                                            webhook_sender=lambda _, record: sent.append(record) is None)
        other = self.log.with_suffix(".other")
        other.write_text("untouched")
        self.log.hardlink_to(other)
        self.assertEqual(dispatcher.flush().failed, 1)
        self.assertEqual(other.read_text(), "untouched")
        self.assertFalse(sent)
        self.log.unlink()
        self.assertEqual(dispatcher.flush().delivered, 1)
        self.assertNotIn("private-canary", json.dumps(sent) + self.log.read_text())

    def test_redirect_cannot_forward_webhook(self):
        from http.server import BaseHTTPRequestHandler, HTTPServer
        from threading import Thread
        from bounty_hunter.core.notifications import _post_webhook_json
        paths = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                paths.append(self.path)
                self.send_response(302)
                self.send_header("Location", "/redirected")
                self.end_headers()

            def do_GET(self):
                paths.append(self.path)
                self.send_response(200)
                self.end_headers()

            def log_message(self, *args):
                pass

        with HTTPServer(("127.0.0.1", 0), Handler) as server:
            thread = Thread(target=server.serve_forever, args=(0.01,))
            thread.start()
            try:
                self.assertFalse(_post_webhook_json(f"http://127.0.0.1:{server.server_port}/", {}))
                self.assertEqual(paths, ["/"])
            finally:
                server.shutdown()
                thread.join()
