"""Receipt-acked inflight notification outbox and structured submission verification."""

from __future__ import annotations

import hashlib
import re
import secrets
from datetime import timedelta
from typing import Any, Mapping, Optional

from bounty_hunter.core.models import NotificationEvent, utc_now
from bounty_hunter.core.store import Store, _iso

DEFAULT_RETRY_AFTER_SECONDS = 1800
SUBMITTED_STATUSES = frozenset({"submitted", "delivered"})
ACKED_OUTCOMES = frozenset({"delivered"})


def event_fingerprint(*parts: Any) -> str:
    return hashlib.sha256("\x1f".join(str(p) for p in parts).encode("utf-8")).hexdigest()


def validate_submission_event(packet: Mapping[str, Any], canonical_url_regex: str) -> bool:
    """Strictly verify a submission packet has verified submitted status and canonical URL.

    Never infers submission from free text, and never accepts a ``draft`` packet
    carrying a nested URL.
    """
    if not isinstance(packet, Mapping):
        return False
    status = str(packet.get("status") or "").strip().lower()
    if status not in SUBMITTED_STATUSES:
        return False
    submitted = packet.get("submitted")
    record = submitted if isinstance(submitted, Mapping) else packet
    url = str(record.get("url") or packet.get("url") or "").strip()
    if not url:
        return False
    return bool(re.fullmatch(canonical_url_regex, url))


class NotificationOutbox:
    """Durable SQLite-backed outbox requiring explicit delivery receipts before acking."""

    def __init__(self, store: Store, *, retry_after_seconds: int = DEFAULT_RETRY_AFTER_SECONDS) -> None:
        self.store = store
        self.retry_after_seconds = retry_after_seconds

    def enqueue(self, kind: str, fingerprint: str, payload: Mapping[str, Any]) -> NotificationEvent:
        ev = NotificationEvent(
            event_id=f"ev_{secrets.token_hex(8)}",
            kind=kind,
            fingerprint=fingerprint,
            payload=dict(payload),
            status="pending",
        )
        return self.store.enqueue_notification(ev)

    def list_pending(self) -> list[NotificationEvent]:
        return self.store.list_notifications(status="pending")

    def mark_inflight(self, event_id: str, *, execution_id: str) -> None:
        with self.store.write_txn():
            self.store.conn.execute(
                """
                UPDATE notifications_outbox
                SET status = 'inflight', execution_id = ?, sent_at = ?
                WHERE event_id = ? AND status = 'pending'
                """,
                (execution_id, _iso(utc_now()), event_id),
            )

    def reconcile(self, receipts: Mapping[str, str], *, now=None) -> tuple[int, int]:
        """Ack delivered inflight events; return failed/expired ones to pending retry."""
        current = now or utc_now()
        acked = 0
        requeued = 0
        inflight = self.store.list_notifications(status="inflight")
        with self.store.write_txn():
            for ev in inflight:
                outcome = str(receipts.get(ev.execution_id or "", "")).strip().lower()
                if outcome in ACKED_OUTCOMES:
                    self.store.conn.execute(
                        "UPDATE notifications_outbox SET status = 'acked', acked_at = ? WHERE event_id = ?",
                        (_iso(current), ev.event_id),
                    )
                    acked += 1
                    continue
                expired = (
                    ev.sent_at is not None
                    and (current - ev.sent_at) > timedelta(seconds=self.retry_after_seconds)
                )
                if outcome or expired:
                    self.store.conn.execute(
                        "UPDATE notifications_outbox SET status = 'pending', execution_id = NULL WHERE event_id = ?",
                        (ev.event_id,),
                    )
                    requeued += 1
        return acked, requeued
