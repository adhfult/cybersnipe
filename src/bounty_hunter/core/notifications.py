"""Receipt-acked inflight notification outbox and structured submission verification."""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import sqlite3
import stat
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Mapping, Optional
from urllib.parse import urlsplit

from bounty_hunter.core.models import NotificationEvent, utc_now
from bounty_hunter.core.store import Store, _iso

DEFAULT_RETRY_AFTER_SECONDS = 1800
SUBMITTED_STATUSES = frozenset({"submitted", "delivered"})
ACKED_OUTCOMES = frozenset({"delivered"})
PUBLIC_CAMPAIGN_KINDS = frozenset(
    {
        "campaign_completed",
        "campaign_failed",
        "campaign_stopped",
        "campaign_blocked",
    }
)
_PUBLIC_CAMPAIGN_STATUS = {
    "campaign_completed": "completed",
    "campaign_failed": "failed",
    "campaign_stopped": "stopped",
    "campaign_blocked": "blocked",
}
_PUBLIC_COUNT_FIELDS = (
    ("programs_synced", "programs"),
    ("leads_enqueued", "leads_enqueued"),
    ("tasks_queued", "tasks_queued"),
)


def _public_campaign_summary(kind: str, payload: Mapping[str, Any]) -> str:
    """Bounded, non-sensitive summary for allowlisted campaign lifecycle events."""
    status = _PUBLIC_CAMPAIGN_STATUS.get(kind, "unknown")
    parts: list[str] = []
    cycle = payload.get("cycle")
    if isinstance(cycle, int) and not isinstance(cycle, bool) and cycle >= 0:
        parts.append(f"cycle {cycle}")
    parts.append(status)
    summary_parts = [" ".join(parts)]
    for key, label in _PUBLIC_COUNT_FIELDS:
        value = payload.get(key)
        if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
            summary_parts.append(f"{label}={value}")
    return "; ".join(summary_parts)[:200]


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

    def mark_inflight(self, event_id: str, *, execution_id: str, now: Optional[datetime] = None) -> int:
        """Return the attempt number, or zero when another consumer claimed it."""
        sql = """
            UPDATE notifications_outbox
            SET status = 'inflight', execution_id = ?, sent_at = ?, attempts = attempts + 1
            WHERE event_id = ? AND status = 'pending'
        """
        params = (execution_id, _iso(now or utc_now()), event_id)
        with self.store.write_txn():
            if sqlite3.sqlite_version_info >= (3, 35):
                row = self.store.conn.execute(sql + " RETURNING attempts", params).fetchone()
                return row[0] if row else 0
            claimed = self.store.conn.execute(sql, params)
            if not claimed.rowcount:
                return 0
            return self.store.conn.execute(
                "SELECT attempts FROM notifications_outbox WHERE event_id = ?", (event_id,)
            ).fetchone()[0]

    def finish_attempt(self, event_id: str, execution_id: str, ok: bool, now: datetime) -> bool:
        """A late result must never complete a newer lease."""
        with self.store.write_txn():
            result = self.store.conn.execute(
                """
                UPDATE notifications_outbox SET status = ?, execution_id = ?, acked_at = ?
                WHERE event_id = ? AND status = 'inflight' AND execution_id = ?
                """,
                ("acked" if ok else "pending", execution_id if ok else None,
                 _iso(now) if ok else None, event_id, execution_id),
            )
            return result.rowcount == 1

    def reconcile(self, receipts: Mapping[str, str], *, now=None) -> tuple[int, int]:
        """Ack delivered inflight events; return failed/expired ones to pending retry."""
        current = now or utc_now()
        acked = 0
        requeued = 0
        with self.store.write_txn():
            inflight = self.store.list_notifications(status="inflight")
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


@dataclass(frozen=True)
class DeliverySummary:
    """Result of one ``NotificationDispatcher.flush()`` run."""

    delivered: int
    failed: int
    requeued: int
    alerts_log: Optional[str] = None


def validate_webhook_url(url: str) -> str:
    """Validate an alert webhook URL: https:// only, or http:// strictly on loopback."""
    raw = str(url or "").strip()
    if not raw or any(ch in raw for ch in ("\r", "\n", "\x00")):
        raise ValueError("invalid webhook URL")
    parsed = urlsplit(raw)
    if parsed.username is not None or parsed.password is not None or parsed.fragment:
        raise ValueError("webhook URLs cannot contain user information or fragments")
    host = (parsed.hostname or "").lower()
    if parsed.scheme == "https" and host:
        return raw
    if parsed.scheme == "http" and host in ("127.0.0.1", "localhost", "::1"):
        return raw
    raise ValueError("webhook URL must be https:// (or loopback http://)")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _post_webhook_json(url: str, payload: Mapping[str, Any], *, token: str = "", timeout: float = 10.0) -> bool:
    clean_url = validate_webhook_url(url)
    body = json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json", "User-Agent": "bounty-hunter-alerts/0.3"}
    if token:
        if any(ch in token for ch in ("\r", "\n", "\x00")):
            raise ValueError("webhook token contains forbidden control characters")
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(clean_url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.build_opener(_NoRedirect()).open(req, timeout=timeout) as resp:
            return 200 <= int(resp.status) < 300
    except urllib.error.HTTPError as error:
        error.close()
        return False
    except (urllib.error.URLError, TimeoutError, OSError):
        return False


class NotificationDispatcher:
    """Host-side receipt-acked delivery sink (0600 JSONL log + optional HTTPS webhook)."""

    def __init__(
        self,
        outbox: NotificationOutbox,
        *,
        alerts_log: Optional[Path | str] = None,
        webhook_url: Optional[str] = None,
        webhook_token: str = "",
        webhook_sender: Optional[Callable[[str, Mapping[str, Any]], bool]] = None,
        timeout_seconds: float = 10.0,
    ) -> None:
        self.outbox = outbox
        self.alerts_log = Path(alerts_log).expanduser().absolute() if alerts_log is not None else None
        self.webhook_url = validate_webhook_url(webhook_url) if (webhook_url and webhook_url.strip()) else None
        self.webhook_token = str(webhook_token or "").strip()
        self._webhook_sender = webhook_sender
        self.timeout_seconds = float(timeout_seconds)

    def _append_log(self, record: Mapping[str, Any]) -> None:
        if self.alerts_log is None:
            return
        if self.alerts_log.resolve() != self.alerts_log:
            raise ValueError(f"refusing symlink alerts log: {self.alerts_log}")
        self.alerts_log.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd = os.open(
            str(self.alerts_log),
            os.O_CREAT | os.O_APPEND | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0),
            0o600,
        )
        with os.fdopen(fd, "a", encoding="utf-8") as fh:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                    or (os.name == "posix" and info.st_uid != os.getuid())):
                raise ValueError("unsafe alerts log")
            if os.name == "posix":
                os.fchmod(fd, 0o600)
            fh.write(json.dumps(record, sort_keys=True) + "\n")

    def flush(self, *, now=None) -> DeliverySummary:
        """Reconcile expired inflight events and deliver all pending outbox alerts."""
        _, requeued = self.outbox.reconcile({}, now=now)
        pending = self.outbox.list_pending()
        delivered = 0
        failed = 0
        for ev in pending:
            exec_id = f"deliver_{secrets.token_hex(6)}"
            when = now or utc_now()
            attempt = self.outbox.mark_inflight(ev.event_id, execution_id=exec_id, now=when)
            if not attempt:
                continue
            record = {
                "event_id": ev.event_id,
                "at": _iso(when),
                "record_type": "delivery_attempt",
                "attempt": attempt,
                "execution_id": exec_id,
            }
            if ev.kind in PUBLIC_CAMPAIGN_KINDS:
                record["kind"] = ev.kind
                record["summary"] = _public_campaign_summary(ev.kind, ev.payload)
            ok = self.alerts_log is not None or self.webhook_url is not None
            try:
                self._append_log(record)
                if self.webhook_url is not None:
                    if self._webhook_sender is not None:
                        ok = bool(self._webhook_sender(self.webhook_url, record))
                    else:
                        ok = _post_webhook_json(
                            self.webhook_url,
                            record,
                            token=self.webhook_token,
                            timeout=self.timeout_seconds,
                        )
            except Exception:  # noqa: BLE001
                ok = False
            if self.outbox.finish_attempt(ev.event_id, exec_id, ok, now or utc_now()):
                delivered += int(ok)
                requeued += int(not ok)
            if not ok:
                failed += 1
        return DeliverySummary(
            delivered=delivered,
            failed=failed,
            requeued=requeued,
            alerts_log=str(self.alerts_log) if self.alerts_log is not None else None,
        )
