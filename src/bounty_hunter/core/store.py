"""Transactional SQLite WAL store with PRAGMA database_list binding checks."""

from __future__ import annotations

import contextlib
import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator, Optional

from bounty_hunter.core.models import (
    ApprovalRecord,
    BudgetTier,
    CaseRecord,
    CostEntry,
    NotificationEvent,
    ProgramDetail,
    Role,
    ScopeAsset,
    ScopeDiff,
    TaskRecord,
    TaskStatus,
    utc_now,
)


class StoreBindingError(RuntimeError):
    """Raised when a SQLite connection is not bound to the expected on-disk file."""


CORE_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS programs (
    program_key           TEXT PRIMARY KEY,
    platform              TEXT NOT NULL,
    handle                TEXT NOT NULL,
    name                  TEXT NOT NULL,
    program_url           TEXT NOT NULL,
    policy_url            TEXT NOT NULL,
    submission_state      TEXT NOT NULL,
    offers_bounties       INTEGER NOT NULL DEFAULT 0,
    resolved_report_count INTEGER NOT NULL DEFAULT 0,
    max_payout            INTEGER NOT NULL DEFAULT 0,
    payout_currency       TEXT NOT NULL DEFAULT 'USD',
    cash_paying           INTEGER NOT NULL DEFAULT 0,
    cash_bounty_verified  INTEGER NOT NULL DEFAULT 0,
    allow_active_testing  INTEGER NOT NULL DEFAULT 0,
    policy_evidence       TEXT NOT NULL DEFAULT '',
    scope_hash            TEXT NOT NULL DEFAULT '',
    verified_at           TEXT,
    updated_at            TEXT NOT NULL,
    detail_json           TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scope_assets (
    asset_key       TEXT PRIMARY KEY,
    program_key     TEXT NOT NULL REFERENCES programs(program_key) ON DELETE CASCADE,
    asset_type      TEXT NOT NULL,
    identifier      TEXT NOT NULL,
    origin          TEXT NOT NULL DEFAULT '',
    ref             TEXT NOT NULL DEFAULT '',
    bounty_eligible INTEGER NOT NULL DEFAULT 0,
    asset_json      TEXT NOT NULL,
    updated_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scope_diffs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    program_key TEXT NOT NULL REFERENCES programs(program_key) ON DELETE CASCADE,
    added_json  TEXT NOT NULL,
    removed_json TEXT NOT NULL,
    changed_json TEXT NOT NULL,
    recorded_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cases (
    case_id        TEXT PRIMARY KEY,
    program_key    TEXT NOT NULL REFERENCES programs(program_key) ON DELETE RESTRICT,
    workspace_path TEXT NOT NULL,
    scope_hash     TEXT NOT NULL,
    status         TEXT NOT NULL,
    synthetic      INTEGER NOT NULL DEFAULT 0,
    metadata_json  TEXT NOT NULL DEFAULT '{}',
    created_at     TEXT NOT NULL,
    updated_at     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tasks (
    task_id           TEXT PRIMARY KEY,
    case_id           TEXT NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
    role              TEXT NOT NULL,
    status            TEXT NOT NULL,
    assignee          TEXT NOT NULL DEFAULT '',
    idempotency_key   TEXT UNIQUE NOT NULL,
    workspace_kind    TEXT NOT NULL DEFAULT 'dir',
    workspace_path    TEXT NOT NULL DEFAULT '',
    parent_id         TEXT REFERENCES tasks(task_id) ON DELETE SET NULL,
    priority          INTEGER NOT NULL DEFAULT 0,
    ev_score          REAL NOT NULL DEFAULT 0.0,
    budget_tier       TEXT NOT NULL DEFAULT 'tier_0',
    allocated_seconds INTEGER NOT NULL DEFAULT 420,
    max_turns         INTEGER NOT NULL DEFAULT 12,
    turns_used        INTEGER NOT NULL DEFAULT 0,
    worker_pid        INTEGER,
    worker_started_at INTEGER,
    last_heartbeat_at TEXT,
    attempt           INTEGER NOT NULL DEFAULT 0,
    last_error        TEXT,
    created_at        TEXT NOT NULL,
    updated_at        TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS task_edges (
    parent_id  TEXT NOT NULL REFERENCES tasks(task_id) ON DELETE CASCADE,
    child_id   TEXT NOT NULL REFERENCES tasks(task_id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    PRIMARY KEY (parent_id, child_id)
);

CREATE TABLE IF NOT EXISTS task_events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id    TEXT NOT NULL REFERENCES tasks(task_id) ON DELETE CASCADE,
    kind       TEXT NOT NULL,
    payload    TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS checklists (
    case_id        TEXT PRIMARY KEY REFERENCES cases(case_id) ON DELETE CASCADE,
    checklist_json TEXT NOT NULL,
    updated_at     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS approvals (
    approval_id TEXT PRIMARY KEY,
    case_id     TEXT NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
    finding_id  TEXT NOT NULL,
    approver    TEXT NOT NULL,
    action      TEXT NOT NULL,
    approved    INTEGER NOT NULL DEFAULT 0,
    consumed    INTEGER NOT NULL DEFAULT 0,
    scope_hash  TEXT NOT NULL,
    approved_at TEXT NOT NULL,
    consumed_at TEXT
);

CREATE TABLE IF NOT EXISTS cost_ledger (
    entry_id      TEXT PRIMARY KEY,
    case_id       TEXT NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
    task_id       TEXT NOT NULL,
    role          TEXT NOT NULL,
    provider      TEXT NOT NULL,
    model         TEXT NOT NULL,
    family        TEXT NOT NULL,
    input_tokens  INTEGER NOT NULL DEFAULT 0,
    output_tokens INTEGER NOT NULL DEFAULT 0,
    cached_tokens INTEGER NOT NULL DEFAULT 0,
    cost_usd      REAL NOT NULL DEFAULT 0.0,
    latency_ms    REAL NOT NULL DEFAULT 0.0,
    created_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS notifications_outbox (
    event_id     TEXT PRIMARY KEY,
    kind         TEXT NOT NULL,
    fingerprint  TEXT NOT NULL UNIQUE,
    payload_json TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'pending',
    execution_id TEXT,
    created_at   TEXT NOT NULL,
    sent_at      TEXT,
    acked_at     TEXT
);

CREATE INDEX IF NOT EXISTS idx_tasks_status_prio ON tasks(status, priority DESC, ev_score DESC);
CREATE INDEX IF NOT EXISTS idx_tasks_case ON tasks(case_id);
CREATE INDEX IF NOT EXISTS idx_scope_assets_prog ON scope_assets(program_key);
CREATE INDEX IF NOT EXISTS idx_cost_case_created ON cost_ledger(case_id, created_at);
CREATE INDEX IF NOT EXISTS idx_outbox_status ON notifications_outbox(status);
"""


def _iso(dt: Optional[datetime]) -> Optional[str]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.isoformat()


def _parse_dt(raw: Optional[str]) -> Optional[datetime]:
    if not raw:
        return None
    text = raw.strip()
    dt = datetime.fromisoformat(text[:-1] + "+00:00" if text.endswith("Z") else text)
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def _asset_to_dict(a: ScopeAsset) -> dict[str, Any]:
    return {
        "platform": a.platform,
        "program_handle": a.program_handle,
        "asset_type": a.asset_type,
        "identifier": a.identifier,
        "origin": a.origin,
        "paths": list(a.paths),
        "excluded_paths": list(a.excluded_paths),
        "ref": a.ref,
        "bounty_eligible": a.bounty_eligible,
        "max_severity": a.max_severity,
        "instruction": a.instruction,
    }


def _asset_from_dict(d: dict[str, Any]) -> ScopeAsset:
    return ScopeAsset(
        platform=d["platform"],
        program_handle=d["program_handle"],
        asset_type=d["asset_type"],
        identifier=d["identifier"],
        origin=d.get("origin", ""),
        paths=tuple(d.get("paths") or ()),
        excluded_paths=tuple(d.get("excluded_paths") or ()),
        ref=d.get("ref", ""),
        bounty_eligible=bool(d.get("bounty_eligible", False)),
        max_severity=d.get("max_severity", ""),
        instruction=d.get("instruction", ""),
    )


class Store:
    """Dedicated SQLite WAL store with PRAGMA database_list binding enforcement."""

    def __init__(self, db_path: Path | str) -> None:
        raw = str(db_path)
        if not raw or raw == ":memory:" or raw.startswith("file::memory:"):
            raise StoreBindingError("Store refuses in-memory SQLite databases; pass a concrete file path")
        self.db_path = Path(raw).expanduser().resolve()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.db_path), isolation_level=None, timeout=30.0, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        try:
            self.conn.execute("PRAGMA busy_timeout=30000")
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute("PRAGMA synchronous=NORMAL")
            self.conn.execute("PRAGMA foreign_keys=ON")
            self.verify_binding(self.conn)
            self.conn.executescript(CORE_SCHEMA_SQL)
        except BaseException:
            with contextlib.suppress(Exception):
                self.conn.close()
            raise

    def close(self) -> None:
        with contextlib.suppress(Exception):
            self.conn.close()

    def verify_binding(self, conn: Optional[sqlite3.Connection] = None) -> Path:
        """Prove via ``PRAGMA database_list`` that *conn* points at ``self.db_path``."""
        target = conn or self.conn
        try:
            rows = target.execute("PRAGMA database_list").fetchall()
        except sqlite3.Error as exc:
            raise StoreBindingError(f"cannot inspect database_list: {exc}") from exc
        for row in rows:
            if row[1] == "main":
                file_path = row[2]
                if not isinstance(file_path, str) or not file_path.strip():
                    raise StoreBindingError("connection has no on-disk main database")
                actual = Path(file_path).expanduser().resolve()
                if actual != self.db_path:
                    raise StoreBindingError(
                        f"connection bound to {str(actual)!r}, expected {str(self.db_path)!r}"
                    )
                return actual
        raise StoreBindingError("connection exposes no main database")

    @contextlib.contextmanager
    def write_txn(self) -> Iterator[sqlite3.Connection]:
        self.verify_binding()
        if getattr(self.conn, "in_transaction", False):
            yield self.conn
            return
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            yield self.conn
        except BaseException:
            with contextlib.suppress(sqlite3.OperationalError):
                self.conn.execute("ROLLBACK")
            raise
        else:
            self.conn.execute("COMMIT")

    # --- Programs & scope diffs ---

    def upsert_program(self, detail: ProgramDetail) -> ScopeDiff:
        s = detail.summary
        now_iso = _iso(utc_now()) or ""
        new_assets = {a.asset_key: a for a in detail.assets}
        detail_payload = {
            "policy_text": detail.policy_text,
            "policy_evidence": detail.policy_evidence,
            "accepted_payout_currencies": list(detail.accepted_payout_currencies),
            "rate_limits": dict(detail.rate_limits),
            "required_headers": dict(detail.required_headers),
            "exclusions": list(detail.exclusions),
        }
        with self.write_txn():
            existing_rows = self.conn.execute(
                "SELECT asset_key, asset_json FROM scope_assets WHERE program_key = ?",
                (detail.program_key,),
            ).fetchall()
            old_assets = {r["asset_key"]: _asset_from_dict(json.loads(r["asset_json"])) for r in existing_rows}

            added = [a for k, a in new_assets.items() if k not in old_assets]
            removed = [a for k, a in old_assets.items() if k not in new_assets]
            changed = [
                a
                for k, a in new_assets.items()
                if k in old_assets and _asset_to_dict(a) != _asset_to_dict(old_assets[k])
            ]

            self.conn.execute(
                """
                INSERT INTO programs (
                    program_key, platform, handle, name, program_url, policy_url,
                    submission_state, offers_bounties, resolved_report_count,
                    max_payout, payout_currency, cash_paying, cash_bounty_verified,
                    allow_active_testing, policy_evidence, scope_hash, verified_at,
                    updated_at, detail_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(program_key) DO UPDATE SET
                    name = excluded.name,
                    program_url = excluded.program_url,
                    policy_url = excluded.policy_url,
                    submission_state = excluded.submission_state,
                    offers_bounties = excluded.offers_bounties,
                    resolved_report_count = excluded.resolved_report_count,
                    max_payout = excluded.max_payout,
                    payout_currency = excluded.payout_currency,
                    cash_paying = excluded.cash_paying,
                    cash_bounty_verified = excluded.cash_bounty_verified,
                    allow_active_testing = excluded.allow_active_testing,
                    policy_evidence = excluded.policy_evidence,
                    scope_hash = excluded.scope_hash,
                    verified_at = excluded.verified_at,
                    updated_at = excluded.updated_at,
                    detail_json = excluded.detail_json
                """,
                (
                    detail.program_key,
                    s.platform,
                    s.handle,
                    s.name,
                    s.program_url,
                    s.policy_url,
                    s.submission_state,
                    int(s.offers_bounties),
                    int(s.resolved_report_count),
                    int(s.max_payout),
                    s.payout_currency,
                    int(detail.cash_paying),
                    int(detail.cash_bounty_verified),
                    int(detail.allow_active_testing),
                    detail.policy_evidence,
                    detail.scope_hash,
                    _iso(detail.verified_at),
                    now_iso,
                    json.dumps(detail_payload),
                ),
            )
            self.conn.execute("DELETE FROM scope_assets WHERE program_key = ?", (detail.program_key,))
            for key, asset in new_assets.items():
                self.conn.execute(
                    """
                    INSERT INTO scope_assets (
                        asset_key, program_key, asset_type, identifier, origin,
                        ref, bounty_eligible, asset_json, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        key,
                        detail.program_key,
                        asset.asset_type,
                        asset.identifier,
                        asset.origin,
                        asset.ref,
                        int(asset.bounty_eligible),
                        json.dumps(_asset_to_dict(asset)),
                        now_iso,
                    ),
                )
            if added or removed or changed:
                self.conn.execute(
                    """
                    INSERT INTO scope_diffs (program_key, added_json, removed_json, changed_json, recorded_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        detail.program_key,
                        json.dumps([_asset_to_dict(a) for a in added]),
                        json.dumps([_asset_to_dict(a) for a in removed]),
                        json.dumps([_asset_to_dict(a) for a in changed]),
                        now_iso,
                    ),
                )
        return ScopeDiff(
            program_key=detail.program_key,
            added=tuple(added),
            removed=tuple(removed),
            changed=tuple(changed),
        )

    def get_program_row(self, program_key: str) -> Optional[dict[str, Any]]:
        row = self.conn.execute("SELECT * FROM programs WHERE program_key = ?", (program_key,)).fetchone()
        return dict(row) if row is not None else None

    # --- Cases & Tasks ---

    def upsert_case(self, case: CaseRecord) -> None:
        with self.write_txn():
            self.conn.execute(
                """
                INSERT INTO cases (
                    case_id, program_key, workspace_path, scope_hash,
                    status, synthetic, metadata_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(case_id) DO UPDATE SET
                    workspace_path = excluded.workspace_path,
                    scope_hash = excluded.scope_hash,
                    status = excluded.status,
                    synthetic = excluded.synthetic,
                    metadata_json = excluded.metadata_json,
                    updated_at = excluded.updated_at
                """,
                (
                    case.case_id,
                    case.program_key,
                    case.workspace_path,
                    case.scope_hash,
                    case.status,
                    int(case.synthetic or case.case_id.startswith("synthetic-")),
                    json.dumps(case.metadata),
                    _iso(case.created_at) or "",
                    _iso(case.updated_at) or "",
                ),
            )

    def get_case(self, case_id: str) -> Optional[CaseRecord]:
        row = self.conn.execute("SELECT * FROM cases WHERE case_id = ?", (case_id,)).fetchone()
        if row is None:
            return None
        return CaseRecord(
            case_id=row["case_id"],
            program_key=row["program_key"],
            workspace_path=row["workspace_path"],
            scope_hash=row["scope_hash"],
            status=row["status"],
            synthetic=bool(row["synthetic"]),
            created_at=_parse_dt(row["created_at"]) or utc_now(),
            updated_at=_parse_dt(row["updated_at"]) or utc_now(),
            metadata=json.loads(row["metadata_json"] or "{}"),
        )

    def insert_task(self, task: TaskRecord) -> None:
        with self.write_txn():
            self.conn.execute(
                """
                INSERT INTO tasks (
                    task_id, case_id, role, status, assignee, idempotency_key,
                    workspace_kind, workspace_path, parent_id, priority, ev_score,
                    budget_tier, allocated_seconds, max_turns, turns_used,
                    worker_pid, worker_started_at, last_heartbeat_at, attempt,
                    last_error, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    task.task_id,
                    task.case_id,
                    task.role.value,
                    task.status.value,
                    task.assignee,
                    task.idempotency_key,
                    task.workspace_kind,
                    task.workspace_path,
                    task.parent_id,
                    int(task.priority),
                    float(task.ev_score),
                    task.budget_tier.value,
                    int(task.allocated_seconds),
                    int(task.max_turns),
                    int(task.turns_used),
                    task.worker_pid,
                    task.worker_started_at,
                    _iso(task.last_heartbeat_at),
                    int(task.attempt),
                    task.last_error,
                    _iso(task.created_at) or "",
                    _iso(task.updated_at) or "",
                ),
            )
            if task.parent_id is not None:
                self.conn.execute(
                    "INSERT OR IGNORE INTO task_edges (parent_id, child_id, created_at) VALUES (?, ?, ?)",
                    (task.parent_id, task.task_id, _iso(utc_now()) or ""),
                )

    def _row_to_task(self, row: sqlite3.Row) -> TaskRecord:
        return TaskRecord(
            task_id=row["task_id"],
            case_id=row["case_id"],
            role=Role(row["role"]),
            status=TaskStatus(row["status"]),
            assignee=row["assignee"],
            idempotency_key=row["idempotency_key"],
            workspace_kind=row["workspace_kind"],
            workspace_path=row["workspace_path"],
            parent_id=row["parent_id"],
            priority=int(row["priority"]),
            ev_score=float(row["ev_score"]),
            budget_tier=BudgetTier(row["budget_tier"]),
            allocated_seconds=int(row["allocated_seconds"]),
            max_turns=int(row["max_turns"]),
            turns_used=int(row["turns_used"]),
            worker_pid=row["worker_pid"],
            worker_started_at=row["worker_started_at"],
            last_heartbeat_at=_parse_dt(row["last_heartbeat_at"]),
            attempt=int(row["attempt"]),
            last_error=row["last_error"],
            created_at=_parse_dt(row["created_at"]) or utc_now(),
            updated_at=_parse_dt(row["updated_at"]) or utc_now(),
        )

    def get_task(self, task_id: str) -> Optional[TaskRecord]:
        row = self.conn.execute("SELECT * FROM tasks WHERE task_id = ?", (task_id,)).fetchone()
        return self._row_to_task(row) if row is not None else None

    def get_task_by_key(self, idempotency_key: str) -> Optional[TaskRecord]:
        row = self.conn.execute("SELECT * FROM tasks WHERE idempotency_key = ?", (idempotency_key,)).fetchone()
        return self._row_to_task(row) if row is not None else None

    def list_tasks(
        self,
        *,
        case_id: Optional[str] = None,
        status: Optional[TaskStatus] = None,
    ) -> list[TaskRecord]:
        clauses: list[str] = []
        params: list[Any] = []
        if case_id is not None:
            clauses.append("case_id = ?")
            params.append(case_id)
        if status is not None:
            clauses.append("status = ?")
            params.append(status.value)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self.conn.execute(
            f"SELECT * FROM tasks {where} ORDER BY priority DESC, ev_score DESC, created_at ASC",
            params,
        ).fetchall()
        return [self._row_to_task(r) for r in rows]

    def list_edges(self, case_id: Optional[str] = None) -> list[tuple[str, str]]:
        if case_id is None:
            rows = self.conn.execute("SELECT parent_id, child_id FROM task_edges").fetchall()
        else:
            rows = self.conn.execute(
                """
                SELECT e.parent_id, e.child_id
                FROM task_edges e
                JOIN tasks p ON p.task_id = e.parent_id
                WHERE p.case_id = ?
                """,
                (case_id,),
            ).fetchall()
        return [(str(r["parent_id"]), str(r["child_id"])) for r in rows]

    def record_task_event(self, task_id: str, kind: str, payload: Optional[dict[str, Any]] = None) -> None:
        with self.write_txn():
            self.conn.execute(
                "INSERT INTO task_events (task_id, kind, payload, created_at) VALUES (?, ?, ?, ?)",
                (task_id, kind, json.dumps(payload or {}), _iso(utc_now()) or ""),
            )

    # --- Checklists ---

    def save_checklist(self, case_id: str, payload: dict[str, Any]) -> None:
        with self.write_txn():
            self.conn.execute(
                """
                INSERT INTO checklists (case_id, checklist_json, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(case_id) DO UPDATE SET
                    checklist_json = excluded.checklist_json,
                    updated_at = excluded.updated_at
                """,
                (case_id, json.dumps(payload), _iso(utc_now()) or ""),
            )

    def load_checklist(self, case_id: str) -> Optional[dict[str, Any]]:
        row = self.conn.execute("SELECT checklist_json FROM checklists WHERE case_id = ?", (case_id,)).fetchone()
        return json.loads(row["checklist_json"]) if row is not None else None

    # --- Approvals (atomic single-use) ---

    def save_approval(self, approval: ApprovalRecord) -> None:
        with self.write_txn():
            self.conn.execute(
                """
                INSERT INTO approvals (
                    approval_id, case_id, finding_id, approver, action,
                    approved, consumed, scope_hash, approved_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    approval.approval_id,
                    approval.case_id,
                    approval.finding_id,
                    approval.approver,
                    approval.action,
                    int(approval.approved),
                    int(approval.consumed),
                    approval.scope_hash,
                    _iso(approval.approved_at) or "",
                ),
            )

    def consume_approval_atomic(
        self,
        approval_id: str,
        *,
        case_id: str,
        finding_id: str,
        scope_hash: str,
        now: Optional[datetime] = None,
        max_age: timedelta = timedelta(hours=24),
    ) -> bool:
        """Atomically verify freshness (<= 24h, non-future) and consume an owner approval."""
        current = now or utc_now()
        if current.tzinfo is None:
            raise ValueError("now must be timezone-aware")
        with self.write_txn():
            row = self.conn.execute(
                """
                SELECT approved_at
                FROM approvals
                WHERE approval_id = ?
                  AND case_id = ?
                  AND finding_id = ?
                  AND approver = 'owner'
                  AND action = 'submit-public-report'
                  AND approved = 1
                  AND consumed = 0
                  AND scope_hash = ?
                """,
                (approval_id, case_id, finding_id, scope_hash),
            ).fetchone()
            if row is None or not row["approved_at"]:
                return False
            try:
                raw_ts = str(row["approved_at"]).strip()
                approved_dt = datetime.fromisoformat(raw_ts[:-1] + "+00:00" if raw_ts.endswith("Z") else raw_ts)
            except ValueError:
                return False
            if approved_dt.tzinfo is None:
                return False
            age = current - approved_dt
            if age < timedelta(0) or age > max_age:
                return False
            cur = self.conn.execute(
                """
                UPDATE approvals
                SET consumed = 1, consumed_at = ?
                WHERE approval_id = ?
                  AND case_id = ?
                  AND finding_id = ?
                  AND approver = 'owner'
                  AND action = 'submit-public-report'
                  AND approved = 1
                  AND consumed = 0
                  AND scope_hash = ?
                """,
                (_iso(current), approval_id, case_id, finding_id, scope_hash),
            )
            return cur.rowcount == 1

    # --- Cost Ledger ---

    def record_cost(self, entry: CostEntry) -> None:
        with self.write_txn():
            self.conn.execute(
                """
                INSERT INTO cost_ledger (
                    entry_id, case_id, task_id, role, provider, model, family,
                    input_tokens, output_tokens, cached_tokens, cost_usd, latency_ms, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry.entry_id,
                    entry.case_id,
                    entry.task_id,
                    entry.role,
                    entry.provider,
                    entry.model,
                    entry.family,
                    int(entry.input_tokens),
                    int(entry.output_tokens),
                    int(entry.cached_tokens),
                    float(entry.cost_usd),
                    float(entry.latency_ms),
                    _iso(entry.created_at) or "",
                ),
            )

    def get_case_spend(self, case_id: str) -> float:
        row = self.conn.execute(
            "SELECT COALESCE(SUM(cost_usd), 0.0) FROM cost_ledger WHERE case_id = ?",
            (case_id,),
        ).fetchone()
        return float(row[0] or 0.0)

    def get_daily_spend(self, day_utc: Optional[datetime] = None) -> float:
        prefix = (_iso(day_utc or utc_now()) or "")[:10]
        row = self.conn.execute(
            "SELECT COALESCE(SUM(cost_usd), 0.0) FROM cost_ledger WHERE created_at LIKE ?",
            (f"{prefix}%",),
        ).fetchone()
        return float(row[0] or 0.0)

    # --- Notifications Outbox ---

    def enqueue_notification(self, event: NotificationEvent) -> NotificationEvent:
        with self.write_txn():
            existing = self.conn.execute(
                "SELECT * FROM notifications_outbox WHERE fingerprint = ?",
                (event.fingerprint,),
            ).fetchone()
            if existing is not None:
                return self._row_to_notification(existing)
            self.conn.execute(
                """
                INSERT INTO notifications_outbox (
                    event_id, kind, fingerprint, payload_json, status, execution_id, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.event_id,
                    event.kind,
                    event.fingerprint,
                    json.dumps(dict(event.payload)),
                    event.status,
                    event.execution_id,
                    _iso(event.created_at) or "",
                ),
            )
            return event

    def _row_to_notification(self, row: sqlite3.Row) -> NotificationEvent:
        return NotificationEvent(
            event_id=row["event_id"],
            kind=row["kind"],
            fingerprint=row["fingerprint"],
            payload=json.loads(row["payload_json"]),
            status=row["status"],
            execution_id=row["execution_id"],
            created_at=_parse_dt(row["created_at"]) or utc_now(),
            sent_at=_parse_dt(row["sent_at"]),
            acked_at=_parse_dt(row["acked_at"]),
        )

    def list_notifications(self, status: Optional[str] = None) -> list[NotificationEvent]:
        if status is None:
            rows = self.conn.execute("SELECT * FROM notifications_outbox ORDER BY created_at ASC").fetchall()
        else:
            rows = self.conn.execute(
                "SELECT * FROM notifications_outbox WHERE status = ? ORDER BY created_at ASC",
                (status,),
            ).fetchall()
        return [self._row_to_notification(r) for r in rows]
