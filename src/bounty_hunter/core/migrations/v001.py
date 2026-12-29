"""Create the original core schema and add the durable notification attempt count."""

import sqlite3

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


def upgrade(conn: sqlite3.Connection, schema: str) -> None:
    # executescript implicitly commits an open transaction.
    statement = ""
    for line in schema.splitlines(keepends=True):
        statement += line
        if sqlite3.complete_statement(statement):
            conn.execute(statement)
            statement = ""
    if statement.strip():
        raise sqlite3.DatabaseError("incomplete baseline schema")
    conn.execute("ALTER TABLE notifications_outbox ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0")
