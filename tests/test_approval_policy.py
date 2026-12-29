"""Generated authorization properties and finite transition sequences against SQLite."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from itertools import product
import sqlite3
from threading import Barrier

from hypothesis import given, settings, strategies as st
import pytest

from bounty_hunter.core.approvals import permits_consumption
from bounty_hunter.core.models import ApprovalRecord
from bounty_hunter.core.store import Store

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
RECORD = ApprovalRecord("id", "c", "f", "owner", "submit-public-report", True, False, "scope", NOW)
BINDING = dict(case_id="c", finding_id="f", scope_hash="scope")


@settings(max_examples=250, derandomize=True)
@given(age=st.integers(-100, 172800), limit=st.integers(-100, 172800), offset=st.integers(-12, 14))
def test_absolute_lifetime_and_timezone(age, limit, offset):
    now = (NOW + timedelta(seconds=age)).astimezone(timezone(timedelta(hours=offset)))
    allowed = permits_consumption(RECORD, **BINDING, revoked=False, now=now, max_age=timedelta(seconds=limit))
    assert allowed == (limit > 0 and 0 <= age <= 86400 and age <= limit)


@settings(max_examples=100, derandomize=True)
@given(field=st.sampled_from(tuple(BINDING)), suffix=st.text(min_size=1, max_size=24))
def test_different_binding_never_accepted(field, suffix):
    changed = {**BINDING, field: BINDING[field] + suffix}
    assert not permits_consumption(RECORD, **changed, revoked=False, now=NOW)


@pytest.fixture
def database(tmp_path):
    with closing(Store(tmp_path / "core.db")) as store:
        store.conn.execute("""
            INSERT INTO programs(program_key,platform,handle,name,program_url,policy_url,
                submission_state,updated_at,scope_hash,detail_json)
            VALUES ('p','test','test','test','','','',?,'scope','{}')
        """, (NOW.isoformat(),))
        store.conn.execute("""
            INSERT INTO cases(case_id,program_key,workspace_path,scope_hash,status,created_at,updated_at)
            VALUES ('c','p','','scope','test',?,?)
        """, (NOW.isoformat(), NOW.isoformat()))
        yield store


def test_every_four_step_history(database):
    # The oracle remembers terminal decisions even after the clock moves back.
    for n, sequence in enumerate(product(("use", "revoke", "expired", "mismatch"), repeat=4)):
        key = str(n)
        database.save_approval(replace(RECORD, approval_id=key))
        available = True
        for action in sequence:
            if action == "revoke":
                ok = database.revoke_approval(key, now=NOW)
            else:
                stamp = NOW + timedelta(days=2) if action == "expired" else NOW
                params = BINDING if action != "mismatch" else {**BINDING, "finding_id": "other"}
                ok = database.consume_approval_atomic(key, **params, now=stamp, max_age=timedelta(days=7))
            assert ok is (available and action in ("use", "revoke")), sequence
            if action != "mismatch":
                available = False


def test_competing_consumers(database):
    database.save_approval(RECORD)
    start = Barrier(4, timeout=10)

    def consume(_):
        with closing(Store(database.db_path)) as other:
            start.wait()
            return other.consume_approval_atomic("id", **BINDING, now=NOW)

    with ThreadPoolExecutor(4) as pool:
        assert sum(pool.map(consume, range(4))) == 1


def test_stale_case_binding_and_naive_dates(database):
    with pytest.raises(ValueError):
        database.save_approval(replace(RECORD, approved_at=NOW.replace(tzinfo=None)))
    database.save_approval(RECORD)
    database.conn.execute("UPDATE cases SET scope_hash='changed'")
    assert not database.consume_approval_atomic("id", **BINDING, now=NOW)
    with pytest.raises(sqlite3.IntegrityError):
        database.conn.execute("UPDATE approvals SET scope_hash='changed'")


def test_revoke_survives_reopen_and_update(database):
    database.save_approval(RECORD)
    assert database.revoke_approval("id", now=NOW)
    with closing(Store(database.db_path)) as other:
        assert not other.consume_approval_atomic("id", **BINDING, now=NOW)
        with pytest.raises(sqlite3.IntegrityError):
            other.conn.execute("UPDATE approvals SET approved=1, revoked_at=NULL")


@pytest.mark.parametrize("change", [
    {"approval_id": ""}, {"approved": False}, {"consumed": True}, {"approver": "other"},
    {"action": "different"}, {"approved_at": NOW.replace(tzinfo=None)},
])
def test_non_authorizing_record(change):
    assert not permits_consumption(replace(RECORD, **change), **BINDING, revoked=False, now=NOW)


def test_closed_age_boundary():
    assert permits_consumption(RECORD, **BINDING, revoked=False, now=NOW + timedelta(days=1))
    assert not permits_consumption(RECORD, **BINDING, revoked=False, now=NOW - timedelta(microseconds=1))
    assert not permits_consumption(RECORD, **BINDING, revoked=True, now=NOW)
    assert not permits_consumption(RECORD, **BINDING, revoked=False, now=NOW + timedelta(hours=25),
                                   max_age=timedelta(hours=48))
