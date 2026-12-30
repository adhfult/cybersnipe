"""Synthetic maintenance and fault-injection tests. No live workspace is opened."""

from contextlib import closing
from datetime import datetime, timedelta, timezone
import json
import sqlite3
import subprocess
import sys

import pytest

from bounty_hunter import maintenance
from bounty_hunter.core import history
from bounty_hunter.core.config import validate_configs
from bounty_hunter.core.migrations import CORE_SCHEMA_SQL, SCHEMA_VERSION, StoreBindingError
from bounty_hunter.core.notifications import NotificationOutbox
from bounty_hunter.core.recovery import database_health, snapshot
from bounty_hunter.core.store import Store

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)


def test_status_has_no_workspace_writes(tmp_path, capsys):
    assert maintenance.main(["status", "--workspace", str(tmp_path), "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["database"] == {"state": "absent"}
    assert report["configuration"]["providers"]["declared"] == 0
    assert not list(tmp_path.iterdir())


def test_status_recognizes_workspace_dotenv_keys(tmp_path, monkeypatch):
    key = "CYBER_MAINT_DOTENV_KEY"
    config = tmp_path / "config"
    config.mkdir()
    (config / "routing.yaml").write_text(
        "providers:\n"
        "  cloud:\n"
        "    type: openai_compat\n"
        "    base_url: https://example.com/v1\n"
        "    api_key_env: CYBER_MAINT_DOTENV_KEY\n"
        "    family: cloud\n"
        "    local: false\n"
        "roles:\n"
        "  lead_analyst:\n"
        "    provider: cloud\n"
        "    model: demo\n",
        encoding="utf-8",
    )
    monkeypatch.delenv(key, raising=False)
    missing = maintenance.status(tmp_path)
    assert missing["healthy"]
    assert missing["configuration"]["warnings"] == 1

    (tmp_path / ".env").write_text(f"{key}=workspace-secret\n", encoding="utf-8")
    (tmp_path / ".env").chmod(0o600)
    recognized = maintenance.status(tmp_path)
    assert recognized["healthy"]
    assert recognized["configuration"]["warnings"] == 0


def test_report_redacts_private_data(tmp_path, capsys):
    config = tmp_path / "config"
    config.mkdir()
    canary = "private-canary"
    (config / "routing.json").write_text(json.dumps({"providers": {canary: {"local": False}}}))
    db = tmp_path / "state/pipeline.db"
    with closing(Store(db)) as store:
        NotificationOutbox(store).enqueue(canary, canary, {"private": canary})
        assert maintenance.main(["status", "--workspace", str(tmp_path), "--json", "--record"]) == 0
        result = capsys.readouterr()
        assert canary not in result.out + result.err
        assert json.loads(result.out)["database"]["notifications"]["pending"] == 1
    metrics = db.with_name("diagnostics.sqlite3")
    assert canary.encode() not in metrics.read_bytes()
    assert metrics.stat().st_mode & 0o777 == 0o600
    (config / "routing.json").write_text('{"providers": ["private-canary",')
    assert maintenance.main(["status", "--workspace", str(tmp_path), "--json"]) == 1
    assert canary not in capsys.readouterr().out
    assert canary not in str(validate_configs(tmp_path))


def test_online_snapshot_survives_source_change(tmp_path):
    path, dest = tmp_path / "live.db", tmp_path / "backup.db"
    with closing(Store(path)) as producer:
        box = NotificationOutbox(producer)
        box.enqueue("sample", "one", {})
        assert snapshot(path, dest) == SCHEMA_VERSION
        box.enqueue("sample", "two", {})
        assert database_health(path)["notifications"]["pending"] == 2
    assert dest.stat().st_mode & 0o777 == 0o600
    assert database_health(dest)["notifications"]["pending"] == 1
    before = dest.read_bytes()
    with pytest.raises(FileExistsError):
        snapshot(path, dest)
    assert before == dest.read_bytes()
    restored = tmp_path / "restored.db"
    snapshot(dest, restored)
    assert database_health(restored)["state"] == "recovery_required"
    assert database_health(restored)["notifications"]["pending"] == 1
    with pytest.raises(StoreBindingError, match="reconciliation"):
        Store(restored)


def test_refuses_bad_sources_and_leftover_sidecars(tmp_path):
    path, dest = tmp_path / "foreign.db", tmp_path / "backup.db"
    path.write_bytes(b"invalid" * 100)
    with pytest.raises(sqlite3.DatabaseError):
        snapshot(path, dest)
    assert not dest.exists()
    foreign = tmp_path / "unrelated.db"
    with closing(sqlite3.connect(foreign)) as conn:
        conn.execute("CREATE TABLE unrelated (value)")
    original = foreign.read_bytes()
    with pytest.raises(StoreBindingError):
        Store(foreign)
    assert original == foreign.read_bytes()
    link = tmp_path / "alias.db"
    link.symlink_to(path)
    with pytest.raises(ValueError):
        snapshot(link, dest)
    (tmp_path / "backup.db-wal").write_bytes(b"old")
    with pytest.raises(FileExistsError):
        snapshot(path, dest)
    assert not dest.exists()


def test_schema_one_and_failed_upgrade(tmp_path, monkeypatch):
    path = tmp_path / "state.db"
    with closing(sqlite3.connect(path)) as original:
        original.executescript(CORE_SCHEMA_SQL)
        original.execute("ALTER TABLE notifications_outbox ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0")
        original.execute("PRAGMA user_version=1")
    assert database_health(path)["state"] == "upgrade_required"
    backup = tmp_path / "before.db"
    assert snapshot(path, backup) == 1

    def failure(conn):
        conn.execute("ALTER TABLE approvals ADD COLUMN revoked_at TEXT")
        raise sqlite3.OperationalError("synthetic disk error")

    with monkeypatch.context() as patch:
        patch.setattr("bounty_hunter.core.migrations.v002.upgrade", failure)
        with pytest.raises(sqlite3.OperationalError):
            Store(path)
    with closing(sqlite3.connect(path)) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 1
        assert "revoked_at" not in {row[1] for row in conn.execute("PRAGMA table_info(approvals)")}
    Store(path).close()
    assert database_health(path)["state"] == "current"
    assert database_health(backup)["version"] == 1


def test_uncommitted_process_death_and_lock_timeout(tmp_path):
    path = tmp_path / "state.db"
    Store(path).close()
    program = """
import os, sqlite3, sys
db = sqlite3.connect(sys.argv[1])
db.execute("BEGIN IMMEDIATE")
db.execute("INSERT INTO notifications_outbox(event_id,kind,fingerprint,payload_json,created_at) "
           "VALUES ('event','sample','value','{}','2026-01-01T00:00:00Z')")
os._exit(37)
"""
    result = subprocess.run([sys.executable, "-I", "-c", program, str(path)], timeout=10)
    assert result.returncode == 37
    with closing(Store(path)) as first, closing(Store(path)) as second:
        assert not first.list_notifications()
        second.conn.execute("PRAGMA busy_timeout=15")
        with first.write_txn(), pytest.raises(sqlite3.OperationalError, match="locked"):
            NotificationOutbox(second).enqueue("sample", "one", {})
        assert not second.conn.in_transaction
        NotificationOutbox(second).enqueue("sample", "one", {})


def test_nested_transaction_isolation(tmp_path):
    with closing(Store(tmp_path / "core.db")) as store:
        box = NotificationOutbox(store)
        with store.write_txn():
            box.enqueue("sample", "keep", {})
            with pytest.raises(RuntimeError), store.write_txn():
                box.enqueue("sample", "discard", {})
                raise RuntimeError("interrupt inner write")
        assert [row.fingerprint for row in box.list_pending()] == ["keep"]


def test_retention_preview_boundary_and_receipt(tmp_path):
    samples = tmp_path / "metrics.db"
    report = {"healthy": True, "database": {}, "elapsed_ms": 2}
    for age in (31, 30, 1):
        history.record(samples, report, NOW - timedelta(days=age))
    before = samples.read_bytes()
    assert history.prune(samples, 30, NOW) == {"eligible": 1, "removed": 0}
    assert samples.read_bytes() == before
    assert history.prune(samples, 30, NOW, apply=True)["removed"] == 1
    assert history.prune(samples, 30, NOW, apply=True)["removed"] == 0
    with closing(sqlite3.connect(samples)) as db:
        assert db.execute("SELECT count(*) FROM samples").fetchone()[0] == 2
        assert db.execute("SELECT removed FROM cleanups").fetchall() == [(1,)]
    with pytest.raises(ValueError):
        history.prune(samples, 0, NOW, apply=True)


def test_retention_never_touches_core_or_links(tmp_path):
    path = tmp_path / "core.db"
    Store(path).close()
    path.chmod(0o600)
    before = path.read_bytes()
    with pytest.raises(ValueError):
        history.prune(path, 1, NOW, apply=True)
    alias = tmp_path / "alias"
    alias.symlink_to(path)
    with pytest.raises(ValueError):
        history.prune(alias, 1, NOW, apply=True)
    assert before == path.read_bytes()


@pytest.mark.parametrize("version", [0, 1])
def test_relocated_backup_upgrade_retains_event(tmp_path, capsys, version):
    original = tmp_path / "before.db"
    with closing(sqlite3.connect(original)) as conn:
        conn.executescript(CORE_SCHEMA_SQL)
        if version == 1:
            conn.execute("ALTER TABLE notifications_outbox ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0")
            conn.execute("PRAGMA user_version=1")
        conn.execute("INSERT INTO notifications_outbox(event_id,kind,fingerprint,payload_json,created_at) "
                     "VALUES ('event','sample','value','{}','2026-01-01T00:00:00Z')")
        conn.commit()
    workspace = tmp_path / "relocated workspace"
    dest = workspace / "state/pipeline.db"
    dest.parent.mkdir(parents=True)
    assert maintenance.main(["backup", str(original), str(dest), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["database_version"] == version
    assert maintenance.main(["status", "--workspace", str(workspace), "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["database"]["state"] == "upgrade_required"
    with closing(Store(dest)) as reader:
        assert [n.event_id for n in reader.list_notifications()] == ["event"]
    assert maintenance.main(["status", "--workspace", str(workspace), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["database"]["notifications"]["pending"] == 1
    assert database_health(original)["version"] == version


def test_checkup_requires_standalone_private_file(tmp_path):
    live = tmp_path / "state/pipeline.db"
    with closing(Store(live)):
        pass
    live.chmod(0o600)
    backup = tmp_path / "backup.db"
    snapshot(live, backup)

    def check(path, expected):
        result = maintenance.checkup(tmp_path, path, max_age_hours=24, now=datetime.now(timezone.utc))
        assert not result["healthy"]
        assert result["recovery"]["state"] == expected

    check(live, "same_as_live")
    linked = tmp_path / "linked.db"
    linked.symlink_to(backup)
    check(linked, "invalid_or_unavailable")
    backup.chmod(0o644)
    check(backup, "invalid_or_unavailable")
    backup.chmod(0o600)
    alias = tmp_path / "alias.db"
    alias.hardlink_to(backup)
    check(alias, "invalid_or_unavailable")
    alias.unlink()
    for suffix in ("-wal", "-shm", "-journal"):
        sidecar = tmp_path / ("backup.db" + suffix)
        sidecar.write_bytes(b"synthetic")
        check(backup, "invalid_or_unavailable")
        assert sidecar.read_bytes() == b"synthetic"
        sidecar.unlink()
    backup.write_bytes(b"broken")
    check(backup, "invalid_or_unavailable")


@pytest.mark.parametrize("age,limit,expected", [
    (-1, 1, "future_timestamp"), (3600, 1, "verified"), (3601, 1, "stale"),
    (0, 0, "invalid_or_unavailable"), (0, -1, "invalid_or_unavailable"),
])
def test_checkup_freshness(tmp_path, age, limit, expected, monkeypatch):
    monkeypatch.setattr("bounty_hunter.core.provenance.time_ns", lambda: int((NOW.timestamp() - age) * 1e9))
    import os
    live = tmp_path / "state/pipeline.db"
    Store(live).close()
    backup = tmp_path / "backup.db"
    snapshot(live, backup)
    epoch = NOW.timestamp() - age
    os.utime(backup, (epoch, epoch))
    report = maintenance.checkup(tmp_path, backup, max_age_hours=limit, now=NOW)
    assert report["healthy"] == (expected == "verified")
    assert report["recovery"]["state"] == expected


def test_checkup_refuses_changed_source(tmp_path, monkeypatch):
    from bounty_hunter.core import recovery

    live = tmp_path / "state/pipeline.db"
    Store(live).close()
    backup = tmp_path / "backup.db"
    snapshot(live, backup)

    def swap_source(source, target):
        version = snapshot(source, target)
        backup.rename(tmp_path / "previous.db")
        (tmp_path / "backup.db.manifest.json").rename(tmp_path / "previous.db.manifest.json")
        snapshot(live, backup)
        return version

    monkeypatch.setattr(recovery, "snapshot", swap_source)
    report = maintenance.checkup(tmp_path, backup, max_age_hours=1, now=datetime.now(timezone.utc))
    assert not report["healthy"]
    assert report["recovery"]["state"] == "changed_during_check"


def test_checkup_leaves_old_backup_unmigrated(tmp_path):
    Store(tmp_path / "state/pipeline.db").close()
    backup = tmp_path / "legacy.db"
    with closing(sqlite3.connect(backup)) as conn:
        conn.executescript(CORE_SCHEMA_SQL)
    backup.chmod(0o600)
    before = backup.read_bytes()
    report = maintenance.checkup(tmp_path, backup, max_age_hours=24, now=datetime.now(timezone.utc))
    assert not report["healthy"]
    assert report["recovery"]["state"] == "upgrade_required"
    assert backup.read_bytes() == before


def test_checkup_still_reports_bad_configuration(tmp_path):
    live = tmp_path / "state/pipeline.db"
    Store(live).close()
    backup = tmp_path / "backup.db"
    snapshot(live, backup)
    (tmp_path / "config").mkdir()
    (tmp_path / "config/pipeline.json").write_text("[]")
    report = maintenance.checkup(tmp_path, backup, max_age_hours=24, now=datetime.now(timezone.utc))
    assert not report["healthy"]
    assert report["configuration"]["failures"] == 1
    assert report["recovery"]["state"] == "verified"


def test_restore_drill_rejects_closed_wal_without_creating_sidecars(tmp_path):
    live = tmp_path / "state/pipeline.db"
    Store(live).close()
    candidate = tmp_path / "snapshot.db"
    Store(candidate).close()
    candidate.chmod(0o600)
    before = candidate.read_bytes()
    assert before[18:20] == b"\x02\x02"
    assert list(tmp_path.glob("snapshot*")) == [candidate]
    result = maintenance.checkup(tmp_path, candidate, max_age_hours=24, now=datetime.now(timezone.utc))
    assert result["recovery"]["state"] == "invalid_or_unavailable"
    assert candidate.read_bytes() == before
    assert list(tmp_path.glob("snapshot*")) == [candidate]


def test_checkup_verifies_each_database_once(tmp_path, monkeypatch):
    from bounty_hunter.core import recovery

    live = tmp_path / "state/pipeline.db"
    Store(live).close()
    backup = tmp_path / "backup.db"
    snapshot(live, backup)
    calls = []
    verify = recovery.verify

    def counted(db):
        calls.append(db.execute("PRAGMA database_list").fetchone()[2])
        return verify(db)

    monkeypatch.setattr(recovery, "verify", counted)
    report = maintenance.checkup(tmp_path, backup, max_age_hours=1, now=datetime.now(timezone.utc))
    assert report["healthy"]
    assert len(set(calls)) == len(calls) == 2
    assert str(live) in calls
    assert str(backup) not in calls


def test_authenticated_snapshot_origin_and_freshness(tmp_path, monkeypatch):
    import os
    from bounty_hunter.core import provenance
    a, b = tmp_path / "a", tmp_path / "b"
    live = a / "state/pipeline.db"
    other = b / "state/pipeline.db"
    Store(live).close()
    Store(other).close()
    backup = tmp_path / "sample.db"
    monkeypatch.setattr(provenance, "time_ns", lambda: int(NOW.timestamp() * 1e9))
    snapshot(live, backup)
    snapshot(other, tmp_path / "second.db")
    receipt = provenance.manifest(backup)
    identity = live.with_name(provenance.IDENTITY)
    assert receipt.stat().st_mode & 0o077 == identity.stat().st_mode & 0o077 == 0
    saved = receipt.read_bytes()
    assert identity.read_bytes() not in saved and str(a).encode() not in saved

    def check(root, expected, hours=0):
        now = NOW + timedelta(hours=hours)
        os.utime(backup, (now.timestamp(), now.timestamp()))
        result = maintenance.checkup(root, backup, now=now, max_age_hours=1)
        assert result["recovery"]["state"] == expected
        assert result["healthy"] == (expected == "verified")
        assert json.loads(saved)["workspace"] not in json.dumps(result)

    check(a, "verified")
    check(b, "workspace_mismatch")
    check(a, "stale", 2)
    receipt.write_bytes(saved.replace(b'"created_ns":1', b'"created_ns":2'))
    check(a, "invalid_or_unavailable")
    receipt.unlink()
    check(a, "unverified_origin")
    receipt.touch(mode=0o600)
    receipt.write_bytes(saved)
    before = backup.read_bytes()
    with closing(sqlite3.connect(backup)) as conn:
        conn.execute("CREATE TABLE harmless(value)")
    check(a, "invalid_or_unavailable")
    backup.write_bytes(before)
    identity.chmod(0o644)
    check(a, "invalid_or_unavailable")
    identity.unlink()
    check(a, "unverified_origin")
    assert not identity.exists()


def test_manifest_collision_does_not_publish_or_overwrite(tmp_path):
    live = tmp_path / "state/pipeline.db"
    Store(live).close()
    receipt = tmp_path / "snapshot.db.manifest.json"
    receipt.write_text("existing")
    with pytest.raises(FileExistsError):
        snapshot(live, tmp_path / "snapshot.db")
    assert not (tmp_path / "snapshot.db").exists() and receipt.read_text() == "existing"


def test_metadata_replacement_during_drill(tmp_path, monkeypatch):
    from bounty_hunter.core import provenance, recovery
    live = tmp_path / "state/pipeline.db"
    Store(live).close()
    backup = tmp_path / "backup.db"
    snapshot(live, backup)

    def remove_manifest(source, target):
        version = snapshot(source, target)
        provenance.manifest(backup).unlink()
        return version

    monkeypatch.setattr(recovery, "snapshot", remove_manifest)
    result = maintenance.checkup(tmp_path, backup, max_age_hours=1, now=datetime.now(timezone.utc))
    assert not result["healthy"]
    assert result["recovery"]["state"] == "changed_during_check"
