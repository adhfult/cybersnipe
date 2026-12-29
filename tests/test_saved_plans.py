"""Local scheduler contracts. All operations use private temporary workspaces."""

from contextlib import closing
from datetime import datetime, timedelta, timezone
import json
import sqlite3

import pytest

from bounty_hunter import maintenance
from bounty_hunter.core import history, plans, recovery, reports
from bounty_hunter.core.routines import Schedule, run_schedule

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)


def test_preview_no_writes_and_explicit_enablement(tmp_path, capsys):
    args = ["--workspace", str(tmp_path), "--json"]
    for cmd in (["configure"], ["schedule", "--dry-run"]):
        assert maintenance.main([*cmd, *args]) == 0
        assert json.loads(capsys.readouterr().out)["preview"]
    assert not list(tmp_path.iterdir())
    assert maintenance.main(["configure", "--apply", *args]) == 0
    assert not json.loads(capsys.readouterr().out)["preview"]
    assert maintenance.main(["configure", "--apply", *args]) == 1
    assert json.loads(capsys.readouterr().out)["error"] == "destination_exists"
    assert maintenance.main(["tick", "--dry-run", *args]) == 0
    assert json.loads(capsys.readouterr().out)["state"] == "ready"
    assert not (tmp_path / "state/diagnostics.sqlite3").exists()
    assert maintenance.main(["tick", *args]) == 0
    assert json.loads(capsys.readouterr().out)["ran"]
    assert maintenance.main(["tick", *args]) == 0
    assert not json.loads(capsys.readouterr().out)["ran"]


def test_interrupted_run_and_missed_intervals(tmp_path, monkeypatch):
    plans.configure(tmp_path, Schedule(interval=60), NOW, apply=True)
    path = tmp_path / "state" / plans.FILE
    assert path.stat().st_mode & 0o777 == 0o600

    def interrupted(*args):
        raise KeyboardInterrupt

    with monkeypatch.context() as patch:
        patch.setattr(plans, "run_one", interrupted)
        with pytest.raises(KeyboardInterrupt):
            plans.tick(tmp_path, NOW)
    first = plans.tick(tmp_path, NOW)
    assert first["state"] == "interrupted" and not first["ran"]
    later = NOW + timedelta(minutes=4)
    assert plans.inspect_plan(tmp_path, later)["missed"] == 3
    assert plans.tick(tmp_path, later)["missed"] == 3
    assert not plans.tick(tmp_path, later)["ran"]
    assert len(history.recent(tmp_path / "state/diagnostics.sqlite3")["samples"]) == 1


def test_uncertain_job_not_replayed(tmp_path):
    plans.configure(tmp_path, Schedule(), NOW, apply=True)
    path = tmp_path / "state" / plans.FILE
    doc = json.loads(path.read_text())
    doc.update(state="running", due=int(NOW.timestamp()) + 100)
    path.write_text(json.dumps(doc))
    report = plans.tick(tmp_path, NOW)
    assert not report["ran"] and not report["healthy"]
    assert report["state"] == "interrupted"


@pytest.mark.parametrize("field,value", [("job", "other"), ("runs", True), ("interval", -1),
                                         ("unknown", 123), ("retain_days", "all")])
def test_invalid_saved_data_stops_before_writes(tmp_path, field, value):
    plans.configure(tmp_path, Schedule(), NOW, apply=True)
    path = tmp_path / "state" / plans.FILE
    doc = json.loads(path.read_text())
    doc["plan"][field] = value
    path.write_text(json.dumps(doc))
    with pytest.raises(ValueError):
        plans.tick(tmp_path, NOW)
    assert not (tmp_path / "state/diagnostics.sqlite3").exists()


def test_linked_plan_refused(tmp_path):
    plans.configure(tmp_path, Schedule(), NOW, apply=True)
    path = tmp_path / "state" / plans.FILE
    path.rename(tmp_path / "copy")
    path.symlink_to(tmp_path / "copy")
    with pytest.raises(ValueError):
        plans.configure(tmp_path, Schedule(), NOW, apply=True, replace=True)


def test_resource_limits_and_no_retry(tmp_path):
    result, = run_schedule(tmp_path, Schedule(min_free_mib=10**12, runs=2),
                           wait=lambda _: pytest.fail("retry"))
    assert not result["healthy"] and result["recovery"]["state"] == "resource_limit"
    with (tmp_path / "state/pipeline.db").open("wb") as fh:
        fh.truncate(2 * 1048576)
    result, = run_schedule(tmp_path, Schedule(max_db_mib=1))
    assert result["recovery"]["state"] == "resource_limit"


def test_utc_range_inclusive_and_report_redaction(tmp_path):
    db = tmp_path / "state/diagnostics.sqlite3"
    for days in (-1, 0, 1):
        history.record(db, maintenance.status(tmp_path), NOW + timedelta(days=days))
    plans.configure(tmp_path, Schedule(job="checkup", backup=tmp_path / "private.db", max_age_hours=2),
                    NOW, apply=True)
    report = reports.summary(tmp_path, start="2026-01-01", end="2026-01-01")
    assert len(report["history"]["samples"]) == 1
    body = json.dumps(report)
    for forbidden in (str(tmp_path), "private.db", "pending", '"usage"', "approvals"):
        assert forbidden not in body
    with pytest.raises(ValueError):
        reports.window("2026-01-02", "2026-01-01")
    with closing(sqlite3.connect(db)) as conn:
        assert conn.execute("PRAGMA index_list(samples)").fetchone()[1] == "samples_recorded"


def test_copy_progress_is_bounded(monkeypatch):
    now = 0
    monkeypatch.setattr(recovery, "monotonic", lambda: now)
    guard = recovery._progress_guard()
    for now in (30, 60, 90, 120, 150, 180, 210, 240, 270, 300):
        guard(0, 500-now, 500)
    now = 301
    with pytest.raises(TimeoutError):
        guard(0, 190, 500)
    guard = recovery._progress_guard()
    now += 61
    with pytest.raises(TimeoutError):
        guard(0, 500, 500)
