"""Synthetic tests for the standalone maintenance boundary."""

import base64
from contextlib import closing
from datetime import datetime, timedelta, timezone
from http.client import HTTPConnection
import json
from pathlib import Path
import secrets
import sqlite3
import threading

import pytest

from bounty_hunter import dashboard, dashboard_view, maintenance
from bounty_hunter.core import history
from bounty_hunter.core.migrations import migrate
from bounty_hunter.core.routines import Schedule, run_schedule

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)


def populate(root):
    path = root / "state/pipeline.db"
    path.parent.mkdir()
    with closing(sqlite3.connect(path)) as db:
        migrate(db)
    return path


def test_no_checkout_or_hermes_fallback(tmp_path, monkeypatch, capsys):
    private = tmp_path / "private"
    (private / "config").mkdir(parents=True)
    (private / "config/routing.yaml").write_text("providers: invalid")
    monkeypatch.setattr("bounty_hunter.core.settings.default_repo_root", lambda: private)
    monkeypatch.setenv("HERMES_ROOT", str(private))
    monkeypatch.delenv("BOUNTY_WORKSPACE", raising=False)
    assert maintenance.main(["status", "--json"]) == 1
    explicit = tmp_path / "explicit"
    (explicit / "config").mkdir(parents=True)
    (explicit / "config/harnesses.json").write_text("invalid integration settings")
    monkeypatch.setenv("BOUNTY_WORKSPACE", str(private))
    assert maintenance.main(["status", "--json"]) == 1
    assert maintenance.main(["status", "--workspace", str(explicit), "--json"]) == 0
    assert "private" not in capsys.readouterr().out
    (explicit / "config/pipeline.json").symlink_to(private / "secret")
    assert not maintenance.status(explicit)["healthy"]


@pytest.mark.parametrize("plan", [
    Schedule(job="arbitrary"), Schedule(runs=0), Schedule(runs=1441),
    Schedule(interval=0), Schedule(job="checkup"), Schedule(job="backup"),
    Schedule(backup_dir=Path(".")), Schedule(max_age_hours=1), Schedule(retain_days=0),
    Schedule(job="backup", backup_dir=Path("."), runs=25, interval=3600),
    Schedule(job="backup", backup_dir=Path("."), runs=2, interval=300),
])
def test_invalid_plan_cannot_write(tmp_path, plan):
    with pytest.raises(ValueError):
        list(run_schedule(tmp_path, plan))
    assert not list(tmp_path.iterdir())


def test_schedule_busy_then_release(tmp_path):
    first = run_schedule(tmp_path, Schedule())
    assert next(first)["healthy"]
    with pytest.raises(BlockingIOError):
        next(run_schedule(tmp_path, Schedule()))
    first.close()
    assert list(run_schedule(tmp_path, Schedule()))[0]["healthy"]


def test_schedule_retention_and_redaction(tmp_path, capsys):
    db = tmp_path / "state/diagnostics.sqlite3"
    history.record(db, maintenance.status(tmp_path), NOW - timedelta(days=3))
    delays = []
    reports = list(run_schedule(tmp_path, Schedule(runs=2, interval=120, retain_days=1),
                                clock=lambda: NOW, wait=delays.append))
    assert delays == [120]
    assert [r["sequence"] for r in reports] == [1, 2]
    assert history.recent(db)["pruned"] == 1
    assert maintenance.main(["history", "--workspace", str(tmp_path), "--limit", "1", "--json"]) == 0
    rows = json.loads(capsys.readouterr().out)["samples"]
    assert len(rows) == 1 and rows[0]["job"] == "status"
    with closing(sqlite3.connect(db)) as conn:
        conn.execute("UPDATE samples SET outcome='synthetic-private'")
        conn.commit()
    assert maintenance.main(["history", "--workspace", str(tmp_path), "--json"]) == 1
    assert "synthetic-private" not in capsys.readouterr().out


def test_history_legacy_read_and_migration(tmp_path):
    path = tmp_path / "old.db"
    with closing(sqlite3.connect(path)) as conn:
        conn.executescript(f"PRAGMA application_id={history._APP_ID};" + history._SCHEMA)
        conn.execute("INSERT INTO samples VALUES (100,1,0,0,0)")
        conn.commit()
    path.chmod(0o600)
    before = path.read_bytes()
    assert history.recent(path)["samples"][0]["outcome"] == "unknown"
    assert path.read_bytes() == before
    history.record(path, maintenance.status(tmp_path), NOW)
    assert [s["outcome"] for s in history.recent(path)["samples"]] == ["ok", "unknown"]


def test_scheduled_backup_and_drill(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    populate(root)
    destination = tmp_path / "backups"
    destination.mkdir(mode=0o700)
    plan = Schedule(job="backup", backup_dir=destination)
    assert list(run_schedule(root, plan, clock=lambda: NOW))[0]["healthy"]
    copy, = destination.glob("*.db")
    before = copy.read_bytes()
    assert copy.stat().st_mode & 0o777 == 0o600
    assert not list(run_schedule(root, plan, clock=lambda: NOW))[0]["healthy"]
    assert before == copy.read_bytes()
    report, = run_schedule(root, Schedule(job="checkup", backup=copy, max_age_hours=24))
    assert report["recovery"]["state"] == "verified"
    assert len(history.recent(root / "state/diagnostics.sqlite3")["samples"]) == 3


def test_scheduled_backup_rejects_shared_directory_and_stops(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    populate(root)
    dest = tmp_path / "public"
    dest.mkdir()
    dest.chmod(0o755)
    plan = Schedule(job="backup", backup_dir=dest, runs=2, interval=3600)
    result, = run_schedule(root, plan, wait=lambda _: pytest.fail("unexpected retry"))
    assert not result["healthy"]
    assert not list(dest.iterdir())


def test_dashboard_protection_and_redaction(tmp_path, capsys):
    (tmp_path / "config").mkdir()
    (tmp_path / "config/routing.json").write_text('{"providers":{"hidden-fixture":{"local":true}}}')
    for _ in range(2):
        assert maintenance.main(["schedule", "--workspace", str(tmp_path), "--json"]) == 0
    db = tmp_path / "state/diagnostics.sqlite3"
    before = db.read_bytes()
    password = secrets.token_urlsafe(32)
    auth = "Basic " + base64.b64encode(f"maintenance:{password}".encode()).decode()
    with dashboard.make_server(tmp_path, 0, "1.0.0", password) as server:
        assert server.server_address[0] == "127.0.0.1"
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
        thread.start()

        def request(path="/", method="GET", *, binary=False, **headers):
            with closing(HTTPConnection(*server.server_address, timeout=4)) as client:
                client.request(method, path, headers=headers)
                response = client.getresponse()
                data = response.read()
                return response.status, response.headers, data if binary else data.decode()

        try:
            assert request()[0] == 401
            assert request(Authorization="Basic wrong")[0] == 401
            assert request(Host="external.invalid", Authorization=auth)[0] == 403
            assert request(Authorization=auth, **{"Sec-Fetch-Site": "cross-site"})[0] == 403
            assert request("/unknown", Authorization=auth)[0] == 404
            assert request(method="POST", Authorization=auth)[0] == 501
            code, headers, body = request(Authorization=auth)
            assert code == 200 and "1.0.0 available" in body and body.count('class="spark"') == 4
            assert '<title>CyberSnipe · Overview</title>' in body and '</svg>CyberSnipe</div>' in body
            assert "Bounty safeguards" in body and "Local policy settings" in body
            assert "Not recorded" in body
            assert "2 of 2 passed" in body and body.count("<summary>") == 2
            assert "hidden-fixture" not in body and str(tmp_path) not in body
            assert headers["Cache-Control"] == "no-store"
            assert "default-src 'none'" in headers["Content-Security-Policy"]
            assert '<body class="dark">' in body and 'id="failed"' in body and 'id="history"' in body
            assert '<script' not in body and 'popover' in body and 'No failures in this selection' in body
            assert '<body class="light">' in request("/?theme=light", Authorization=auth)[2]
            for path, mime in (("/dashboard.css", "text/css"), ("/dashboard.svg", "image/svg+xml"),
                               ("/geist.woff2", "font/woff2")):
                assert request(path)[0] == 401
                code, headers, asset = request(path, Authorization=auth, binary=True)
                assert code == 200 and headers.get_content_type() == mime
                assert headers["Cache-Control"] == "no-store"
                if path.endswith(".css"):
                    assert b"prefers-reduced-motion" in asset and b"@font-face" in asset
                if path.endswith(".woff2"):
                    assert asset.startswith(b"wOF2")
            assert request("/Geist-OFL.md", Authorization=auth)[0] == 404
            assert request("/diagnostics.json")[0] == 401
            code, headers, data = request("/diagnostics.json", Authorization=auth)
            assert code == 200 and "attachment" in headers["Content-Disposition"]
            assert "hidden-fixture" not in data and str(tmp_path) not in data
            assert "controls" not in data and "security" not in data and "snapshot" not in data
            assert len(json.loads(data)["history"]["samples"]) == 2
            for query in ("start=bad", "start=2026-05-01&end=2026-01-01", "theme=red", "x=1", "end=&end="):
                assert request("/?" + query, Authorization=auth)[0] == 400
            assert 'class="dark"' in request("/?theme=dark", Authorization=auth)[2]
        finally:
            server.shutdown()
            thread.join(timeout=3)
    assert before == db.read_bytes()
    out = capsys.readouterr()
    assert password not in out.out + out.err and auth not in out.err


def test_dashboard_rejects_weak_config(tmp_path):
    with pytest.raises(ValueError):
        dashboard.make_server(tmp_path, 0, None, "short")
    with pytest.raises(ValueError):
        dashboard.make_server(tmp_path, 0, "<html>", secrets.token_urlsafe(32))


def test_run_details_cover_recorded_outcomes():
    assert set(dashboard_view._OUTCOMES) == history._OUTCOMES
    assert set(dashboard_view._JOBS) == history._JOBS
    assert "No runs" in dashboard_view._runs([])
    sample = dict(job="status", recorded=NOW.timestamp(), healthy=1, outcome="unknown",
                  duration_ms=3, cpu_ms=None, rss_kib=None, db_bytes=0, pending=654321)
    failed = dict(sample, healthy=0, outcome="verified", job="checkup", duration_ms=2001,
                  db_bytes=1048576, cpu_ms=0, rss_kib=2048)
    page = dashboard_view._runs([failed, sample])
    assert "1 of 2 passed" in page and "1.00 s median" in page
    assert "Failed 1" in page and "separate workspace check failed" in page
    assert "older record" in page and page.count("<dd>—</dd>") == 3
    assert "0.0 ms" in page and "1.00 MiB" in page and "2.00 MiB" in page
    assert 'role="radiogroup"' in page and 'role="status"' in page
    assert page.count('aria-controls="run-list"') == 2 and page.count('id="run-list"') == 1
    assert "Showing 1 of 2 runs · Failed only · UTC" in page
    assert "Review health" in page
    assert "Refresh backup" in dashboard_view._runs([dict(failed, outcome="stale")])
    assert "654321" not in page
    assert "01 Jan 2026, 00:00:00 UTC" in page
    assert "newer verified copy" in dashboard_view._runs([dict(failed, outcome="stale")])
