"""Synthetic owner review, backup and dashboard tests. No external services."""
from base64 import b64encode
from contextlib import closing
from datetime import timedelta
from http.client import HTTPConnection
import json
import secrets
from threading import Thread

import pytest

from bounty_hunter import dashboard
from bounty_hunter.core import credentials, checkpoints, recovery
from bounty_hunter.core.store import Store
from bounty_hunter.core.schema import StoreBindingError
from bounty_hunter.security import contracts, disclosure
import test_submission_safeguards as fixtures

NOW = fixtures.NOW


@pytest.fixture
def packet(tmp_path):
    sample = fixtures.SubmissionSafeguardTests()
    sample.setUp()
    case = tmp_path / "cases" / fixtures.CASE
    case.parent.mkdir()
    sample.case.rename(case)
    sample.doCleanups()
    finding = case / "findings/F1"
    sample.write(finding / "review.json", dict(sample.review, finding_id="F1",
                 reviewer_family="review", researcher_family="author"))
    sample.write(case / "second-opinion.json", {"opinions": [
        {"model": f, "family": f, "verdict": "CONCUR"} for f in ("one", "two")]})
    digest = contracts.scope_hash(sample.scope)
    stamp = NOW.isoformat()
    with closing(Store(tmp_path / "state/pipeline.db")) as store:
        store.conn.execute("""
            INSERT INTO programs(program_key,platform,handle,name,program_url,policy_url,
                submission_state,updated_at,scope_hash,detail_json,cash_paying,cash_bounty_verified,
                offers_bounties,verified_at) VALUES ('p','sample','case','test',?,'','open',?,?,'{}',1,1,1,?)
        """, (sample.scope["program_url"], stamp, digest, stamp))
        store.conn.execute("""
            INSERT INTO cases(case_id,program_key,workspace_path,scope_hash,status,created_at,updated_at)
            VALUES (?,'p','',?,'test',?,?)
        """, (case.name, digest, stamp, stamp))
        yield store, case, finding


def accept(packet):
    preview = disclosure.approve(*packet, None, NOW)
    return disclosure.approve(*packet, preview["material_hash"], NOW)["approval"]


@pytest.mark.parametrize("file", ["report.md", "evidence/result.txt", "review.json", "attachment.txt",
                                  "../../second-opinion.json"])
def test_changed_material_requires_new_review(packet, file):
    accept(packet)
    path = packet[2] / file
    path.write_text((path.read_text() if path.exists() else "") + " ")
    with pytest.raises(contracts.ContractDenied, match="material changed|stale second opinion"):
        disclosure.verify(*packet, NOW)


def test_decision_is_bound_and_terminal(packet):
    receipt = accept(packet)
    assert disclosure.verify(*packet, NOW) == receipt
    with pytest.raises(contracts.ContractDenied):
        disclosure.verify(*packet, NOW, recipient=("sample", "wrong"))
    assert disclosure.verify(*packet, NOW, consume=True) == receipt
    with pytest.raises(contracts.ContractDenied):
        disclosure.verify(*packet, NOW)
    assert not (packet[2] / "submission.json").exists()


@pytest.mark.parametrize("name", ["scope", "approval", "review"])
def test_shorter_limits_are_enforced(packet, tmp_path, name):
    folder = tmp_path / "config"
    folder.mkdir()
    (folder / "pipeline.json").write_text(json.dumps({"pipeline": {f"max_{name}_age_hours": 1}}))
    with pytest.raises(contracts.ContractDenied, match="stale"):
        accept(packet)
        assert name == "approval"
        disclosure.verify(*packet, NOW + timedelta(hours=2))


def test_replaced_recipient_and_receipt_refused(packet):
    receipt = accept(packet)
    receipt["approved_at"] = (NOW - timedelta(minutes=1)).isoformat()
    disclosure.export(packet[2] / "approval.json", receipt)
    with pytest.raises(contracts.ContractDenied):
        disclosure.verify(*packet, NOW)
    packet[0].conn.execute("UPDATE programs SET handle='changed'")
    with pytest.raises(contracts.ContractDenied, match="material changed"):
        disclosure.verify(*packet, NOW)


def test_backup_never_restores_permission(packet, tmp_path):
    receipt = accept(packet)
    root = tmp_path / "recovered"
    db = root / "state/pipeline.db"
    db.parent.mkdir(parents=True)
    recovery.snapshot(packet[0].db_path, db)
    assert disclosure.verify(*packet, NOW) == receipt
    with pytest.raises(StoreBindingError):
        Store(db)
    preview = checkpoints.inspect(root)
    head = checkpoints.record(root, NOW, expect="empty", accept=preview["snapshot"])["head"]
    assert not checkpoints.inspect(root)["healthy"]
    with pytest.raises(ValueError):
        checkpoints.reconcile(root, expect="0"*64, accept=preview["snapshot"])
    checkpoints.reconcile(root, expect=head, accept=preview["snapshot"])
    with closing(Store(db)) as store:
        assert store.conn.execute("SELECT approved, revoked_at FROM approvals").fetchone()[0] == 0


def test_revocation_on_running_dashboard(tmp_path):
    value = secrets.token_urlsafe(30)
    headers = {"Authorization": "Basic " + b64encode(("maintenance:" + value).encode()).decode()}
    with dashboard.make_server(tmp_path, 0, None, value) as server:
        thread = Thread(target=server.serve_forever)
        thread.start()
        try:
            for expected in (200, 403):
                with closing(HTTPConnection("127.0.0.1", server.server_port, timeout=4)) as client:
                    client.request("GET", "/", headers=headers)
                    result = client.getresponse()
                    result.read()
                    assert result.status == expected
                credentials.manage(tmp_path, "terminate", apply=True)
        finally:
            server.shutdown()
            thread.join()


def test_replaced_trigger_is_rejected(packet):
    store = packet[0]
    store.conn.execute("DROP TRIGGER approval_material")
    store.conn.execute("CREATE TRIGGER approval_material AFTER UPDATE ON approvals BEGIN SELECT 1; END")
    with pytest.raises(StoreBindingError):
        recovery.database_health(store.db_path)


def test_failed_export_retires_decision(packet, monkeypatch):
    def fail(*args):
        raise OSError("interrupted")
    monkeypatch.setattr(disclosure, "export", fail)
    with pytest.raises(OSError):
        accept(packet)
    assert packet[0].conn.execute("SELECT approved FROM approvals").fetchone()[0] == 0


def test_non_current_policy_cannot_be_approved(tmp_path, packet):
    folder = tmp_path / "config"
    folder.mkdir()
    config = folder / "pipeline.json"
    config.write_text('{"pipeline":{"max_review_age_hours":1,"max_review_age_hours":24}}')
    with pytest.raises(ValueError):
        accept(packet)
    config.write_text('{"pipeline":{}}')
    (folder / "pipeline.yaml").write_text("pipeline:\n  max_review_age_hours: 1\n")
    with pytest.raises(ValueError):
        accept(packet)


def test_disposable_identity_requires_test_mode(tmp_path):
    from tools.verify_review import verify_admin
    with pytest.raises(ValueError, match="explicit test mode"):
        verify_admin(tmp_path, tmp_path / "signers", "cybersnipe-offline-test", "0.4.2")


def test_schema_upgrade_retires_unbound_decisions(tmp_path):
    import sqlite3
    from bounty_hunter.core.migrations import v001, v002
    db = tmp_path / "v2.db"
    with closing(sqlite3.connect(db)) as old, old:
        v001.upgrade(old, v001.CORE_SCHEMA_SQL)
        v002.upgrade(old)
        old.execute("PRAGMA user_version=2")
        old.execute("""INSERT INTO programs(program_key,platform,handle,name,program_url,policy_url,
            submission_state,updated_at,scope_hash,detail_json) VALUES ('p','p','x','x','','','open','','','{}')""")
        old.execute("""INSERT INTO cases(case_id,program_key,workspace_path,scope_hash,status,created_at,updated_at)
            VALUES ('c','p','','','test','','')""")
        old.execute("""INSERT INTO approvals(approval_id,case_id,finding_id,approver,action,approved,
            consumed,scope_hash,approved_at) VALUES ('id','c','f','owner','submit-public-report',1,0,'',?)""",
                    (NOW.isoformat(),))
    with closing(Store(db)) as store:
        row = store.conn.execute("SELECT approved,revoked_at,material_hash FROM approvals").fetchone()
        assert not row[0] and row[1] and row[2] is None


@pytest.mark.parametrize("command", ["tick", "run"])
@pytest.mark.parametrize("explicit", [False, True])
def test_preview_never_writes_or_delivers(tmp_path, monkeypatch, capsys, command, explicit):
    from bounty_hunter import cli
    from bounty_hunter.core.notifications import NotificationOutbox

    args = [command, "--workspace", str(tmp_path), "--json"]
    if explicit:
        args.append("--dry-run")

    def forbidden(*args, **kwargs):
        pytest.fail("attempted a live operation in preview")

    for name in ("_build_task_runner", "_build_dispatcher", "recover_dead_workers", "WorkspaceLock"):
        monkeypatch.setattr(cli, name, forbidden)
    monkeypatch.setenv("BOUNTY_ALERT_WEBHOOK_URL", "https://example.invalid")
    assert cli.main(args) == 0
    assert json.loads(capsys.readouterr().out)["queued_total"] == 0
    assert not list(tmp_path.iterdir())

    def files():
        return {p: (p.stat().st_mtime_ns, p.read_bytes()) for p in tmp_path.rglob("*") if p.is_file()}

    def preview():
        before = files()
        assert cli.main(args) == 0
        result = json.loads(capsys.readouterr().out)
        assert result["dry_run"] and result["recovered_dead_workers"] == []
        assert result["alerts_delivered"] == result["alerts_failed"] == 0
        assert result["dispatch_enabled"] == explicit
        assert files() == before

    path = tmp_path / "state/pipeline.db"
    with closing(Store(path)) as store:
        box = NotificationOutbox(store)
        box.enqueue("sample", "test", {})
        if explicit:
            (tmp_path / "config").mkdir()
            (tmp_path / "config/pipeline.json").write_text(json.dumps({"pipeline": {
                "dispatch_enabled": True, "cron_paused": True, "allow_active_testing_default": False,
            }}))
            path.with_name("scout_dispatch.enabled").write_text("enabled")
        preview()  # Includes uncheckpointed WAL frames.
        assert len(box.list_pending()) == 1
    preview()  # Opening a closed WAL-mode database must not create sidecars.


def test_dispatch_marker_blocks_recovery_even_after_checkpoint(tmp_path):
    from bounty_hunter.core import diagnostics, reports
    from bounty_hunter import cli, dashboard_view
    live = tmp_path / "state/pipeline.db"
    Store(live).close()
    root = tmp_path / "restore"
    db = root / "state/pipeline.db"
    db.parent.mkdir(mode=0o700, parents=True)
    recovery.snapshot(live, db)
    first = checkpoints.inspect(root)
    head = checkpoints.record(root, NOW, expect="empty", accept=first["snapshot"])["head"]
    marker = db.with_name("scout_dispatch.enabled")
    marker.write_text("enabled")
    assert cli.main(["tick", "--workspace", str(root)]) == 1
    changed = checkpoints.inspect(root, expect=head)
    assert changed["changed"] == ["configuration"]
    head = checkpoints.record(root, NOW, expect=head, accept=changed["snapshot"])["head"]
    with pytest.raises(ValueError, match="restricted policy"):
        checkpoints.reconcile(root, expect=head, accept=changed["snapshot"])
    assert recovery.database_health(db)["state"] == "recovery_required"
    with dashboard.make_server(root, 0, None, secrets.token_urlsafe(32), audit_head=head) as server:
        report = reports.summary(root, include_controls=True)
        info = dashboard._safeguards(server, report["configuration"])
        assert not info["restricted"] and info["audit"]["anchored"]
        assert info["dispatch"] == {"marker": "Enabled", "effective": "Blocked"}
        assert "Dispatch settings disagree" in dashboard_view._safety(info)
    assert "dispatch" not in reports.summary(root)["configuration"]
    for content in ("Enabled", "enabled\nextra", "enabled" + " " * 65):
        marker.write_text(content)
        assert diagnostics.dispatch_marker(root) == "Unknown"
        with pytest.raises(ValueError):
            checkpoints.inspect(root)
    marker.unlink()
    marker.symlink_to(live)
    assert diagnostics.dispatch_marker(root) == "Unknown"
    assert not diagnostics.status(root)["healthy"]


def test_dashboard_only_reuses_integrity_for_stable_database(tmp_path, monkeypatch):
    from bounty_hunter.core import reports
    from bounty_hunter.core.notifications import NotificationOutbox
    cache = recovery.IntegrityCache()
    scans = []
    verify = recovery.verify

    def counted(db):
        scans.append(1)
        return verify(db)

    monkeypatch.setattr(recovery, "verify", counted)
    with closing(Store(tmp_path / "state/pipeline.db")) as store:
        def render():
            return reports.summary(tmp_path, integrity_cache=cache, include_controls=True)
        assert render()["healthy"] and render()["healthy"]
        assert len(scans) == 1
        (tmp_path / "state/scout_dispatch.enabled").write_text("enabled")
        assert not render()["healthy"] and len(scans) == 1
        NotificationOutbox(store).enqueue("sample", "test", {})
        render()
        assert len(scans) == 2
        cache.checked -= 16
        render()
        assert len(scans) == 3
        reports.summary(tmp_path)
        assert len(scans) == 4

def test_malformed_policy_cannot_leak_or_enable_dispatch(tmp_path, capsys):
    from bounty_hunter import cli
    (tmp_path / "config").mkdir()
    (tmp_path / "state").mkdir()
    (tmp_path / "state/scout_dispatch.enabled").write_text("enabled")
    path = tmp_path / "config/pipeline.json"
    for content in ('{"private-canary":', '{"pipeline":{"dispatch_enabled":true}}'):
        path.write_text(content)
        assert cli.main(["tick", "--workspace", str(tmp_path), "--json"]) == 1
        captured = capsys.readouterr()
        assert "private-canary" not in captured.out + captured.err
        assert not json.loads(captured.out)["dispatch_enabled"]
        assert not (tmp_path / "state/pipeline.db").exists()
