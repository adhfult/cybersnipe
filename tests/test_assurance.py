"""Offline trust checks with disposable, synthetic workspaces."""

from datetime import datetime, timezone
import json
import os
import secrets
import subprocess
from unittest.mock import patch

import pytest

from bounty_hunter import dashboard, maintenance
from bounty_hunter.core import checkpoints, credentials, plans
from bounty_hunter.core.routines import Schedule

NOW = datetime(2026, 1, 2, tzinfo=timezone.utc)
pytestmark = pytest.mark.skipif(os.name != "posix", reason="private POSIX checkpoints")


def save(root, head="empty"):
    preview = checkpoints.inspect(root)
    return checkpoints.record(root, NOW, expect=head, accept=preview["snapshot"])["head"]


def test_review_before_append_and_detect_rollback(tmp_path):
    initial = checkpoints.inspect(tmp_path)
    assert initial["state"] == "uninitialized" and not list(tmp_path.iterdir())
    head = save(tmp_path)
    log = tmp_path / "state" / checkpoints.NAME
    before = log.read_bytes()
    assert not log.stat().st_mode & 0o077
    assert checkpoints.inspect(tmp_path, expect=head)["anchored"]
    assert not checkpoints.inspect(tmp_path)["anchored"]
    (tmp_path / "config").mkdir()
    (tmp_path / "config/routing.json").write_text('{"fixture":"private-canary"}')
    drift = checkpoints.inspect(tmp_path, expect=head)
    assert drift["changed"] == ["configuration"] and not drift["healthy"]
    assert not checkpoints.record(tmp_path, NOW, expect=head, accept=initial["snapshot"])["healthy"]
    assert not checkpoints.record(tmp_path, NOW, expect="empty", accept=drift["snapshot"])["healthy"]
    assert log.read_bytes() == before
    new = save(tmp_path, head)
    assert new != head and b"private-canary" not in log.read_bytes()
    after = log.read_bytes()
    log.write_bytes(before)
    assert checkpoints.inspect(tmp_path, expect=new)["state"] == "head_mismatch"
    log.write_bytes(after.replace(b'"at":1', b'"at":2', 1))
    with pytest.raises(ValueError):
        checkpoints.inspect(tmp_path, expect=new)
    log.unlink()
    assert checkpoints.inspect(tmp_path, expect=new)["state"] == "head_mismatch"


@pytest.mark.parametrize("issue", ["symlink", "hardlink", "broad", "partial", "empty"])
def test_checkpoint_refuses_damaged_or_shared_log(tmp_path, issue):
    head = save(tmp_path)
    log = tmp_path / "state" / checkpoints.NAME
    if issue == "symlink":
        copy = log.rename(tmp_path / "other")
        log.symlink_to(copy)
    elif issue == "hardlink":
        os.link(log, tmp_path / "other")
    elif issue == "broad":
        log.chmod(0o644)
    else:
        log.write_bytes(log.read_bytes()[:-1] if issue == "partial" else b"")
    with pytest.raises(ValueError):
        checkpoints.inspect(tmp_path, expect=head)


def test_saved_policy_includes_schedule_but_not_running_clock(tmp_path):
    head = save(tmp_path)
    plans.configure(tmp_path, Schedule(), NOW, apply=True)
    assert checkpoints.inspect(tmp_path)["changed"] == ["schedule"]
    current = save(tmp_path, head)
    plans.tick(tmp_path, NOW)
    assert checkpoints.inspect(tmp_path, expect=current)["healthy"]


def test_audit_cli_and_unsafe_controls(tmp_path, capsys):
    args = ["audit", "--workspace", str(tmp_path), "--json"]
    assert maintenance.main(args) == 1
    preview = json.loads(capsys.readouterr().out)
    assert maintenance.main(args + ["--expect", "empty", "--record", "--accept", preview["snapshot"]]) == 0
    pin = json.loads(capsys.readouterr().out)["head"]
    assert maintenance.main(args + ["--expect", pin]) == 0
    assert json.loads(capsys.readouterr().out)["anchored"]
    (tmp_path / "config").mkdir()
    (tmp_path / "config/pipeline.json").write_text('{"pipeline":{"cron_paused":"false"}}')
    assert maintenance.main(args + ["--expect", pin]) == 1
    assert json.loads(capsys.readouterr().out)["changed"] == ["configuration"]
    status = maintenance.status(tmp_path, include_controls=True)
    assert not status["healthy"]
    assert status["configuration"]["controls"]["scheduled"] == "Unknown"
    with dashboard.make_server(tmp_path, 0, None, secrets.token_urlsafe(32), audit_head=pin) as server:
        panel = dashboard._safeguards(server, status["configuration"])
    assert not panel["restricted"] and panel["audit"]["state"] == "changed"
    assert pin not in str(panel) and "snapshot" not in str(panel)


def test_credential_preview_and_no_environment_fallback(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("BOUNTY_DASHBOARD_PASSWORD", secrets.token_urlsafe(32))
    with patch.object(credentials, "_service", side_effect=ValueError("unavailable")) as service:
        for action in ("set", "rotate", "forget"):
            assert credentials.manage(tmp_path, action)["preview"]
        service.assert_not_called()
        assert maintenance.main(["dashboard", "--workspace", str(tmp_path), "--keyring"]) == 1
        service.assert_called_once_with(tmp_path, "lookup")
    assert os.environ["BOUNTY_DASHBOARD_PASSWORD"] not in str(capsys.readouterr())


def test_service_secrets_are_not_arguments_or_inherited(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(credentials.sys, "platform", "linux")
    monkeypatch.setenv("DBUS_SESSION_BUS_ADDRESS", "synthetic")
    monkeypatch.setenv("OTHER_PRIVATE", "private-canary")
    value = secrets.token_urlsafe(32)
    result = subprocess.CompletedProcess([], 0, stdout=b"")
    with patch.object(credentials, "prompt", return_value=value), patch.object(
            credentials.subprocess, "run", return_value=result) as run:
        credentials.manage(tmp_path, "set", apply=True)
        assert run.call_args.kwargs["input"] == value.encode()
        assert value not in str(run.call_args.args)
        assert str(tmp_path) not in str(run.call_args.args)
        assert "OTHER_PRIVATE" not in run.call_args.kwargs["env"]
        result.stdout = value.encode()
        with pytest.raises(ValueError):
            credentials.manage(tmp_path, "rotate", apply=True)
        result.returncode = 1
        with pytest.raises(ValueError):
            credentials.lookup(tmp_path)
    assert value not in str(capsys.readouterr())
