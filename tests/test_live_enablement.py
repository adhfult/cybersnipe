"""Offline tests for guided, auditable live-hunting enablement.

Every test uses a throwaway workspace and loopback filesystem sockets only. No
test contacts a target, opens a live Kanban DB, or touches a real workspace.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import socket
import stat
import tempfile
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from bounty_hunter.autonomy import live_ops
from bounty_hunter.core.settings import load_workspace_config
from bounty_hunter.security import proxy_manager

NOW = datetime(2027, 1, 1, 12, 0, 0, tzinfo=timezone.utc)


@pytest.fixture()
def ws() -> Path:
    path = Path(tempfile.mkdtemp(prefix="cs-live-"))
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


def _write_config(
    workspace: Path,
    *,
    dispatch_enabled: bool = False,
    cron_paused: bool = True,
    allow_active_testing_default: bool = False,
    redacted_livestream: bool = True,
    operator_inbox_enabled: bool = True,
    fmt: str = "yaml",
) -> Path:
    data = {
        "pipeline": {
            "dispatch_enabled": dispatch_enabled,
            "cron_paused": cron_paused,
            "allow_active_testing_default": allow_active_testing_default,
            "max_scope_age_hours": 24,
            "max_review_age_hours": 24,
            "max_approval_age_hours": 24,
        },
        "autonomy": {
            "enabled": False,
            "redacted_livestream": redacted_livestream,
            "operator_inbox_enabled": operator_inbox_enabled,
        },
    }
    config_dir = workspace / "config"
    config_dir.mkdir(parents=True, exist_ok=True)
    if fmt == "json":
        path = config_dir / "pipeline.json"
        path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        return path
    path = config_dir / "pipeline.yaml"
    path.write_text(
        "# live test workspace config\n"
        "pipeline:\n"
        f"  dispatch_enabled: {'true' if dispatch_enabled else 'false'}\n"
        f"  cron_paused: {'true' if cron_paused else 'false'}\n"
        "  allow_active_testing_default: "
        f"{'true' if allow_active_testing_default else 'false'}\n"
        "  max_scope_age_hours: 24\n"
        "  max_review_age_hours: 24\n"
        "  max_approval_age_hours: 24\n"
        "autonomy:\n"
        "  enabled: false\n"
        f"  redacted_livestream: {'true' if redacted_livestream else 'false'}\n"
        "  operator_inbox_enabled: "
        f"{'true' if operator_inbox_enabled else 'false'}\n",
        encoding="utf-8",
    )
    return path


def _scope_doc(*, active: bool = False, **overrides):
    doc = {
        "platform": "hackerone",
        "handle": "acme",
        "program_key": "hackerone:acme",
        "status": "active" if active else "inactive",
        "allow_active_testing": bool(active),
        "program_name": "Acme",
        "program_url": "https://hackerone.com/acme",
        "policy_url": "https://hackerone.com/acme/policy",
        "verified_at": (NOW - timedelta(hours=1)).isoformat(),
        "in_scope": ["api.acme.test"] if active else [],
        "out_of_scope": [],
        "rate_limits": {"requests_per_second": 2},
        "notes": "test scope",
        "source_assets": [],
    }
    if active:
        doc.update(
            {
                "cash_paying": True,
                "cash_bounty_verified": True,
                "policy_evidence": "Bounties are paid for valid findings.",
                "eligible_http_assets": [
                    {
                        "origin": "https://api.acme.test",
                        "paths": ["/v1/"],
                        "excluded_paths": ["/v1/admin/"],
                        "bounty_eligible": True,
                    }
                ],
            }
        )
    doc.update(overrides)
    return doc


def _write_scope(
    workspace: Path,
    *,
    case: str = "case-1",
    name: str = "scope.json",
    doc: dict | None = None,
    **overrides,
) -> Path:
    case_dir = workspace / "cases" / case
    case_dir.mkdir(parents=True, exist_ok=True)
    path = case_dir / name
    payload = doc if doc is not None else _scope_doc(**overrides)
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _grant_doc(**overrides):
    doc = {
        "platform": "hackerone",
        "program_key": "hackerone:acme",
        "program": "acme",
        "owner_approved": True,
        "policy_evidence": "Testing is permitted by the owner.",
        "granted_at": (NOW - timedelta(hours=1)).isoformat(),
        "expires_at": (NOW + timedelta(hours=3)).isoformat(),
        "in_scope": ["api.acme.test"],
        "eligible_http_assets": [
            {
                "origin": "https://api.acme.test",
                "paths": ["/v1/"],
                "excluded_paths": ["/v1/admin/"],
                "bounty_eligible": True,
            }
        ],
        "rate_limits": {"requests_per_second": 0.2},
        "notes": "owner grant",
    }
    doc.update(overrides)
    return doc


def _write_grant(workspace: Path, doc: dict | None = None, **overrides) -> Path:
    grant_dir = workspace / "state" / "active-testing"
    grant_dir.mkdir(parents=True, exist_ok=True)
    path = grant_dir / "hackerone__acme.json"
    path.write_text(json.dumps(doc if doc is not None else _grant_doc(**overrides)), encoding="utf-8")
    return path


def _write_proxy_socket(workspace: Path, case: str = "case-1") -> Path:
    state = workspace / "state"
    state.mkdir(parents=True, exist_ok=True)
    os.chmod(state, 0o700)
    proxy_state = state / "researcher-proxies"
    proxy_state.mkdir(parents=True, exist_ok=True)
    os.chmod(proxy_state, 0o700)
    sock_path = proxy_manager.socket_for(case, proxy_state)
    sock_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(sock_path.parent, 0o700)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.bind(str(sock_path))
    finally:
        sock.close()
    return sock_path


def _ready_workspace(workspace: Path, *, active: bool = False, fmt: str = "yaml") -> Path:
    _write_config(workspace, fmt=fmt)
    _write_scope(workspace, active=active)
    _write_proxy_socket(workspace)
    if active:
        _write_grant(workspace)
    return workspace


def _mode(path: Path) -> int:
    return stat.S_IMODE(os.lstat(path).st_mode)


def _tree_snapshot(root: Path) -> list[tuple[str, str, bytes | None]]:
    if not root.exists():
        return []
    entries = []
    for path in sorted(root.rglob("*")):
        rel = str(path.relative_to(root))
        if path.is_symlink():
            entries.append((rel, "symlink", os.readlink(path).encode("utf-8")))
        elif path.is_dir():
            entries.append((rel, "dir", None))
        elif path.is_file():
            entries.append((rel, "file", path.read_bytes()))
        else:
            entries.append((rel, "other", None))
    return entries


# ---------------------------------------------------------------------------
# Preflight
# ---------------------------------------------------------------------------

def test_default_workspace_not_ready_reports_blockers_without_writes(tmp_path: Path) -> None:
    workspace = tmp_path / "default-ws"
    workspace.mkdir()
    _write_config(workspace)
    before = _tree_snapshot(workspace)

    report = live_ops.live_preflight(workspace, now=NOW)

    assert report.ready is False
    assert report.blockers
    names = {check["name"] for check in report.checks}
    assert "config" in names
    assert "marker_consistency" in names
    assert "scope" in names
    assert "proxy_socket" in names
    assert any(blocker.startswith("scope:") for blocker in report.blockers)
    assert any(blocker.startswith("proxy_socket:") for blocker in report.blockers)
    # Preflight is read-only, including creating no state/audit/backup files.
    assert _tree_snapshot(workspace) == before
    payload = report.to_dict()
    json.dumps(payload)
    assert payload["ready"] is False
    assert payload["blockers"] == report.blockers
    assert payload["warnings"] == report.warnings
    assert "checked_at" in payload
    text = live_ops.format_preflight(report)
    assert "READY" in text
    assert "NOT READY" in text
    assert "Blockers" in text


def test_stale_scope_is_blocked(ws: Path) -> None:
    _write_config(ws)
    _write_scope(
        ws,
        doc=_scope_doc(verified_at=(NOW - timedelta(hours=25)).isoformat()),
    )
    _write_proxy_socket(ws)

    report = live_ops.live_preflight(ws, now=NOW)

    assert report.ready is False
    assert any("stale" in blocker for blocker in report.blockers)


def test_expired_engagement_scope_is_blocked(ws: Path) -> None:
    _write_config(ws)
    _write_scope(
        ws,
        doc=_scope_doc(ends_at=(NOW - timedelta(minutes=1)).isoformat()),
    )
    _write_proxy_socket(ws)

    report = live_ops.live_preflight(ws, now=NOW)

    assert report.ready is False
    assert any("ended" in blocker for blocker in report.blockers)


def test_missing_or_ambiguous_scope_is_blocked(ws: Path) -> None:
    _write_config(ws)
    report = live_ops.live_preflight(ws, now=NOW)
    assert report.ready is False
    assert any(blocker.startswith("scope:") for blocker in report.blockers)

    _write_scope(ws, case="case-1")
    _write_scope(ws, case="case-2")
    report = live_ops.live_preflight(ws, now=NOW)
    assert report.ready is False
    assert any("ambiguous" in blocker for blocker in report.blockers)


def test_missing_invalid_and_expired_active_grant_blocked(ws: Path) -> None:
    _write_config(ws)
    _write_scope(ws, active=True)
    _write_proxy_socket(ws)

    report = live_ops.live_preflight(ws, now=NOW)
    assert report.ready is False
    assert any(blocker.startswith("active_grant:") for blocker in report.blockers)

    _write_grant(ws, owner_approved=False)
    report = live_ops.live_preflight(ws, now=NOW)
    assert report.ready is False
    assert any("owner_approved" in blocker for blocker in report.blockers)

    _write_grant(ws, expires_at=(NOW - timedelta(minutes=1)).isoformat())
    report = live_ops.live_preflight(ws, now=NOW)
    assert report.ready is False
    assert any("expired" in blocker for blocker in report.blockers)

    _write_grant(ws, program_key="hackerone:other", program="other")
    report = live_ops.live_preflight(ws, now=NOW)
    assert report.ready is False
    assert any("active_grant" in blocker for blocker in report.blockers)


def test_active_testing_config_with_source_only_scope_is_blocked(ws: Path) -> None:
    _write_config(ws, allow_active_testing_default=True)
    _write_scope(ws, active=False)
    _write_proxy_socket(ws)

    report = live_ops.live_preflight(ws, now=NOW)

    assert report.ready is False
    assert any("source-only" in blocker for blocker in report.blockers)


def test_ready_workspace_reports_checks_and_format(ws: Path) -> None:
    _ready_workspace(ws)

    report = live_ops.live_preflight(ws, now=NOW)

    assert report.ready is True
    assert report.blockers == []
    assert any(check["name"] == "authorization_acknowledgement" for check in report.checks)
    text = report.format_text()
    assert "Live hunting preflight: READY" in text
    assert "go-live" in text
    assert "acknowledge-authorized-scope" in text


def test_active_testing_ready_with_valid_grant(ws: Path) -> None:
    _ready_workspace(ws, active=True)

    report = live_ops.live_preflight(ws, now=NOW)

    assert report.ready is True
    assert report.blockers == []
    grant_check = next(c for c in report.checks if c["name"] == "active_grant")
    assert grant_check["ok"] is True
    assert "hackerone:acme" in grant_check["detail"]


def test_livestream_redaction_and_operator_inbox_are_warnings_not_blockers(ws: Path) -> None:
    _ready_workspace(ws)
    _write_config(ws, redacted_livestream=False, operator_inbox_enabled=False)

    report = live_ops.live_preflight(ws, now=NOW)

    assert report.ready is True
    assert any("operator_inbox" in warning for warning in report.warnings)
    assert any("livestream_redaction" in warning for warning in report.warnings)


def test_explicit_scope_and_grant_paths_are_supported(ws: Path) -> None:
    _write_config(ws)
    scope_path = ws / "explicit" / "custom-scope.json"
    scope_path.parent.mkdir(parents=True)
    scope_path.write_text(json.dumps(_scope_doc(active=True)), encoding="utf-8")
    grant_path = ws / "explicit" / "custom-grant.json"
    grant_path.write_text(json.dumps(_grant_doc()), encoding="utf-8")
    _write_proxy_socket(ws, case="case-1")

    # An explicit scope outside cases/ has no case-id, so preflight binds the single
    # exclusive per-case loopback proxy socket on disk and validates the explicit grant.
    report = live_ops.live_preflight(
        ws,
        now=NOW,
        scope_path=scope_path,
        grant_path=grant_path,
    )
    assert report.ready is True
    assert report.blockers == []

    # With the scope inside cases/, an explicit grant path is also accepted.
    _write_scope(ws, active=True)
    report = live_ops.live_preflight(ws, now=NOW, grant_path=grant_path)
    assert report.ready is True


# ---------------------------------------------------------------------------
# Enable
# ---------------------------------------------------------------------------

def test_enable_refuses_without_acknowledgement_or_with_blockers(ws: Path) -> None:
    _ready_workspace(ws)
    config_path = ws / "config" / "pipeline.yaml"
    before = config_path.read_bytes()

    refused = live_ops.enable_live_hunting(ws, now=NOW)
    assert refused["ok"] is False
    assert refused["enabled"] is False
    assert "acknowledge" in refused["error"]
    assert config_path.read_bytes() == before
    assert not (ws / "state" / "scout_dispatch.enabled").exists()
    assert not (ws / "state" / "autonomy" / "live_enable.json").exists()

    # A blocked workspace (no scope/proxy) is refused even with acknowledgement.
    blocked = ws.parent / (ws.name + "-blocked")
    blocked.mkdir()
    _write_config(blocked)
    result = live_ops.enable_live_hunting(
        blocked,
        acknowledge_authorized_scope=True,
        now=NOW,
    )
    assert result["ok"] is False
    assert "preflight blocked" in result["error"]
    assert not (blocked / "state" / "scout_dispatch.enabled").exists()
    assert not (blocked / "config" / "pipeline.yaml").read_text().count("dispatch_enabled: true")


def test_enable_active_testing_requires_valid_grant(ws: Path) -> None:
    _write_config(ws)
    _write_scope(ws, active=True)
    _write_proxy_socket(ws)

    result = live_ops.enable_live_hunting(
        ws,
        acknowledge_authorized_scope=True,
        allow_active_testing=True,
        now=NOW,
    )

    assert result["ok"] is False
    assert "preflight blocked" in result["error"]
    cfg = load_workspace_config(ws, allow_example_fallback=False)
    assert cfg.pipeline["pipeline"]["dispatch_enabled"] is False
    assert cfg.pipeline["pipeline"]["allow_active_testing_default"] is False
    assert not (ws / "state" / "scout_dispatch.enabled").exists()


def test_successful_enable_writes_private_audit_and_backup_without_secrets(ws: Path) -> None:
    _ready_workspace(ws)
    (ws / ".env").write_text("H1_API_TOKEN=super-secret-token-value\n", encoding="utf-8")
    (ws / "state" / "secrets").mkdir(parents=True, exist_ok=True)
    (ws / "state" / "secrets" / "auth.json").write_text(
        '{"token": "another-secret-value"}\n', encoding="utf-8"
    )
    config_path = ws / "config" / "pipeline.yaml"
    original_text = config_path.read_text(encoding="utf-8")

    result = live_ops.enable_live_hunting(
        ws,
        acknowledge_authorized_scope=True,
        now=NOW,
    )

    assert result["ok"] is True
    assert result["enabled"] is True
    assert result["dispatch_enabled"] is True
    assert result["allow_active_testing_default"] is False
    assert result["cron_paused"] is True
    assert result["dispatch_gate"] == "Enabled"
    assert result["marker"] == "Enabled"
    json.dumps(result)

    cfg = load_workspace_config(ws, allow_example_fallback=False)
    pipe = cfg.pipeline["pipeline"]
    assert pipe["dispatch_enabled"] is True
    assert pipe["cron_paused"] is True
    assert pipe["allow_active_testing_default"] is False
    updated_text = config_path.read_text(encoding="utf-8")
    assert "# live test workspace config" in updated_text
    assert "dispatch_enabled: true" in updated_text
    assert "cron_paused: true" in updated_text
    assert _mode(config_path) == 0o600
    assert original_text != updated_text

    marker = ws / "state" / "scout_dispatch.enabled"
    assert marker.read_text(encoding="utf-8") == "enabled\n"
    assert _mode(marker) == 0o600
    assert _mode(ws / "state") == 0o700

    audit_path = ws / "state" / "autonomy" / "live_enable.json"
    assert Path(result["audit_path"]) == audit_path
    assert audit_path.is_file()
    assert _mode(audit_path) == 0o600
    assert _mode(audit_path.parent) == 0o700
    audit_text = audit_path.read_text(encoding="utf-8")
    assert "super-secret-token-value" not in audit_text
    assert "another-secret-value" not in audit_text
    audit = json.loads(audit_text)
    assert audit["last_action"] == "enable"
    assert audit["actions"][-1]["action"] == "enable"
    assert audit["actions"][-1]["flags"]["dispatch_enabled"] is True
    assert audit["actions"][-1]["preflight"]["ready"] is True

    backup = Path(result["backup_path"])
    assert backup.is_file()
    assert backup.is_relative_to(ws / "state" / "autonomy" / "backups")
    assert _mode(backup) == 0o600
    assert backup.read_text(encoding="utf-8") == original_text


def test_successful_active_testing_enable_does_not_create_or_modify_grant(ws: Path) -> None:
    _ready_workspace(ws, active=True)
    grant_path = ws / "state" / "active-testing" / "hackerone__acme.json"
    before_digest = hashlib.sha256(grant_path.read_bytes()).hexdigest()
    before_mtime = grant_path.stat().st_mtime_ns

    result = live_ops.enable_live_hunting(
        ws,
        acknowledge_authorized_scope=True,
        enable_dispatch=True,
        allow_active_testing=True,
        now=NOW,
    )

    assert result["ok"] is True
    assert result["allow_active_testing_default"] is True
    assert result["cron_paused"] is True
    cfg = load_workspace_config(ws, allow_example_fallback=False)
    assert cfg.pipeline["pipeline"]["allow_active_testing_default"] is True
    assert hashlib.sha256(grant_path.read_bytes()).hexdigest() == before_digest
    assert grant_path.stat().st_mtime_ns == before_mtime


def test_enable_keeps_cron_paused_unless_explicitly_unpaused(ws: Path) -> None:
    _ready_workspace(ws)
    result = live_ops.enable_live_hunting(
        ws, acknowledge_authorized_scope=True, now=NOW
    )
    assert result["ok"] is True
    assert result["cron_paused"] is True
    cfg = load_workspace_config(ws, allow_example_fallback=False)
    assert cfg.pipeline["pipeline"]["cron_paused"] is True

    result = live_ops.enable_live_hunting(
        ws,
        acknowledge_authorized_scope=True,
        unpause_cron=True,
        now=NOW + timedelta(minutes=1),
    )
    assert result["ok"] is True
    assert result["cron_paused"] is False
    cfg = load_workspace_config(ws, allow_example_fallback=False)
    assert cfg.pipeline["pipeline"]["cron_paused"] is False


def test_enable_supports_existing_json_config(ws: Path) -> None:
    _ready_workspace(ws, fmt="json")
    config_path = ws / "config" / "pipeline.json"
    assert config_path.is_file()

    result = live_ops.enable_live_hunting(
        ws, acknowledge_authorized_scope=True, now=NOW
    )

    assert result["ok"] is True
    data = json.loads(config_path.read_text(encoding="utf-8"))
    assert data["pipeline"]["dispatch_enabled"] is True
    assert data["pipeline"]["cron_paused"] is True
    assert data["pipeline"]["allow_active_testing_default"] is False
    assert _mode(config_path) == 0o600


# ---------------------------------------------------------------------------
# Disable and status
# ---------------------------------------------------------------------------

def test_disable_restores_safe_state_and_is_idempotent(ws: Path) -> None:
    _ready_workspace(ws, active=True)
    enabled = live_ops.enable_live_hunting(
        ws,
        acknowledge_authorized_scope=True,
        allow_active_testing=True,
        unpause_cron=True,
        now=NOW,
    )
    assert enabled["ok"] is True
    assert enabled["cron_paused"] is False
    assert (ws / "state" / "scout_dispatch.enabled").exists()

    result = live_ops.disable_live_hunting(ws, now=NOW + timedelta(minutes=1))

    assert result["ok"] is True
    assert result["enabled"] is False
    assert result["dispatch_enabled"] is False
    assert result["allow_active_testing_default"] is False
    assert result["cron_paused"] is True
    assert result["dispatch_gate"] == "Disabled"
    assert result["marker"] == "Absent"
    assert result["changed"] is True
    cfg = load_workspace_config(ws, allow_example_fallback=False)
    pipe = cfg.pipeline["pipeline"]
    assert pipe["dispatch_enabled"] is False
    assert pipe["cron_paused"] is True
    assert pipe["allow_active_testing_default"] is False
    assert not (ws / "state" / "scout_dispatch.enabled").exists()

    config_bytes = (ws / "config" / "pipeline.yaml").read_bytes()
    audit_path = ws / "state" / "autonomy" / "live_enable.json"
    second = live_ops.disable_live_hunting(ws, now=NOW + timedelta(minutes=2))

    assert second["ok"] is True
    assert second["enabled"] is False
    assert second["changed"] is False
    assert (ws / "config" / "pipeline.yaml").read_bytes() == config_bytes
    assert not (ws / "state" / "scout_dispatch.enabled").exists()
    assert _mode(audit_path) == 0o600
    audit = json.loads(audit_path.read_text(encoding="utf-8"))
    assert [action["action"] for action in audit["actions"]] == [
        "enable",
        "disable",
        "disable",
    ]
    assert audit["last_action"] == "disable"


def test_live_status_summarizes_config_marker_preflight_and_audit(ws: Path) -> None:
    _ready_workspace(ws)
    before = _tree_snapshot(ws)

    status = live_ops.live_status(ws, now=NOW)
    json.dumps(status)
    assert status["ok"] is True
    assert status["dispatch_enabled"] is False
    assert status["cron_paused"] is True
    assert status["allow_active_testing_default"] is False
    assert status["dispatch_gate"] == "Disabled"
    assert status["marker"] == "Absent"
    assert status["preflight"]["ready"] is True
    assert status["preflight"]["blockers"] == 0
    assert status["last_action"] is None
    assert status["last_action_at"] is None
    assert _tree_snapshot(ws) == before

    live_ops.enable_live_hunting(ws, acknowledge_authorized_scope=True, now=NOW)
    status = live_ops.live_status(ws, now=NOW)
    assert status["dispatch_enabled"] is True
    assert status["marker"] == "Enabled"
    assert status["dispatch_gate"] == "Enabled"
    assert status["last_action"] == "enable"
    assert status["last_action_at"].startswith("2027-01-01T12:00:00")


def test_live_status_on_uninitialized_workspace_is_safe(tmp_path: Path) -> None:
    empty = tmp_path / "does-not-exist"
    status = live_ops.live_status(empty)
    json.dumps(status)
    assert status["ok"] is False
    assert status["dispatch_gate"] == "Blocked"
    assert status["marker"] in ("Absent", "Unknown")
    assert status["preflight"]["ready"] is False
    assert not empty.exists()


# ---------------------------------------------------------------------------
# Marker/config consistency and symlink safety
# ---------------------------------------------------------------------------

def test_marker_config_mismatch_blocks_preflight_and_enable(ws: Path) -> None:
    _ready_workspace(ws)
    marker = ws / "state" / "scout_dispatch.enabled"
    marker.write_text("enabled\n", encoding="utf-8")

    report = live_ops.live_preflight(ws, now=NOW)
    assert report.ready is False
    assert any(blocker.startswith("marker_consistency:") for blocker in report.blockers)
    result = live_ops.enable_live_hunting(
        ws, acknowledge_authorized_scope=True, now=NOW
    )
    assert result["ok"] is False
    cfg = load_workspace_config(ws, allow_example_fallback=False)
    assert cfg.pipeline["pipeline"]["dispatch_enabled"] is False

    marker.unlink()
    _write_config(ws, dispatch_enabled=True)
    report = live_ops.live_preflight(ws, now=NOW)
    assert report.ready is False
    assert any(blocker.startswith("marker_consistency:") for blocker in report.blockers)


def test_symlinked_config_is_rejected_without_touching_target(ws: Path) -> None:
    _ready_workspace(ws)
    config_path = ws / "config" / "pipeline.yaml"
    config_path.unlink()
    outside = ws.parent / (ws.name + "-outside.yaml")
    outside.write_text("pipeline:\n  dispatch_enabled: false\n", encoding="utf-8")
    try:
        os.symlink(outside, config_path)

        report = live_ops.live_preflight(ws, now=NOW)
        assert report.ready is False
        assert any(blocker.startswith("config:") for blocker in report.blockers)

        result = live_ops.enable_live_hunting(
            ws, acknowledge_authorized_scope=True, now=NOW
        )
        assert result["ok"] is False
        assert outside.read_text(encoding="utf-8") == (
            "pipeline:\n  dispatch_enabled: false\n"
        )
        assert not (ws / "state" / "scout_dispatch.enabled").exists()
        assert not (ws / "state" / "autonomy" / "live_enable.json").exists()
    finally:
        outside.unlink(missing_ok=True)


def test_symlinked_state_and_marker_fail_closed(ws: Path) -> None:
    _ready_workspace(ws)
    state_dir = ws / "state"
    shutil.rmtree(state_dir)
    outside = ws.parent / (ws.name + "-outside-state")
    outside.mkdir()
    try:
        os.symlink(outside, state_dir)

        report = live_ops.live_preflight(ws, now=NOW)
        assert report.ready is False
        assert any(blocker.startswith("state_directory:") for blocker in report.blockers)
        result = live_ops.enable_live_hunting(
            ws, acknowledge_authorized_scope=True, now=NOW
        )
        assert result["ok"] is False
        assert list(outside.iterdir()) == []
        disable = live_ops.disable_live_hunting(ws, now=NOW)
        assert disable["ok"] is False
        assert list(outside.iterdir()) == []
        cfg = load_workspace_config(ws, allow_example_fallback=False)
        assert cfg.pipeline["pipeline"]["dispatch_enabled"] is False
    finally:
        if state_dir.is_symlink():
            state_dir.unlink()
        shutil.rmtree(outside, ignore_errors=True)


def test_symlinked_marker_rejected_and_target_unchanged(ws: Path) -> None:
    _ready_workspace(ws)
    outside = ws.parent / (ws.name + "-marker-target")
    outside.write_text("enabled\n", encoding="utf-8")
    marker = ws / "state" / "scout_dispatch.enabled"
    try:
        os.symlink(outside, marker)

        report = live_ops.live_preflight(ws, now=NOW)
        assert report.ready is False
        assert any(blocker.startswith("marker_consistency:") for blocker in report.blockers)
        enable = live_ops.enable_live_hunting(
            ws, acknowledge_authorized_scope=True, now=NOW
        )
        assert enable["ok"] is False
        disable = live_ops.disable_live_hunting(ws, now=NOW)
        assert disable["ok"] is False
        assert marker.is_symlink()
        assert outside.read_text(encoding="utf-8") == "enabled\n"
    finally:
        outside.unlink(missing_ok=True)


def test_symlinked_autonomy_or_audit_paths_fail_closed_before_writes(ws: Path) -> None:
    _ready_workspace(ws)
    config_path = ws / "config" / "pipeline.yaml"
    original = config_path.read_bytes()

    outside_dir = ws.parent / (ws.name + "-outside-autonomy")
    outside_dir.mkdir()
    autonomy = ws / "state" / "autonomy"
    try:
        os.symlink(outside_dir, autonomy)

        result = live_ops.enable_live_hunting(
            ws, acknowledge_authorized_scope=True, now=NOW
        )
        assert result["ok"] is False
        assert config_path.read_bytes() == original
        assert list(outside_dir.iterdir()) == []
        assert not (ws / "state" / "scout_dispatch.enabled").exists()
    finally:
        if autonomy.is_symlink():
            autonomy.unlink()
        shutil.rmtree(outside_dir, ignore_errors=True)

    autonomy.mkdir(parents=True, mode=0o700)
    outside_audit = ws.parent / (ws.name + "-outside-audit.json")
    outside_audit.write_text('{"actions": []}\n', encoding="utf-8")
    audit = autonomy / "live_enable.json"
    try:
        os.symlink(outside_audit, audit)

        result = live_ops.enable_live_hunting(
            ws, acknowledge_authorized_scope=True, now=NOW
        )
        assert result["ok"] is False
        assert config_path.read_bytes() == original
        assert outside_audit.read_text(encoding="utf-8") == '{"actions": []}\n'
        assert not (ws / "state" / "scout_dispatch.enabled").exists()
    finally:
        outside_audit.unlink(missing_ok=True)


def test_symlinked_grant_file_is_rejected(ws: Path) -> None:
    _write_config(ws)
    _write_scope(ws, active=True)
    _write_proxy_socket(ws)
    grant_dir = ws / "state" / "active-testing"
    grant_dir.mkdir(parents=True, exist_ok=True)
    outside = ws.parent / (ws.name + "-outside-grant.json")
    outside.write_text(json.dumps(_grant_doc()), encoding="utf-8")
    grant_path = grant_dir / "hackerone__acme.json"
    try:
        os.symlink(outside, grant_path)

        report = live_ops.live_preflight(ws, now=NOW)
        assert report.ready is False
        assert any(blocker.startswith("active_grant:") for blocker in report.blockers)
    finally:
        outside.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# Zero network I/O
# ---------------------------------------------------------------------------

def test_live_operations_make_no_network_calls(ws: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _ready_workspace(ws, active=True)

    def _forbid(*_args, **_kwargs):
        raise AssertionError("live enablement must not perform network I/O")

    monkeypatch.setattr(socket, "socket", _forbid)
    monkeypatch.setattr(socket, "create_connection", _forbid)
    monkeypatch.setattr(urllib.request, "urlopen", _forbid)

    report = live_ops.live_preflight(ws, now=NOW)
    assert report.ready is True
    assert live_ops.format_preflight(report)
    enabled = live_ops.enable_live_hunting(
        ws,
        acknowledge_authorized_scope=True,
        allow_active_testing=True,
        now=NOW,
    )
    assert enabled["ok"] is True
    status = live_ops.live_status(ws)
    assert status["dispatch_enabled"] is True
    disabled = live_ops.disable_live_hunting(ws, now=NOW)
    assert disabled["ok"] is True
    status = live_ops.live_status(ws)
    assert status["dispatch_enabled"] is False
