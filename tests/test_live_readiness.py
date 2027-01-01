"""Offline tests for guided live-hunting readiness and actionable remediations.

Every test uses throwaway temp workspaces and filesystem-only loopback sockets.
No test contacts a target, opens a live Kanban DB, or performs network I/O.
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import tempfile
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from bounty_hunter.autonomy import live_ops
from bounty_hunter.security import proxy_manager

NOW = datetime(2027, 1, 1, 12, 0, 0, tzinfo=timezone.utc)


@pytest.fixture()
def ws() -> Path:
    path = Path(tempfile.mkdtemp(prefix="cs-ready-"))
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
) -> Path:
    config_dir = workspace / "config"
    config_dir.mkdir(parents=True, exist_ok=True)
    path = config_dir / "pipeline.yaml"
    path.write_text(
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


def _write_grant_at(path: Path, doc: dict | None = None, **overrides) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(doc if doc is not None else _grant_doc(**overrides)),
        encoding="utf-8",
    )
    return path


def _write_grant(workspace: Path, doc: dict | None = None, **overrides) -> Path:
    return _write_grant_at(
        workspace / "state" / "active-testing" / "hackerone__acme.json",
        doc,
        **overrides,
    )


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


def _ready_workspace(workspace: Path, *, active: bool = False) -> Path:
    _write_config(workspace)
    _write_scope(workspace, active=active)
    _write_proxy_socket(workspace)
    if active:
        _write_grant(workspace)
    return workspace


def _snapshot(root: Path) -> list[tuple[str, str, bytes | None]]:
    if not root.exists():
        return []
    entries: list[tuple[str, str, bytes | None]] = []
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


def _check(report, name: str) -> dict:
    return next(check for check in report.checks if check["name"] == name)


def _assert_actionable_checks(report) -> None:
    for check in report.checks:
        if check["ok"]:
            assert isinstance(check["remediation"], str)
            continue
        remediation = check["remediation"].strip()
        assert remediation, check["name"]
        assert remediation.lower() != "no action required.", check["name"]
        assert len(remediation) <= live_ops.MAX_REMEDIATION_CHARS


def _assert_no_bypass_instructions(text: str) -> None:
    lowered = text.lower()
    for forbidden in (
        "bypass",
        "skip the gate",
        "disable the gate",
        "without authorization",
        "no authorization needed",
        "fabricate",
        "forge",
    ):
        assert forbidden not in lowered


# ---------------------------------------------------------------------------
# Read-only guidance on default / uninitialized workspaces
# ---------------------------------------------------------------------------

def test_uninitialized_workspace_guide_is_read_only_and_actionable(tmp_path: Path) -> None:
    missing = tmp_path / "never-created"
    before_missing = _snapshot(missing)

    guide = live_ops.readiness_guide(missing, now=NOW)
    json.dumps(guide)
    assert _snapshot(missing) == before_missing
    assert missing.exists() is False
    assert guide["ready"] is False
    assert guide["acknowledgement_required"] is True
    assert guide["read_only"] is True
    assert guide["network_io"] is False
    assert guide["active_testing_requires_grant"] is False
    assert guide["paths"]["workspace"] == str(missing)
    assert guide["steps"]
    joined = "\n".join(guide["steps"]).lower()
    assert "setup --workspace" in joined
    assert "scope.json" in joined
    assert "written authorization" in joined
    assert "grant" in joined
    assert "grant" in guide["owner_approval_reminder"].lower()
    _assert_no_bypass_instructions(joined)

    active_guide = live_ops.readiness_guide(missing, now=NOW, active_testing=True)
    json.dumps(active_guide)
    assert active_guide["ready"] is False
    assert active_guide["active_testing_requires_grant"] is True
    active_joined = "\n".join(active_guide["steps"]).lower()
    assert "grant" in active_joined
    assert "owner_approved" in active_joined or "owner approval" in active_joined
    assert _snapshot(missing) == before_missing

    workspace = tmp_path / "default-ws"
    workspace.mkdir()
    _write_config(workspace)
    before = _snapshot(workspace)

    report = live_ops.live_preflight(workspace, now=NOW)
    guide = live_ops.readiness_guide(workspace, now=NOW)
    text = live_ops.format_readiness_guide(workspace, now=NOW)
    assert report.ready is False
    assert guide["ready"] is False
    assert _snapshot(workspace) == before
    _assert_actionable_checks(report)
    joined = "\n".join(guide["steps"]).lower()
    assert "scope.json" in joined or "scope_path" in joined
    assert "proxy" in joined
    assert "bounty-hunter" in joined
    assert "Steps" in text
    assert "Owner approval reminder" in text
    assert "read-only guidance" in text.lower()


# ---------------------------------------------------------------------------
# Scope and grant remediation quality
# ---------------------------------------------------------------------------

def test_scope_failures_have_distinct_safe_actionable_remediations() -> None:
    base = Path(tempfile.mkdtemp(prefix="cs-scope-"))
    try:
        missing_ws = base / "missing"
        missing_ws.mkdir()
        _write_config(missing_ws)
        _write_grant(missing_ws)
        missing_report = live_ops.live_preflight(missing_ws, now=NOW)
        missing_remediation = _check(missing_report, "scope")["remediation"]

        stale_ws = base / "stale"
        stale_ws.mkdir()
        _write_config(stale_ws)
        _write_scope(
            stale_ws,
            doc=_scope_doc(verified_at=(NOW - timedelta(hours=25)).isoformat()),
        )
        _write_proxy_socket(stale_ws)
        stale_report = live_ops.live_preflight(stale_ws, now=NOW)
        stale_remediation = _check(stale_report, "scope")["remediation"]

        ambiguous_ws = base / "ambiguous"
        ambiguous_ws.mkdir()
        _write_config(ambiguous_ws)
        _write_scope(ambiguous_ws, case="case-1")
        _write_scope(ambiguous_ws, case="case-2")
        ambiguous_report = live_ops.live_preflight(ambiguous_ws, now=NOW)
        ambiguous_remediation = _check(ambiguous_report, "scope")["remediation"]

        assert len({missing_remediation, stale_remediation, ambiguous_remediation}) == 3
        assert "stale" in stale_remediation.lower()
        assert "one scope" in ambiguous_remediation.lower()
        assert "scope.json" in missing_remediation.lower()
        for text in (missing_remediation, stale_remediation, ambiguous_remediation):
            assert "bounty-hunter live-preflight" in text
            assert "written authorization" in text.lower() or "authorization" in text.lower()
            assert len(text) <= live_ops.MAX_REMEDIATION_CHARS
            _assert_no_bypass_instructions(text)
        for report in (missing_report, stale_report, ambiguous_report):
            _assert_actionable_checks(report)
            assert "supersecret" not in str(report.to_dict())
    finally:
        shutil.rmtree(base, ignore_errors=True)


def test_grant_failures_have_distinct_safe_actionable_remediations() -> None:
    base = Path(tempfile.mkdtemp(prefix="cs-grant-"))
    try:
        scenarios: dict[str, dict] = {}
        for name in ("missing", "invalid", "expired"):
            root = base / name
            root.mkdir()
            _write_config(root)
            _write_scope(root, active=True)
            _write_proxy_socket(root)
            (root / ".env").write_text(
                "H1_API_TOKEN=super-secret-token-value\n", encoding="utf-8"
            )
            if name == "invalid":
                _write_grant(root, owner_approved=False)
            elif name == "expired":
                _write_grant(
                    root,
                    granted_at=(NOW - timedelta(hours=3)).isoformat(),
                    expires_at=(NOW - timedelta(minutes=1)).isoformat(),
                )
            report = live_ops.live_preflight(root, now=NOW)
            remediation = _check(report, "active_grant")["remediation"]
            assert report.ready is False
            assert "super-secret-token-value" not in json.dumps(report.to_dict())
            assert "hackerone__acme.json" in remediation
            assert "owner" in remediation.lower()
            assert "bounty-hunter live-preflight" in remediation
            assert "owner_approved" in remediation or "owner approval" in remediation
            assert len(remediation) <= live_ops.MAX_REMEDIATION_CHARS
            _assert_no_bypass_instructions(remediation)
            _assert_actionable_checks(report)
            scenarios[name] = {"report": report, "remediation": remediation}

        remediations = {item["remediation"] for item in scenarios.values()}
        assert len(remediations) == 3
        assert "expired" in scenarios["expired"]["remediation"].lower()
        assert "not found" in scenarios["missing"]["remediation"].lower() or "create" in (
            scenarios["missing"]["remediation"].lower()
        )
        assert "owner_approved" in scenarios["invalid"]["remediation"]
    finally:
        shutil.rmtree(base, ignore_errors=True)


def test_warning_checks_have_actionable_remediations(ws: Path) -> None:
    _ready_workspace(ws)
    _write_config(ws, redacted_livestream=False, operator_inbox_enabled=False)
    os.chmod(ws / "state" / "researcher-proxies", 0o755)

    report = live_ops.live_preflight(ws, now=NOW)

    assert report.ready is True
    warning_names = {
        check["name"] for check in report.checks if check.get("severity") == "warning" and not check["ok"]
    }
    assert {"operator_inbox", "livestream_redaction"}.issubset(warning_names)
    assert "proxy_permissions" in warning_names
    _assert_actionable_checks(report)
    assert "chmod 700" in _check(report, "proxy_permissions")["remediation"]


# ---------------------------------------------------------------------------
# Ready workspace, structured guidance, and explicit owner acknowledgement
# ---------------------------------------------------------------------------

def test_ready_active_workspace_reports_ready_guidance_and_no_writes(ws: Path) -> None:
    _ready_workspace(ws, active=True)
    before = _snapshot(ws)

    report = live_ops.live_preflight(ws, now=NOW)
    assert report.ready is True
    assert report.blockers == []
    assert report.next_steps == report.guidance
    assert any(
        step["check"] == "authorization_acknowledgement"
        and "acknowledge-authorized-scope" in step["action"]
        and "written authorization" in step["action"].lower()
        for step in report.next_steps
    )
    payload = report.to_dict()
    json.dumps(payload)
    assert "next_steps" in payload
    assert "guidance" in payload
    assert payload["next_steps"] == payload["guidance"]
    assert payload["acknowledgement_required"] is True
    assert payload["ready"] is True
    for step in payload["next_steps"]:
        assert set(step) >= {"priority", "severity", "check", "action"}

    guide = live_ops.readiness_guide(ws, now=NOW, active_testing=True)
    json.dumps(guide)
    assert guide["ready"] is True
    assert guide["active_testing"] is True
    assert guide["active_testing_requires_grant"] is True
    assert guide["grant_required"] is True
    assert guide["preflight"]["ready"] is True
    assert guide["preflight_summary"]["ready"] is True
    assert str(ws / "cases" / "case-1" / "scope.json") == guide["paths"]["scope"]
    assert str(ws / "state" / "active-testing" / "hackerone__acme.json") == guide["paths"]["grant"]
    assert guide["paths"]["proxy_socket"] == str(
        proxy_manager.socket_for("case-1", ws / "state" / "researcher-proxies")
    )
    joined_steps = "\n".join(guide["steps"])
    assert "acknowledge-authorized-scope" in joined_steps
    assert "--active-testing" in joined_steps
    assert "written authorization" in joined_steps.lower()
    assert "owner approval" in guide["owner_approval_reminder"].lower()
    assert "written authorization" in guide["owner_approval_reminder"].lower()
    assert guide["acknowledgement_required"] is True

    preflight_text = live_ops.format_preflight(report)
    guide_text = live_ops.format_readiness_guide(ws, now=NOW, active_testing=True)
    assert "Next steps" in preflight_text
    assert "acknowledge-authorized-scope" in preflight_text
    assert "Live hunting readiness guide: READY" in guide_text
    assert "Owner approval reminder" in guide_text
    assert "acknowledge-authorized-scope" in guide_text
    assert "no network" in guide_text.lower() or "network i/o" in guide_text.lower()

    assert _snapshot(ws) == before
    assert not (ws / "state" / "scout_dispatch.enabled").exists()
    assert not (ws / "state" / "autonomy" / "live_enable.json").exists()


def test_explicit_paths_and_active_testing_flag_are_reflected_in_guidance(ws: Path) -> None:
    _write_config(ws)
    scope_path = ws / "explicit" / "custom-scope.json"
    scope_path.parent.mkdir(parents=True, exist_ok=True)
    scope_path.write_text(json.dumps(_scope_doc(active=True)), encoding="utf-8")
    grant_path = ws / "explicit" / "custom-grant.json"
    grant_path.write_text(json.dumps(_grant_doc()), encoding="utf-8")
    _write_proxy_socket(ws, case="case-1")

    guide = live_ops.readiness_guide(
        ws,
        now=NOW,
        scope_path=scope_path,
        grant_path=grant_path,
        active_testing=True,
    )
    json.dumps(guide)
    assert guide["ready"] is True
    assert guide["paths"]["scope"] == str(scope_path)
    assert guide["paths"]["grant"] == str(grant_path)
    assert guide["paths"]["scope_explicit"] is True
    assert guide["paths"]["grant_explicit"] is True
    assert str(scope_path) in guide["paths_checked"]
    assert str(grant_path) in guide["paths_checked"]
    joined_steps = "\n".join(guide["steps"])
    assert str(scope_path) in joined_steps
    assert str(grant_path) in joined_steps
    assert "--scope-path" in joined_steps
    assert "--grant-path" in joined_steps
    assert "--active-testing" in joined_steps

    text = live_ops.format_readiness_guide(
        ws,
        now=NOW,
        scope_path=scope_path,
        grant_path=grant_path,
        active_testing=True,
    )
    assert str(scope_path) in text
    assert str(grant_path) in text
    assert "acknowledge-authorized-scope" in text

    source_ws = ws.parent / (ws.name + "-source")
    source_ws.mkdir()
    try:
        _ready_workspace(source_ws)
        source_guide = live_ops.readiness_guide(source_ws, now=NOW)
        assert source_guide["ready"] is True
        assert source_guide["active_testing_requires_grant"] is False
        source_steps = "\n".join(source_guide["steps"])
        assert "--active-testing" not in source_steps
        assert "acknowledge-authorized-scope" in source_steps

        active_guide = live_ops.readiness_guide(
            source_ws, now=NOW, active_testing=True
        )
        assert active_guide["ready"] is False
        assert active_guide["active_testing_requires_grant"] is True
        active_steps = "\n".join(active_guide["steps"]).lower()
        assert "--active-testing" in active_steps
        assert "owner-approved grant" in active_steps or "owner_approval" in active_steps
        assert "source-only" in active_steps
        active_checks = {
            check["name"]: check for check in active_guide["preflight"]["checks"]
        }
        assert active_checks["active_grant"]["ok"] is False
    finally:
        shutil.rmtree(source_ws, ignore_errors=True)

    missing_scope_ws = ws.parent / (ws.name + "-missing")
    missing_scope_ws.mkdir()
    try:
        _write_config(missing_scope_ws)
        missing_scope = missing_scope_ws / "explicit" / "missing-scope.json"
        missing_guide = live_ops.readiness_guide(
            missing_scope_ws, now=NOW, scope_path=missing_scope
        )
        assert missing_guide["ready"] is False
        missing_steps = "\n".join(missing_guide["steps"])
        assert str(missing_scope) in missing_steps
        assert "--scope-path" in missing_steps
        assert str(missing_scope) in _check(
            live_ops.live_preflight(
                missing_scope_ws, now=NOW, scope_path=missing_scope
            ),
            "scope",
        )["remediation"]
    finally:
        shutil.rmtree(missing_scope_ws, ignore_errors=True)

    missing_grant_ws = ws.parent / (ws.name + "-grant")
    missing_grant_ws.mkdir()
    try:
        _write_config(missing_grant_ws)
        _write_scope(missing_grant_ws, active=True)
        _write_proxy_socket(missing_grant_ws)
        missing_grant = missing_grant_ws / "explicit" / "missing-grant.json"
        missing_grant_guide = live_ops.readiness_guide(
            missing_grant_ws,
            now=NOW,
            grant_path=missing_grant,
            active_testing=True,
        )
        assert missing_grant_guide["ready"] is False
        grant_steps = "\n".join(missing_grant_guide["steps"])
        assert str(missing_grant) in grant_steps
        assert "--grant-path" in grant_steps
        assert str(missing_grant) in _check(
            live_ops.live_preflight(
                missing_grant_ws, now=NOW, grant_path=missing_grant
            ),
            "active_grant",
        )["remediation"]
    finally:
        shutil.rmtree(missing_grant_ws, ignore_errors=True)


# ---------------------------------------------------------------------------
# Formatting, sanitization, and zero network I/O
# ---------------------------------------------------------------------------

def test_format_preflight_sanitizes_and_bounds_remediation_text() -> None:
    payload = {
        "ready": False,
        "checked_at": NOW.isoformat(),
        "checks": [
            {
                "name": "scope",
                "ok": False,
                "severity": "blocker",
                "detail": "missing\nscope",
                "remediation": "Set api_key=supersecret-value\nthen run live-preflight",
            }
        ],
        "blockers": ["scope: missing"],
        "warnings": [],
        "next_steps": [
            {
                "priority": "blocker",
                "severity": "blocker",
                "check": "scope",
                "action": "Set token=another-secret\nthen run live-preflight",
            }
        ],
    }
    text = live_ops.format_preflight(payload)
    assert "supersecret-value" not in text
    assert "another-secret" not in text
    assert "api_key=<redacted>" in text
    assert "token=<redacted>" in text
    assert "Next steps" in text
    assert "fix:" in text


def test_readiness_helpers_make_no_network_calls_and_no_writes(
    ws: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _ready_workspace(ws, active=True)
    before = _snapshot(ws)

    def _forbid(*_args, **_kwargs):
        raise AssertionError("readiness guidance must not perform network I/O")

    monkeypatch.setattr(socket, "socket", _forbid)
    monkeypatch.setattr(socket, "create_connection", _forbid)
    monkeypatch.setattr(urllib.request, "urlopen", _forbid)

    report = live_ops.live_preflight(ws, now=NOW)
    guide = live_ops.readiness_guide(ws, now=NOW, active_testing=True)
    status = live_ops.live_status(ws)
    assert report.ready is True
    assert guide["ready"] is True
    assert "next_steps" in status["guidance"]
    assert live_ops.format_preflight(report)
    assert live_ops.format_readiness_guide(ws, now=NOW, active_testing=True)
    assert _snapshot(ws) == before


def test_cli_live_guide_is_read_only_and_reports_actionable_steps(
    ws: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from bounty_hunter import cli

    missing = tmp_path / "never-created"
    assert cli.main(["live-guide", "--workspace", str(missing), "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["ready"] is False
    assert payload["read_only"] is True
    assert payload["network_io"] is False
    assert payload["steps"]
    assert "setup --workspace" in "\n".join(payload["steps"])
    assert not missing.exists()

    _ready_workspace(ws, active=True)
    before = _snapshot(ws)
    assert (
        cli.main(
            [
                "live-guide",
                "--workspace",
                str(ws),
                "--active-testing",
                "--now",
                NOW.isoformat(),
                "--json",
            ]
        )
        == 0
    )
    ready = json.loads(capsys.readouterr().out)
    assert ready["ready"] is True
    assert ready["active_testing_requires_grant"] is True
    assert ready["acknowledgement_required"] is True
    assert "acknowledge-authorized-scope" in "\n".join(ready["steps"])

    assert (
        cli.main(
            [
                "live-guide",
                "--workspace",
                str(ws),
                "--active-testing",
                "--now",
                NOW.isoformat(),
            ]
        )
        == 0
    )
    text = capsys.readouterr().out
    assert "Live hunting readiness guide: READY" in text
    assert "Owner approval reminder" in text
    assert "read-only guidance" in text.lower()
    assert _snapshot(ws) == before
