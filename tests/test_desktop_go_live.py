"""Offline tests for the desktop Go-live readiness page and live opt-in flow.

Every test uses a throwaway workspace and loopback filesystem sockets only. No
test contacts a target, opens a live Kanban DB, or touches a real workspace.
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import stat
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def short_tmp():
    path = Path(tempfile.mkdtemp(prefix="cs-go-"))
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _write_config(workspace: Path) -> Path:
    config_dir = workspace / "config"
    config_dir.mkdir(parents=True, exist_ok=True)
    path = config_dir / "pipeline.yaml"
    path.write_text(
        "pipeline:\n"
        "  dispatch_enabled: false\n"
        "  cron_paused: true\n"
        "  allow_active_testing_default: false\n"
        "  max_scope_age_hours: 24\n"
        "  max_review_age_hours: 24\n"
        "  max_approval_age_hours: 24\n"
        "autonomy:\n"
        "  enabled: false\n"
        "  redacted_livestream: true\n"
        "  operator_inbox_enabled: true\n",
        encoding="utf-8",
    )
    return path


def _scope_doc(*, active: bool = False, **overrides):
    now = _now()
    doc = {
        "platform": "hackerone",
        "handle": "acme",
        "program_key": "hackerone:acme",
        "status": "active" if active else "inactive",
        "allow_active_testing": bool(active),
        "program_name": "Acme",
        "program_url": "https://hackerone.com/acme",
        "policy_url": "https://hackerone.com/acme/policy",
        "verified_at": (now - timedelta(hours=1)).isoformat(),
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


def _write_scope(workspace: Path, *, active: bool = False) -> Path:
    case_dir = workspace / "cases" / "case-1"
    case_dir.mkdir(parents=True, exist_ok=True)
    path = case_dir / "scope.json"
    path.write_text(json.dumps(_scope_doc(active=active)), encoding="utf-8")
    return path


def _write_grant(workspace: Path) -> Path:
    now = _now()
    grant_dir = workspace / "state" / "active-testing"
    grant_dir.mkdir(parents=True, exist_ok=True)
    path = grant_dir / "hackerone__acme.json"
    path.write_text(
        json.dumps(
            {
                "platform": "hackerone",
                "program_key": "hackerone:acme",
                "program": "acme",
                "owner_approved": True,
                "policy_evidence": "Testing is permitted by the owner.",
                "granted_at": (now - timedelta(hours=1)).isoformat(),
                "expires_at": (now + timedelta(hours=3)).isoformat(),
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
        ),
        encoding="utf-8",
    )
    return path


def _write_persistent_blanket(workspace: Path, *, revoked: bool = False) -> Path:
    now = _now()
    path = workspace / "state" / "active-testing" / "BLANKET_APPROVAL.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "owner_approved": not revoked,
                "persistent": True,
                "approved_at": (now - timedelta(hours=1)).isoformat(),
                "max_requests_per_second": 0.5,
                "allowed_programs": ["hackerone:acme"],
                "default_methods": ["GET", "HEAD"],
                **({"revoked": True} if revoked else {}),
            }
        ),
        encoding="utf-8",
    )
    return path


def _write_proxy_socket(workspace: Path) -> Path:
    from bounty_hunter.security import proxy_manager

    state = workspace / "state"
    state.mkdir(parents=True, exist_ok=True)
    os.chmod(state, 0o700)
    proxy_state = state / "researcher-proxies"
    proxy_state.mkdir(parents=True, exist_ok=True)
    os.chmod(proxy_state, 0o700)
    sock_path = proxy_manager.socket_for("case-1", proxy_state)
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


def _controls():
    return {
        "dispatch_enabled": False,
        "cron_paused": True,
        "allow_active_testing_default": False,
        "dispatch": "Off",
        "scheduled": "Paused",
        "testing": "Off",
    }


def _texts(parent):
    import tkinter as tk

    values = []
    stack = [parent]
    while stack:
        widget = stack.pop()
        try:
            if isinstance(widget, (tk.Label, tk.Checkbutton)):
                values.append(str(widget.cget("text")))
        except tk.TclError:
            pass
        try:
            stack.extend(widget.winfo_children())
        except tk.TclError:
            pass
    return values


def test_go_live_helpers_redact_credentials_and_describe_scope():
    from standalone.native import autonomy_view

    secret = "sk-" + "a" * 24
    token = "github_pat_" + "B" * 30
    status = {
        "go_live": {
            "ready": False,
            "active_testing": True,
            "active_testing_requires_grant": True,
            "preflight_summary": {"blocker_count": 1, "warning_count": 1},
            "preflight": {
                "checks": [
                    {
                        "name": "scope",
                        "ok": False,
                        "severity": "blocker",
                        "detail": f"api_key={secret} Authorization: Bearer abcdefgh12345678",
                        "remediation": "token=supersecretvalue",
                    }
                ],
                "blockers": [f"scope: password=hunter2 {secret}"],
                "warnings": [token],
            },
            "next_steps": [{"action": f"Run with access_token={secret}"}],
            "paths": {"scope": f"/tmp/{secret}", "workspace": "/tmp/ws"},
            "owner_approval_reminder": "Confirm with api_key=abcd1234 before enabling.",
            "read_only": True,
            "network_io": False,
        },
        "controls": {
            "dispatch_enabled": False,
            "cron_paused": True,
            "allow_active_testing_default": False,
        },
    }
    lines = autonomy_view.go_live_scope_explainer()
    assert any("written permission" in line for line in lines)
    assert any("24 hours" in line for line in lines)
    assert any("72 hours" in line for line in lines)
    assert any("Public report submission is never automatic" in line for line in lines)

    overview = autonomy_view.go_live_overview(status)
    dumped = json.dumps(overview)
    for leaked in (
        secret,
        "abcdefgh12345678",
        "supersecretvalue",
        "hunter2",
        token,
        "abcd1234",
    ):
        assert leaked not in dumped
    assert "<redacted>" in dumped
    assert overview["active_testing_requires_grant"] is True
    assert overview["blocker_count"] == 1
    assert overview["warning_count"] == 1
    assert overview["read_only"] is True and overview["network_io"] is False
    assert overview["checks"][0]["label"] == "Authorized scope"

    failed = autonomy_view.go_live_result_summary(
        {"ok": False, "error": f"failed password=secret123 {secret}"}
    )
    assert failed["ok"] is False
    assert secret not in failed["message"] and "secret123" not in failed["message"]

    success = autonomy_view.go_live_result_summary(
        {
            "ok": True,
            "enabled": True,
            "dispatch_enabled": True,
            "allow_active_testing_default": True,
            "cron_paused": False,
            "unpause_cron_requested": True,
        }
    )
    assert success["ok"] is True and success["unpause_cron_requested"] is True
    assert "active testing on" in success["message"]
    assert "continuous scheduling unpaused" in success["message"]


def test_go_live_controls_are_clickable_through_accessibility_bridge():
    from types import SimpleNamespace
    from bounty_hunter.desktop_accessibility import Bridge

    bridge = Bridge.__new__(Bridge)
    bridge.root = object()
    widget = SimpleNamespace(winfo_toplevel=lambda: bridge.root)
    bridge.ui = SimpleNamespace(privacy_screen=None, _drawn_page="go-live", mode="live")

    assert bridge._clickable(widget, "BUTTON") is True
    assert bridge._clickable(widget, "CHECK_BOX") is True
    assert bridge._clickable(widget, "LABEL") is False
    bridge.ui._drawn_page = "autonomy"
    assert bridge._clickable(widget, "BUTTON") is False
    bridge.ui.mode = "demo"
    assert bridge._clickable(widget, "BUTTON") is True


def test_go_live_signature_ignores_timestamps():
    from standalone.native import autonomy_view

    def status(checked_at, detail="same"):
        return {
            "go_live": {
                "ready": False,
                "checked_at": checked_at,
                "preflight": {
                    "checks": [
                        {
                            "name": "scope",
                            "ok": False,
                            "severity": "blocker",
                            "detail": detail,
                        }
                    ],
                    "blockers": ["scope: blocked"],
                    "warnings": [],
                },
            }
        }

    assert autonomy_view.go_live_signature(status("t1")) == autonomy_view.go_live_signature(
        status("t2")
    )
    assert autonomy_view.go_live_signature(status("t1")) != autonomy_view.go_live_signature(
        status("t1", detail="changed")
    )


def test_read_status_attaches_read_only_guide_without_writes(short_tmp, monkeypatch):
    from types import SimpleNamespace
    from standalone.native.desktop import Desktop

    ws = _ready_workspace(short_tmp / "ws", active=True)
    before = _snapshot(ws)
    module = SimpleNamespace(
        workspace_status=lambda _: {
            "ready": True,
            "initialized": True,
            "controls": _controls(),
            "providers": [],
        },
        uses_example_routing=lambda _: False,
    )
    monkeypatch.setitem(sys.modules, "workspace_ui", module)

    status = Desktop._read_status(ws)

    assert status["go_live"]["ready"] is True
    assert status["go_live"]["read_only"] is True
    assert status["go_live"]["network_io"] is False
    assert _snapshot(ws) == before


def test_read_go_live_fails_closed_when_guide_raises(tmp_path, monkeypatch):
    from bounty_hunter.autonomy import live_ops
    from standalone.native import autonomy_view
    from standalone.native.desktop import Desktop

    def boom(*_args, **_kwargs):
        raise RuntimeError("probe failed api_key=supersecretvalue")

    monkeypatch.setattr(live_ops, "readiness_guide", boom)
    guide = Desktop._read_go_live(tmp_path, active_testing=True)

    assert guide["ready"] is False and guide["status"] == "blocked"
    assert guide["read_only"] is True and guide["network_io"] is False
    overview = autonomy_view.go_live_overview({"go_live": guide})
    assert "supersecretvalue" not in json.dumps(overview)
    assert overview["ready"] is False


def test_enable_live_hunting_reports_unpause_cron_only_with_dispatch(short_tmp):
    from bounty_hunter.autonomy import live_ops

    ws = _ready_workspace(short_tmp / "ws", active=True)

    active_only = live_ops.enable_live_hunting(
        ws,
        acknowledge_authorized_scope=True,
        enable_dispatch=False,
        allow_active_testing=True,
        unpause_cron=True,
    )
    assert active_only["ok"] is True
    assert active_only["dispatch_enabled"] is False
    assert active_only["allow_active_testing_default"] is True
    assert active_only["cron_paused"] is True
    assert active_only["unpause_cron_requested"] is False
    assert live_ops.disable_live_hunting(ws)["ok"] is True

    full = live_ops.enable_live_hunting(
        ws,
        acknowledge_authorized_scope=True,
        enable_dispatch=True,
        allow_active_testing=True,
        unpause_cron=True,
    )
    assert full["ok"] is True
    assert full["dispatch_enabled"] is True
    assert full["allow_active_testing_default"] is True
    assert full["cron_paused"] is False
    assert full["unpause_cron_requested"] is True


@pytest.fixture
def desktop_factory(tmp_path, monkeypatch):
    tk = pytest.importorskip("tkinter")
    monkeypatch.delenv("DBUS_SESSION_BUS_ADDRESS", raising=False)
    monkeypatch.syspath_prepend(str(ROOT / "standalone/native"))
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("CYBERSNIPE_REDUCED_MOTION", "1")
    import desktop

    class Offline(desktop.Desktop):
        def _initialized(self):
            return True

        def _queue_snapshot(self, delay=50):
            pass

        def _schedule_refresh(self):
            pass

    roots = []

    def make(workspace):
        try:
            root = tk.Tk()
        except tk.TclError as exc:
            pytest.skip(f"Tk unavailable: {exc}")
        errors = []
        root.report_callback_exception = lambda *args: errors.append(args)
        app = Offline(root, workspace, mode="live")
        root.geometry("960x630")
        root.update()
        roots.append(root)
        return root, app, errors

    yield make, desktop
    for root in roots:
        try:
            root.destroy()
        except Exception:
            pass


def test_go_live_page_blocks_without_writes_and_shows_scope_guidance(
    short_tmp, desktop_factory
):
    make, desktop = desktop_factory
    ws = short_tmp / "ws"
    _write_config(ws)
    status = {
        "initialized": True,
        "controls": _controls(),
        "go_live": desktop.Desktop._read_go_live(ws, active_testing=True),
    }
    root, app, errors = make(ws)
    before = _snapshot(ws)

    app.status = status
    app._show_page("go-live")
    root.update()

    assert not errors
    assert app._drawn_page == "go-live"
    assert list(app._tabs)[-1] == "go-live"
    assert app._go_live_widgets["overview"]["ready"] is False
    assert app._go_live_can_enable() is False
    texts = _texts(app.panel)
    assert any("Blocked" in text for text in texts)
    assert any("What authorized target / scope means" in text for text in texts)
    assert any("written permission" in text for text in texts)
    assert any("Live hunting opt-in" in text for text in texts)
    assert any("written authorization" in text.lower() for text in texts)
    assert any("Blockers" in text for text in texts)
    assert _snapshot(ws) == before


def test_go_live_page_requires_acknowledgement_then_enables_and_disables(
    short_tmp, desktop_factory
):
    from bounty_hunter.core.settings import load_workspace_config

    make, desktop = desktop_factory
    ws = _ready_workspace(short_tmp / "ws", active=True)
    status = {
        "initialized": True,
        "controls": _controls(),
        "go_live": desktop.Desktop._read_go_live(ws, active_testing=True),
    }
    root, app, errors = make(ws)

    app.status = status
    app._show_page("go-live")
    root.update()

    assert not errors
    assert app._go_live_widgets["overview"]["ready"] is True
    assert app._go_live_widgets["active_eval"].get() is True
    assert app._go_live_widgets["opt_in_active"].get() is True
    assert app._go_live_widgets["opt_in_cron"].get() is True
    assert app._go_live_can_enable() is False

    scope_path = ws / "cases" / "case-1" / "scope.json"
    grant_path = ws / "state" / "active-testing" / "hackerone__acme.json"
    config_path = ws / "config" / "pipeline.yaml"
    scope_before = scope_path.read_bytes()
    grant_before = grant_path.read_bytes()
    config_before = config_path.read_bytes()
    allowed_before = set(rel for rel, _, _ in _snapshot(ws))

    # Calling enable without the explicit acknowledgement must fail closed.
    assert app._go_live_enable() is False
    assert app._go_live_result["ok"] is False
    assert "acknowledg" in app._go_live_result["error"].lower()
    assert config_path.read_bytes() == config_before
    assert set(rel for rel, _, _ in _snapshot(ws)) == allowed_before

    app._go_live_widgets["acknowledged"].set(True)
    app._go_live_option_changed("acknowledged")
    root.update()
    assert app._go_live_can_enable() is True

    assert app._go_live_enable() is True
    root.update()
    assert not errors
    result = app._go_live_result
    assert result["ok"] is True
    assert result["unpause_cron_requested"] is True
    pipe = load_workspace_config(ws, allow_example_fallback=False).pipeline["pipeline"]
    assert pipe["dispatch_enabled"] is True
    assert pipe["allow_active_testing_default"] is True
    assert pipe["cron_paused"] is False
    assert (ws / "state" / "scout_dispatch.enabled").is_file()
    assert app._go_live_acknowledged is False
    assert scope_path.read_bytes() == scope_before
    assert grant_path.read_bytes() == grant_before
    assert any("Live hunting enabled" in text for text in _texts(app.panel))

    assert app._go_live_disable() is True
    root.update()
    pipe = load_workspace_config(ws, allow_example_fallback=False).pipeline["pipeline"]
    assert pipe["dispatch_enabled"] is False
    assert pipe["allow_active_testing_default"] is False
    assert pipe["cron_paused"] is True
    assert not (ws / "state" / "scout_dispatch.enabled").exists()
    assert app._go_live_acknowledged is False
    assert not errors


def test_go_live_evaluation_toggle_refreshes_readiness_without_writes(
    short_tmp, desktop_factory
):
    make, desktop = desktop_factory
    ws = _ready_workspace(short_tmp / "ws", active=True)
    root, app, errors = make(ws)
    app._readiness_active_testing = False
    app.status = {
        "initialized": True,
        "controls": _controls(),
        "go_live": desktop.Desktop._read_go_live(ws, active_testing=False),
    }
    before = _snapshot(ws)

    app._show_page("go-live")
    root.update()

    assert not errors
    assert app._go_live_widgets["active_eval"].get() is False
    assert app._go_live_widgets["overview"]["active_testing_evaluated"] is False

    app._go_live_widgets["active_eval"].set(True)
    app._go_live_option_changed("active_eval")
    root.update()

    assert not errors
    assert app._readiness_active_testing is True
    assert app.status["go_live"]["active_testing"] is True
    assert app._go_live_widgets["active_eval"].get() is True
    assert app._go_live_widgets["overview"]["active_testing_evaluated"] is True
    assert _snapshot(ws) == before


def test_go_live_page_shows_persistent_blanket_approval_and_revocation(
    short_tmp, desktop_factory
):
    make, desktop = desktop_factory
    ws = short_tmp / "ws"
    _write_config(ws)
    _write_scope(ws, active=True)
    _write_proxy_socket(ws)
    blanket = _write_persistent_blanket(ws)

    guide = desktop.Desktop._read_go_live(ws, active_testing=True)
    assert guide["ready"] is True
    assert guide["paths"]["blanket_approval"] == str(blanket)
    assert guide["paths"]["blanket_approval_present"] is True
    assert "BLANKET_APPROVAL.json" in guide["owner_approval_reminder"]
    assert "revoke" in guide["owner_approval_reminder"].lower()

    status = {
        "initialized": True,
        "controls": _controls(),
        "go_live": guide,
    }
    root, app, errors = make(ws)
    before = _snapshot(ws)
    app.status = status
    app._show_page("go-live")
    root.update()

    assert not errors
    assert app._go_live_widgets["overview"]["ready"] is True
    assert app._go_live_can_enable() is False
    texts = _texts(app.panel)
    assert any("persistent blanket approval" in text.lower() for text in texts)
    assert any("BLANKET_APPROVAL.json" in text for text in texts)
    assert _snapshot(ws) == before

    # Revocation takes effect on the next read-only refresh, without page writes.
    _write_persistent_blanket(ws, revoked=True)
    revoked_guide = desktop.Desktop._read_go_live(ws, active_testing=True)
    assert revoked_guide["ready"] is False
    assert any(
        "blanket approval" in str(check.get("remediation", "")).lower()
        or "BLANKET_APPROVAL.json" in str(check.get("remediation", ""))
        for check in revoked_guide["preflight"]["checks"]
    )
    assert any("BLANKET_APPROVAL.json" in step for step in revoked_guide["steps"])
    status["go_live"] = revoked_guide
    app.status = status
    app._drawn_page = "health"
    app._show_page("go-live")
    root.update()
    assert not errors
    assert app._go_live_widgets["overview"]["ready"] is False
