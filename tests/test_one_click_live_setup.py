"""Offline tests for one-click persistent approval and live-hunting setup.

Every test uses a throwaway workspace and loopback filesystem sockets only. No
test contacts a target, opens a live Kanban DB, or touches a real workspace.
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from bounty_hunter.autonomy import live_ops
from bounty_hunter.core.settings import load_workspace_config
from bounty_hunter.security import active_grant, proxy_manager


@pytest.fixture()
def ws() -> Path:
    path = Path(tempfile.mkdtemp(prefix="cs-oneclick-"))
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(stamp: datetime) -> str:
    return stamp.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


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


def _scope_doc(now: datetime, *, active: bool = True, **overrides):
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


def _write_scope(workspace: Path, now: datetime, *, active: bool = True, **overrides) -> Path:
    case_dir = workspace / "cases" / "case-1"
    case_dir.mkdir(parents=True, exist_ok=True)
    path = case_dir / "scope.json"
    path.write_text(
        json.dumps(_scope_doc(now, active=active, **overrides)), encoding="utf-8"
    )
    return path


def _write_proxy_socket(workspace: Path) -> Path:
    state = workspace / "state"
    state.mkdir(parents=True, exist_ok=True)
    os.chmod(state, 0o700)
    proxy_state = state / "researcher-proxies"
    proxy_state.mkdir(parents=True, exist_ok=True)
    os.chmod(proxy_state, 0o700)
    sock_path = proxy_manager.socket_for("case-1", proxy_state)
    sock_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(sock_path.parent, 0o700)
    import socket

    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.bind(str(sock_path))
    finally:
        sock.close()
    return sock_path


def _ready_no_grant(workspace: Path, now: datetime) -> Path:
    _write_config(workspace)
    _write_scope(workspace, now, active=True)
    _write_proxy_socket(workspace)
    return workspace


def _write_blanket(workspace: Path, **overrides) -> Path:
    now = _now()
    path = workspace / "state" / "active-testing" / "BLANKET_APPROVAL.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    doc = {
        "owner_approved": True,
        "persistent": True,
        "approved_at": _iso(now - timedelta(minutes=5)),
        "max_requests_per_second": 0.2,
        "default_methods": ["GET", "HEAD"],
    }
    doc.update(overrides)
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def _mode(path: Path) -> int:
    return stat.S_IMODE(os.lstat(path).st_mode)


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


def test_create_persistent_blanket_requires_explicit_acknowledgement_and_is_private(ws):
    now = _now()
    _write_config(ws)
    before = _snapshot(ws)

    refused = live_ops.create_persistent_blanket_approval(ws, now=now)
    assert refused["ok"] is False
    assert "acknowledge" in refused["error"].lower()
    assert not active_grant.blanket_approval_present(ws)
    assert _snapshot(ws) == before

    created = live_ops.create_persistent_blanket_approval(
        ws, acknowledge_authorized_scope=True, now=now
    )
    assert created["ok"] is True
    assert created["created"] is True
    path = Path(created["path"])
    assert path == ws / "state" / "active-testing" / "BLANKET_APPROVAL.json"
    assert path.is_file()
    assert _mode(path) == 0o600
    assert _mode(path.parent) == 0o700
    loaded = active_grant.load_blanket_approval(workspace=ws, now=now)
    assert loaded["owner_approved"] is True
    assert loaded["persistent"] is True
    assert loaded["max_requests_per_second"] == 0.2
    assert loaded["default_methods"] == ["GET", "HEAD"]
    assert loaded["allowed_programs"] is None
    doc = json.loads(path.read_text(encoding="utf-8"))
    assert doc["owner_approved"] is True
    assert doc["persistent"] is True
    assert "expires_at" not in doc
    assert doc["approved_at"] == _iso(now)

    audit = json.loads((ws / "state" / "autonomy" / "live_enable.json").read_text())
    assert audit["last_action"] == "persistent_approval"
    assert audit["actions"][-1]["action"] == "persistent_approval"
    assert audit["actions"][-1]["owner_approved"] is True

    again = live_ops.create_persistent_blanket_approval(
        ws, acknowledge_authorized_scope=True, now=now
    )
    assert again["ok"] is True
    assert again["created"] is False
    assert again["already_present"] is True
    assert path.read_text(encoding="utf-8") == json.dumps(doc, indent=2) + "\n"


def test_create_persistent_blanket_never_overwrites_invalid_or_revoked_file(ws):
    now = _now()
    _write_config(ws)
    path = _write_blanket(ws, owner_approved=False)
    before = path.read_bytes()

    result = live_ops.create_persistent_blanket_approval(
        ws, acknowledge_authorized_scope=True, now=now
    )
    assert result["ok"] is False
    assert result["created"] is False
    assert "refusing to overwrite" in result["error"].lower()
    assert path.read_bytes() == before


def test_create_persistent_blanket_validates_options_and_refuses_symlinks(ws):
    now = _now()
    _write_config(ws)

    for kwargs in (
        {"max_requests_per_second": 0},
        {"max_requests_per_second": 2},
        {"max_requests_per_second": True},
        {"default_methods": ["CONNECT"]},
        {"default_methods": []},
        {"allowed_programs": []},
        {"allowed_programs": "hackerone:acme"},
    ):
        result = live_ops.create_persistent_blanket_approval(
            ws, acknowledge_authorized_scope=True, now=now, **kwargs
        )
        assert result["ok"] is False
        assert not active_grant.blanket_approval_present(ws)

    outside = ws.parent / (ws.name + "-outside")
    outside.mkdir()
    try:
        grant_dir = ws / "state" / "active-testing"
        grant_dir.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(outside, grant_dir)
        result = live_ops.create_persistent_blanket_approval(
            ws, acknowledge_authorized_scope=True, now=now
        )
        assert result["ok"] is False
        assert list(outside.iterdir()) == []
    finally:
        grant_dir = ws / "state" / "active-testing"
        if grant_dir.is_symlink():
            grant_dir.unlink()
        shutil.rmtree(outside, ignore_errors=True)


def test_persistent_approval_creation_rolls_back_when_audit_fails(ws, monkeypatch):
    now = _now()
    _write_config(ws)

    def fail_audit(*_args, **_kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(live_ops, "_append_audit", fail_audit)
    failed = live_ops.create_persistent_blanket_approval(
        ws, acknowledge_authorized_scope=True, now=now
    )
    assert failed["ok"] is False
    assert not active_grant.blanket_approval_present(ws)
    assert not (ws / "state" / "autonomy" / "live_enable.json").exists()

    # The exclusive write guard refuses to replace an existing file even directly.
    path = _write_blanket(ws, notes="original owner file")
    before = path.read_bytes()
    with pytest.raises(ValueError, match="overwrite"):
        live_ops._atomic_write_private(path, b'{"tampered": true}\n', 0o600, exclusive=True)
    assert path.read_bytes() == before


def test_persistent_approval_creation_requires_real_workspace(ws):
    missing = ws / "missing"
    result = live_ops.create_persistent_blanket_approval(
        missing, acknowledge_authorized_scope=True, now=_now()
    )
    assert result["ok"] is False
    assert not missing.exists()


def test_readiness_guide_offers_one_click_only_when_safe(ws):
    now = _now()
    _ready_no_grant(ws, now)

    guide = live_ops.readiness_guide(ws, now=now, active_testing=True)
    assert guide["ready"] is False
    assert guide["grant_required"] is True
    assert guide["persistent_approval_present"] is False
    assert guide["can_create_persistent_approval"] is True
    assert guide["one_click_setup_available"] is True
    joined = "\n".join(guide["steps"])
    assert "--create-persistent-approval" in joined
    assert "BLANKET_APPROVAL.json" in joined
    assert guide["read_only"] is True and guide["network_io"] is False
    assert not active_grant.blanket_approval_present(ws)

    # An explicit grant path cannot be replaced by one-click setup.
    explicit = ws / "explicit-grant.json"
    explicit_guide = live_ops.readiness_guide(
        ws, now=now, grant_path=explicit, active_testing=True
    )
    assert explicit_guide["can_create_persistent_approval"] is False

    # A source-only scope must not be turned into active testing by one click.
    source = ws.parent / (ws.name + "-source")
    source.mkdir()
    try:
        _write_config(source)
        _write_scope(source, now, active=False)
        _write_proxy_socket(source)
        source_guide = live_ops.readiness_guide(source, now=now, active_testing=True)
        assert source_guide["can_create_persistent_approval"] is False
        assert "source-only" in "\n".join(source_guide["steps"]).lower()
    finally:
        shutil.rmtree(source, ignore_errors=True)

    # Existing invalid/revoked blanket blocks creation; it is never overwritten.
    _write_blanket(ws, revoked=True)
    revoked_guide = live_ops.readiness_guide(ws, now=now, active_testing=True)
    assert revoked_guide["persistent_approval_present"] is True
    assert revoked_guide["persistent_approval_valid"] is False
    assert revoked_guide["can_create_persistent_approval"] is False


def test_one_click_enable_creates_blanket_and_runs_without_manual_file(ws):
    now = _now()
    _ready_no_grant(ws, now)
    assert not active_grant.blanket_approval_present(ws)

    result = live_ops.enable_live_hunting(
        ws,
        acknowledge_authorized_scope=True,
        enable_dispatch=True,
        allow_active_testing=True,
        unpause_cron=True,
        create_persistent_approval=True,
        now=now,
    )
    assert result["ok"] is True
    assert result["enabled"] is True
    assert result["dispatch_enabled"] is True
    assert result["allow_active_testing_default"] is True
    assert result["cron_paused"] is False
    assert result["persistent_approval_created"] is True
    path = ws / "state" / "active-testing" / "BLANKET_APPROVAL.json"
    assert Path(result["persistent_approval_path"]) == path
    assert path.is_file()
    assert _mode(path) == 0o600
    loaded = active_grant.load_blanket_approval(workspace=ws, now=now)
    assert loaded["persistent"] is True
    assert loaded["max_requests_per_second"] == 0.2
    assert loaded["default_methods"] == ["GET", "HEAD"]

    cfg = load_workspace_config(ws, allow_example_fallback=False)
    pipe = cfg.pipeline["pipeline"]
    assert pipe["dispatch_enabled"] is True
    assert pipe["allow_active_testing_default"] is True
    assert pipe["cron_paused"] is False
    assert (ws / "state" / "scout_dispatch.enabled").is_file()
    assert result["preflight"]["ready"] is True

    audit = json.loads((ws / "state" / "autonomy" / "live_enable.json").read_text())
    assert audit["last_action"] == "enable"
    assert audit["actions"][-1]["persistent_approval"]["created"] is True

    # Revocation remains immediate and is not undone by --create on a later call.
    path.unlink()
    revoked = live_ops.live_preflight(ws, now=now)
    assert revoked.ready is False
    assert "preflight blocked" in live_ops.enable_live_hunting(
        ws,
        acknowledge_authorized_scope=True,
        allow_active_testing=True,
        create_persistent_approval=False,
        now=now,
    )["error"]
    assert not path.exists()


def test_one_click_enable_is_transactional_when_other_blockers_or_write_fails(ws, monkeypatch):
    now = _now()
    _write_config(ws)
    _write_scope(ws, now, active=True)
    # No proxy socket: preflight has non-grant blockers, so do not create approval.
    blocked = live_ops.enable_live_hunting(
        ws,
        acknowledge_authorized_scope=True,
        allow_active_testing=True,
        create_persistent_approval=True,
        now=now,
    )
    assert blocked["ok"] is False
    assert "preflight blocked" in blocked["error"]
    assert not active_grant.blanket_approval_present(ws)

    _write_proxy_socket(ws)
    original_backup = live_ops._write_config_backup

    def fail_backup(*_args, **_kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(live_ops, "_write_config_backup", fail_backup)
    failed = live_ops.enable_live_hunting(
        ws,
        acknowledge_authorized_scope=True,
        allow_active_testing=True,
        unpause_cron=True,
        create_persistent_approval=True,
        now=now,
    )
    monkeypatch.setattr(live_ops, "_write_config_backup", original_backup)
    assert failed["ok"] is False
    assert not active_grant.blanket_approval_present(ws)
    cfg = load_workspace_config(ws, allow_example_fallback=False)
    assert cfg.pipeline["pipeline"]["dispatch_enabled"] is False
    assert not (ws / "state" / "scout_dispatch.enabled").exists()


def test_one_click_enable_does_not_replace_invalid_per_program_grant(ws):
    now = _now()
    _ready_no_grant(ws, now)
    grant_dir = ws / "state" / "active-testing"
    grant_dir.mkdir(parents=True, exist_ok=True)
    existing = grant_dir / "hackerone__acme.json"
    existing.write_text(
        json.dumps(
            {
                "platform": "hackerone",
                "program_key": "hackerone:acme",
                "program": "acme",
                "owner_approved": False,
                "policy_evidence": "Testing is permitted by the owner.",
                "granted_at": (now - timedelta(hours=1)).isoformat(),
                "expires_at": (now + timedelta(hours=2)).isoformat(),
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
            }
        ),
        encoding="utf-8",
    )
    before = existing.read_bytes()
    result = live_ops.enable_live_hunting(
        ws,
        acknowledge_authorized_scope=True,
        allow_active_testing=True,
        create_persistent_approval=True,
        now=now,
    )
    assert result["ok"] is False
    assert "existing active-testing grant" in result["error"].lower()
    assert existing.read_bytes() == before
    assert not active_grant.blanket_approval_present(ws)
    cfg = load_workspace_config(ws, allow_example_fallback=False)
    assert cfg.pipeline["pipeline"]["dispatch_enabled"] is False


def test_one_click_enable_requires_acknowledgement_and_refuses_existing_revoked_blanket(ws):
    now = _now()
    _ready_no_grant(ws, now)

    refused = live_ops.enable_live_hunting(
        ws,
        allow_active_testing=True,
        create_persistent_approval=True,
        now=now,
    )
    assert refused["ok"] is False
    assert "acknowledge" in refused["error"].lower()
    assert not active_grant.blanket_approval_present(ws)

    path = _write_blanket(ws, revoked=True)
    before = path.read_bytes()
    blocked = live_ops.enable_live_hunting(
        ws,
        acknowledge_authorized_scope=True,
        allow_active_testing=True,
        create_persistent_approval=True,
        now=now,
    )
    assert blocked["ok"] is False
    assert path.read_bytes() == before


def test_cli_go_live_can_create_persistent_approval_in_one_command(
    ws, capsys: pytest.CaptureFixture[str]
):
    from bounty_hunter import cli

    now = _now()
    _ready_no_grant(ws, now)

    code = cli.main(
        [
            "go-live",
            "--workspace",
            str(ws),
            "--acknowledge-authorized-scope",
            "--active-testing",
            "--unpause-cron",
            "--create-persistent-approval",
            "--now",
            now.isoformat(),
            "--json",
        ]
    )
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["persistent_approval_created"] is True
    assert payload["cron_paused"] is False
    assert active_grant.blanket_approval_present(ws)
    assert payload["preflight"]["ready"] is True


def test_desktop_go_live_one_click_enable_creates_blanket(ws, tmp_path, monkeypatch):
    from standalone.native import autonomy_view

    root_dir = Path(__file__).resolve().parents[1]
    tk = pytest.importorskip("tkinter")
    monkeypatch.delenv("DBUS_SESSION_BUS_ADDRESS", raising=False)
    monkeypatch.syspath_prepend(str(root_dir / "standalone/native"))
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("CYBERSNIPE_REDUCED_MOTION", "1")
    import desktop

    now = _now()
    _ready_no_grant(ws, now)
    guide = desktop.Desktop._read_go_live(ws, active_testing=True)
    overview = autonomy_view.go_live_overview({"go_live": guide})
    assert overview["ready"] is False
    assert overview["can_create_persistent_approval"] is True
    assert overview["one_click_setup_available"] is True

    class Offline(desktop.Desktop):
        def _initialized(self):
            return True

        def _queue_snapshot(self, delay=50):
            pass

        def _schedule_refresh(self):
            pass

    try:
        root = tk.Tk()
    except tk.TclError as exc:
        pytest.skip(f"Tk unavailable: {exc}")
    errors = []
    root.report_callback_exception = lambda *args: errors.append(args)
    app = Offline(root, ws, mode="live")
    try:
        root.geometry("960x630")
        root.update()
        app.status = {
            "initialized": True,
            "controls": {
                "dispatch_enabled": False,
                "cron_paused": True,
                "allow_active_testing_default": False,
                "dispatch": "Off",
                "scheduled": "Paused",
                "testing": "Off",
            },
            "go_live": guide,
        }
        app._show_page("go-live")
        root.update()
        assert not errors
        assert app._go_live_can_enable() is False

        app._go_live_widgets["acknowledged"].set(True)
        app._go_live_option_changed("acknowledged")
        root.update()
        assert app._go_live_can_enable() is True
        assert "one-click" in app._go_live_hint(
            app._go_live_widgets["overview"], True
        ).lower()

        assert app._go_live_enable() is True
        root.update()
        assert not errors
        assert app._go_live_result["ok"] is True
        assert app._go_live_result["persistent_approval_created"] is True
        assert app._go_live_result["allow_active_testing_default"] is True
        assert app._go_live_result["cron_paused"] is False
        assert active_grant.blanket_approval_present(ws)
        cfg = load_workspace_config(ws, allow_example_fallback=False)
        assert cfg.pipeline["pipeline"]["dispatch_enabled"] is True
        assert (ws / "state" / "scout_dispatch.enabled").is_file()
        assert app._go_live_acknowledged is False
    finally:
        try:
            root.destroy()
        except Exception:
            pass


def test_one_click_setup_makes_no_network_calls(ws, monkeypatch: pytest.MonkeyPatch):
    import socket
    import urllib.request

    now = _now()
    _ready_no_grant(ws, now)

    def _forbid(*_args, **_kwargs):
        raise AssertionError("one-click setup must not perform network I/O")

    monkeypatch.setattr(socket, "socket", _forbid)
    monkeypatch.setattr(socket, "create_connection", _forbid)
    monkeypatch.setattr(urllib.request, "urlopen", _forbid)

    result = live_ops.enable_live_hunting(
        ws,
        acknowledge_authorized_scope=True,
        allow_active_testing=True,
        unpause_cron=True,
        create_persistent_approval=True,
        now=now,
    )
    assert result["ok"] is True
    assert result["persistent_approval_created"] is True
