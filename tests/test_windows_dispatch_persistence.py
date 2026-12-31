"""Regression tests for desktop dispatch gate persistence across save/redraw/reopen.

These tests focus on the desktop Setup/rule-save path
``workspace_ui.save_rules(dispatch_enabled=...)`` and its delegated
``campaign.set_dispatch`` helper, including Windows-like filesystem behavior
and a fresh subprocess without ``socketserver.ThreadingUnixStreamServer``.
"""

from __future__ import annotations

from importlib.util import find_spec
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest

from bounty_hunter import campaign
from bounty_hunter.core import diagnostics
from bounty_hunter.core.settings import load_workspace_config
from standalone.native import workspace_ui


REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src"


class _PathProxy:
    def __init__(self, real_path, *, samestat_false: bool) -> None:
        self._real = real_path
        self._samestat_false = samestat_false

    def samestat(self, left, right):
        if self._samestat_false:
            return False
        return self._real.samestat(left, right)

    def __getattr__(self, name):
        return getattr(self._real, name)


class _OsProxy:
    """Delegate to the real os module while exposing Windows-like behavior."""

    def __init__(
        self,
        *,
        name: str = "nt",
        fchmod: str = "missing",
        chmod_raises: bool = True,
        lstat_nlink_zero: bool = True,
        samestat_false: bool = True,
    ) -> None:
        self._real = os
        self.name = name
        self._fchmod_mode = fchmod
        self._chmod_raises = chmod_raises
        self._lstat_nlink_zero = lstat_nlink_zero
        self._path = _PathProxy(os.path, samestat_false=samestat_false)

    @property
    def path(self):
        return self._path

    def __getattr__(self, attr: str):
        if attr == "fchmod":
            if self._fchmod_mode == "missing":
                raise AttributeError("fchmod")
            if self._fchmod_mode == "raises":
                def _fchmod_raises(*_args, **_kwargs):
                    raise OSError("fchmod unsupported")
                return _fchmod_raises
        if attr == "chmod" and self._chmod_raises:
            def _chmod_raises(*_args, **_kwargs):
                raise OSError("chmod unsupported")
            return _chmod_raises
        if attr == "lstat" and self._lstat_nlink_zero:
            real_lstat = self._real.lstat

            def _lstat(path):
                info = real_lstat(path)
                return os.stat_result(
                    (
                        info.st_mode,
                        info.st_ino,
                        info.st_dev,
                        0,
                        info.st_uid,
                        info.st_gid,
                        info.st_size,
                        info.st_atime,
                        info.st_mtime,
                        info.st_ctime,
                    )
                )

            return _lstat
        return getattr(self._real, attr)


def _setup_workspace(tmp_path: Path) -> Path:
    ws = tmp_path / "workspace"
    result = workspace_ui.initialize_workspace(ws)
    assert result.get("ok") is True, result
    return ws


def _policy(ws: Path) -> dict:
    cfg = load_workspace_config(ws, allow_example_fallback=False)
    return diagnostics.dispatch_policy(cfg)


def _assert_enabled(ws: Path) -> None:
    pipeline = workspace_ui.read_pipeline(ws)
    assert pipeline["pipeline"]["dispatch_enabled"] is True
    marker = ws / "state" / "scout_dispatch.enabled"
    assert marker.is_file()
    assert marker.read_text(encoding="utf-8") == "enabled\n"
    assert _policy(ws) == {"marker": "Enabled", "effective": "Enabled"}
    status = campaign.campaign_status(ws)
    assert status["dispatch_gate"] == "Enabled"
    assert status["dispatch_marker"] == "Enabled"
    assert status["controls"]["dispatch_enabled"] is True
    assert status["controls"]["dispatch"] == "Enabled"


def _assert_disabled(ws: Path) -> None:
    pipeline = workspace_ui.read_pipeline(ws)
    assert pipeline["pipeline"]["dispatch_enabled"] is False
    marker = ws / "state" / "scout_dispatch.enabled"
    assert not marker.exists()
    assert _policy(ws) == {"marker": "Absent", "effective": "Disabled"}
    status = campaign.campaign_status(ws)
    assert status["dispatch_gate"] == "Disabled"
    assert status["dispatch_marker"] == "Absent"
    assert status["controls"]["dispatch_enabled"] is False
    assert status["controls"]["dispatch"] == "Disabled"


def test_save_rules_dispatch_enable_disable_persists_with_other_edits(tmp_path: Path) -> None:
    ws = _setup_workspace(tmp_path)

    enabled = workspace_ui.save_rules(
        ws,
        dispatch_enabled=True,
        allow_active_testing_default=True,
        cron_paused=False,
        max_scope_age_hours=12,
        max_concurrent_workers=3,
        discovery_lanes={"scope_recon": False, "js_mining": True},
        max_leads_per_cycle=7,
        enabled_platforms=["hackerone", "bugcrowd"],
    )
    assert enabled["ok"] is True
    assert enabled["dispatch_enabled"] is True
    _assert_enabled(ws)

    pipeline = workspace_ui.read_pipeline(ws)
    assert pipeline["pipeline"]["allow_active_testing_default"] is True
    assert pipeline["pipeline"]["cron_paused"] is False
    assert pipeline["pipeline"]["max_scope_age_hours"] == 12
    assert pipeline["concurrency"]["max_concurrent_workers"] == 3
    assert pipeline["discovery"]["max_leads_per_cycle"] == 7
    assert pipeline["discovery"]["lanes"]["scope_recon"] is False
    assert pipeline["discovery"]["lanes"]["js_mining"] is True
    platforms = workspace_ui.read_platforms(ws)["platforms"]
    assert platforms["hackerone"]["enabled"] is True
    assert platforms["bugcrowd"]["enabled"] is True
    assert platforms["intigriti"]["enabled"] is False

    disabled = workspace_ui.save_rules(
        ws,
        dispatch_enabled=False,
        allow_active_testing_default=False,
        cron_paused=True,
        max_scope_age_hours=24,
        max_concurrent_workers=4,
        discovery_lanes={"scope_recon": True, "js_mining": False},
        max_leads_per_cycle=2,
        enabled_platforms=["hackerone"],
    )
    assert disabled["ok"] is True
    assert disabled["dispatch_enabled"] is False
    _assert_disabled(ws)

    pipeline = workspace_ui.read_pipeline(ws)
    assert pipeline["pipeline"]["allow_active_testing_default"] is False
    assert pipeline["pipeline"]["cron_paused"] is True
    assert pipeline["pipeline"]["max_scope_age_hours"] == 24
    assert pipeline["concurrency"]["max_concurrent_workers"] == 4
    assert pipeline["discovery"]["max_leads_per_cycle"] == 2
    assert pipeline["discovery"]["lanes"]["scope_recon"] is True
    assert pipeline["discovery"]["lanes"]["js_mining"] is False
    platforms = workspace_ui.read_platforms(ws)["platforms"]
    assert platforms["hackerone"]["enabled"] is True
    assert platforms["bugcrowd"]["enabled"] is False
    status = campaign.campaign_status(ws)
    assert status["controls"]["scheduled"] == "Paused"
    assert status["controls"]["testing"] == "Disabled"


def test_save_rules_rolls_back_rules_platforms_and_marker_together(tmp_path: Path, monkeypatch) -> None:
    ws = _setup_workspace(tmp_path)
    pipeline_path = ws / "config" / "pipeline.yaml"
    platforms_path = ws / "config" / "platforms.yaml"
    marker = ws / "state" / "scout_dispatch.enabled"
    original_pipeline = pipeline_path.read_bytes()
    original_platforms = platforms_path.read_bytes()
    real_setter = campaign.set_dispatch

    def partial_then_fail(root, enabled):
        # Simulate set_dispatch writing the config and marker, then failing its
        # final verification. save_rules must restore every edited file.
        written = real_setter(root, enabled)
        assert written.get("ok") is True, written
        return {"ok": False, "error": "verification failed", "dispatch_enabled": enabled}

    monkeypatch.setattr(campaign, "set_dispatch", partial_then_fail)
    with pytest.raises(ValueError, match="verification failed"):
        workspace_ui.save_rules(
            ws,
            dispatch_enabled=True,
            max_leads_per_cycle=9,
            max_scope_age_hours=4,
            discovery_lanes={"scope_recon": False},
            enabled_platforms=["hackerone"],
        )
    assert pipeline_path.read_bytes() == original_pipeline
    assert platforms_path.read_bytes() == original_platforms
    assert not marker.exists()
    assert workspace_ui.read_pipeline(ws)["discovery"]["max_leads_per_cycle"] == 5
    assert workspace_ui.read_pipeline(ws)["pipeline"]["max_scope_age_hours"] == 24
    assert _policy(ws) == {"marker": "Absent", "effective": "Disabled"}

    # Establish an enabled state, then fail while disabling with a partial write.
    monkeypatch.undo()
    assert workspace_ui.save_rules(ws, dispatch_enabled=True, max_leads_per_cycle=5)["ok"] is True
    original_pipeline = pipeline_path.read_bytes()
    original_platforms = platforms_path.read_bytes()
    original_marker = marker.read_bytes()

    def partial_disable_then_fail(root, enabled):
        written = real_setter(root, enabled)
        assert written.get("ok") is True, written
        return {"ok": False, "error": "verification failed", "dispatch_enabled": enabled}

    monkeypatch.setattr(campaign, "set_dispatch", partial_disable_then_fail)
    with pytest.raises(ValueError, match="verification failed"):
        workspace_ui.save_rules(
            ws,
            dispatch_enabled=False,
            max_leads_per_cycle=11,
            enabled_platforms=["hackerone"],
        )
    assert pipeline_path.read_bytes() == original_pipeline
    assert platforms_path.read_bytes() == original_platforms
    assert marker.read_bytes() == original_marker
    _assert_enabled(ws)
    assert workspace_ui.read_pipeline(ws)["discovery"]["max_leads_per_cycle"] == 5


def test_save_rules_dispatch_persists_on_windows_like_os(tmp_path: Path, monkeypatch) -> None:
    ws = _setup_workspace(tmp_path)
    proxy = _OsProxy(fchmod="missing", chmod_raises=True, lstat_nlink_zero=True, samestat_false=True)
    monkeypatch.setattr(workspace_ui, "os", proxy)
    monkeypatch.setattr(campaign, "os", proxy)
    monkeypatch.setattr(diagnostics, "os", proxy)

    enabled = workspace_ui.save_rules(
        ws,
        dispatch_enabled=True,
        max_leads_per_cycle=6,
        cron_paused=False,
        enabled_platforms=["hackerone"],
    )
    assert enabled["ok"] is True and enabled["dispatch_enabled"] is True
    _assert_enabled(ws)
    assert workspace_ui.read_pipeline(ws)["discovery"]["max_leads_per_cycle"] == 6
    assert workspace_ui.read_platforms(ws)["platforms"]["hackerone"]["enabled"] is True

    disabled = workspace_ui.save_rules(ws, dispatch_enabled=False, max_leads_per_cycle=1)
    assert disabled["ok"] is True and disabled["dispatch_enabled"] is False
    _assert_disabled(ws)
    assert workspace_ui.read_pipeline(ws)["discovery"]["max_leads_per_cycle"] == 1


@pytest.mark.skipif(find_spec("tkinter") is None, reason="host has no Tk module")
def test_desktop_save_rules_clears_draft_and_refreshes_dispatch_visibility(tmp_path: Path, monkeypatch) -> None:
    import tkinter as tk
    from standalone.native import desktop as desktop_mod
    from standalone.native.surface import FormDraft

    ws = _setup_workspace(tmp_path)
    interp = tk.Tcl()
    draft = FormDraft()
    rule_vars = {
        "dispatch": tk.BooleanVar(interp, False),
        "active_testing": tk.BooleanVar(interp, False),
        "cron_paused": tk.BooleanVar(interp, True),
        "scope": tk.StringVar(interp, "24"),
        "workers": tk.StringVar(interp, "4"),
        "leads": tk.StringVar(interp, "5"),
    }
    lane_vars = {
        "scope_recon": tk.BooleanVar(interp, True),
        "js_mining": tk.BooleanVar(interp, False),
    }
    platform_vars = {
        "hackerone": tk.BooleanVar(interp, True),
        "bugcrowd": tk.BooleanVar(interp, True),
    }
    for field, var in rule_vars.items():
        draft.attach(("rules", "fields", field), var, lambda: None)
    for lane, var in lane_vars.items():
        draft.attach(("rules", "lanes", lane), var, lambda: None)
    for platform, var in platform_vars.items():
        draft.attach(("rules", "platforms", platform), var, lambda: None)

    rule_vars["dispatch"].set(True)
    rule_vars["cron_paused"].set(False)
    rule_vars["scope"].set("12")
    rule_vars["workers"].set("3")
    rule_vars["leads"].set("7")
    lane_vars["js_mining"].set(True)
    platform_vars["hackerone"].set(False)
    assert draft.edits

    events = []
    app = desktop_mod.Desktop.__new__(desktop_mod.Desktop)
    app.workspace = ws
    app.root = object()
    app.note = None
    app._note_text = ""
    app._draft = draft
    app._setup_rule_widgets = rule_vars
    app._setup_lane_vars = lane_vars
    app._setup_platform_vars = platform_vars

    def fetch_status():
        events.append("fetch")
        app.status = workspace_ui.workspace_status(ws)

    def draw():
        events.append("draw")

    app._fetch_status = fetch_status
    app.draw = draw
    prompts = []
    errors = []
    fake_messagebox = SimpleNamespace(
        askyesno=lambda *args, **kwargs: prompts.append(args) or True,
        showerror=lambda *args, **kwargs: errors.append(args),
        showinfo=lambda *args, **kwargs: None,
    )
    monkeypatch.setattr(desktop_mod, "messagebox", fake_messagebox)

    app._save_rules()
    assert errors == []
    assert len(prompts) == 1
    assert events == ["fetch", "draw"]
    assert draft.edits == {}
    _assert_enabled(ws)
    pipeline = workspace_ui.read_pipeline(ws)
    assert pipeline["pipeline"]["cron_paused"] is False
    assert pipeline["pipeline"]["max_scope_age_hours"] == 12
    assert pipeline["concurrency"]["max_concurrent_workers"] == 3
    assert pipeline["discovery"]["max_leads_per_cycle"] == 7
    assert pipeline["discovery"]["lanes"]["js_mining"] is True
    platforms = workspace_ui.read_platforms(ws)["platforms"]
    assert platforms["hackerone"]["enabled"] is False
    assert platforms["bugcrowd"]["enabled"] is True
    # The refreshed status used by redraw/reopen reflects the saved gate.
    assert app.status["controls"]["dispatch_enabled"] is True
    assert app.status["controls"]["dispatch"] == "Enabled"
    assert app.status["dispatch_gate"] == "Enabled"

    # Toggle dispatch off through the same desktop save path.
    rule_vars["dispatch"].set(False)
    assert draft.edits
    app._save_rules()
    assert errors == []
    assert len(prompts) == 1  # Disabling does not prompt for confirmation.
    assert events == ["fetch", "draw", "fetch", "draw"]
    assert draft.edits == {}
    _assert_disabled(ws)
    assert app.status["controls"]["dispatch_enabled"] is False
    assert app.status["controls"]["dispatch"] == "Disabled"
    assert app.status["dispatch_gate"] == "Disabled"

    # A failed save surfaces an error and keeps the unsaved draft/toggle state.
    rule_vars["dispatch"].set(True)
    assert draft.edits
    desktop_ui = sys.modules.get("workspace_ui") or __import__("workspace_ui")

    def fail_save(*_args, **_kwargs):
        raise ValueError("dispatch verification failed")

    monkeypatch.setattr(desktop_ui, "save_rules", fail_save)
    app._save_rules()
    assert len(errors) == 1
    assert events == ["fetch", "draw", "fetch", "draw"]
    assert draft.edits
    _assert_disabled(ws)


def test_subprocess_save_rules_dispatch_without_unix_stream_server(tmp_path: Path) -> None:
    ws = tmp_path / "workspace"
    script = f"""
import socketserver
if hasattr(socketserver, "ThreadingUnixStreamServer"):
    delattr(socketserver, "ThreadingUnixStreamServer")

from pathlib import Path
from standalone.native import workspace_ui

ws = Path({str(ws)!r})
initialized = workspace_ui.initialize_workspace(ws)
assert initialized.get("ok") is True, initialized
marker = ws / "state" / "scout_dispatch.enabled"

saved = workspace_ui.save_rules(
    ws,
    dispatch_enabled=True,
    max_leads_per_cycle=6,
    cron_paused=False,
    enabled_platforms=["hackerone"],
)
assert saved.get("ok") is True and saved.get("dispatch_enabled") is True, saved
from bounty_hunter import campaign
from bounty_hunter.core import diagnostics
from bounty_hunter.core.settings import load_workspace_config

pipeline = workspace_ui.read_pipeline(ws)
assert pipeline["pipeline"]["dispatch_enabled"] is True, pipeline
assert pipeline["discovery"]["max_leads_per_cycle"] == 6, pipeline
assert marker.is_file() and marker.read_text(encoding="utf-8") == "enabled\\n"
cfg = load_workspace_config(ws, allow_example_fallback=False)
policy = diagnostics.dispatch_policy(cfg)
assert policy == {{"marker": "Enabled", "effective": "Enabled"}}, policy
status = campaign.campaign_status(ws)
assert status["dispatch_gate"] == "Enabled", status.get("dispatch_gate")
assert status["controls"]["dispatch_enabled"] is True, status.get("controls")
assert status["controls"]["dispatch"] == "Enabled", status.get("controls")

saved = workspace_ui.save_rules(ws, dispatch_enabled=False, max_leads_per_cycle=2)
assert saved.get("ok") is True and saved.get("dispatch_enabled") is False, saved
pipeline = workspace_ui.read_pipeline(ws)
assert pipeline["pipeline"]["dispatch_enabled"] is False, pipeline
assert pipeline["discovery"]["max_leads_per_cycle"] == 2, pipeline
assert not marker.exists()
cfg = load_workspace_config(ws, allow_example_fallback=False)
policy = diagnostics.dispatch_policy(cfg)
assert policy == {{"marker": "Absent", "effective": "Disabled"}}, policy
status = campaign.campaign_status(ws)
assert status["dispatch_gate"] == "Disabled", status.get("dispatch_gate")
assert status["controls"]["dispatch_enabled"] is False, status.get("controls")
print("OK")
"""
    env = os.environ.copy()
    pythonpath = env.get("PYTHONPATH", "")
    existing = [part for part in pythonpath.split(os.pathsep) if part]
    prefix = [str(SRC_ROOT), str(REPO_ROOT)]
    env["PYTHONPATH"] = os.pathsep.join(prefix + [p for p in existing if p not in prefix])
    result = subprocess.run(
        [sys.executable, "-c", script],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "OK"
    _assert_disabled(ws)
