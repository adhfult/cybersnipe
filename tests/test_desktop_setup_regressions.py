"""Regression tests for desktop Setup state, errors and dispatch saves."""

from importlib.util import find_spec
import json
import os
from pathlib import Path
import stat
import sys
from types import SimpleNamespace

import pytest

from standalone.native import workspace_ui


FAKE_KEY = "fake-routerplus-key"


def _desktop():
    from standalone.native import desktop
    return desktop


def _campaign():
    from bounty_hunter import campaign
    return campaign


def test_error_text_sanitizes_exceptions_and_file_errors(tmp_path):
    desktop = _desktop()
    assert desktop._error_text(FileNotFoundError("secret /private/path")) == (
        "The file or folder is no longer available. Check its location and try again."
    )
    text = desktop._error_text(RuntimeError(f"failed\nnext\x00 api_key={FAKE_KEY} sk-abcdefghij"))
    assert text.startswith("RuntimeError: ")
    assert "\n" not in text and "\x00" not in text
    assert FAKE_KEY not in text
    assert "sk-abcdefghij" not in text
    assert "<redacted>" in text
    assert desktop._error_text(ValueError(""), fallback="fallback message") == "fallback message"
    long = desktop._error_text(RuntimeError("x" * 500), limit=40)
    assert len(long) == 40 and long.endswith("…")
    assert desktop._error_text("plain failure") == "plain failure"
    assert desktop._error_text(None, fallback="missing") == "missing"

    # Desktop errors and dispatch errors share one sanitizer for credential shapes.
    secrets = (
        "ghp_" + "A" * 36,
        "github_pat_" + "B" * 28,
        "AKIA" + "C" * 16,
        "AIza" + "D" * 24,
        "eyJ" + "E" * 12 + "." + "F" * 12 + "." + "G" * 12,
        "auth_token=" + FAKE_KEY,
    )
    for secret in secrets:
        message = f"failed with {secret}"
        assert secret not in desktop._error_text(RuntimeError(message))
        assert secret not in workspace_ui.sanitize_error_text(message, fallback="")
    sample = f"failed api_key={FAKE_KEY} bearer abcdefghijkl"
    assert desktop._sanitize_error_text(sample) == workspace_ui.sanitize_error_text(sample, fallback="")


def test_campaign_worker_surfaces_sanitized_blocked_and_error_results(tmp_path, monkeypatch):
    desktop = _desktop()
    campaign = _campaign()
    app = desktop.Desktop.__new__(desktop.Desktop)
    app.workspace = str(tmp_path / "workspace")
    app._worker_error = None
    app._cycle_error = None

    monkeypatch.setattr(
        campaign,
        "run_campaign",
        lambda workspace, stop_event=None: {
            "ok": True,
            "status": "blocked",
            "error": f"blocked api_key={FAKE_KEY}\nsecond line",
        },
    )
    app._campaign_worker(object(), app.workspace)
    assert app._worker_error.startswith("Campaign stopped with an error: ")
    assert "blocked api_key=<redacted>" in app._worker_error
    assert FAKE_KEY not in app._worker_error
    assert "\n" not in app._worker_error
    assert "Check Setup diagnostics." not in app._worker_error
    assert app._worker_error.endswith("second line")

    app._worker_error = None
    monkeypatch.setattr(
        campaign,
        "run_campaign",
        lambda workspace, stop_event=None: {"ok": True, "status": "completed"},
    )
    app._campaign_worker(object(), app.workspace)
    assert app._worker_error is None

    monkeypatch.setattr(
        campaign,
        "run_cycle",
        lambda workspace: {
            "ok": False,
            "status": "error",
            "errors": [f"cycle failed with {FAKE_KEY}"],
        },
    )
    app._cycle_worker(app.workspace)
    assert app._cycle_error.startswith("Cycle stopped with an error: ")
    assert "cycle failed with <redacted>" in app._cycle_error
    assert FAKE_KEY not in app._cycle_error
    assert "Check Setup diagnostics." not in app._cycle_error
    assert app._cycle_error == "Cycle stopped with an error: cycle failed with <redacted>"


@pytest.mark.skipif(find_spec("tkinter") is None, reason="host has no Tk module")
def test_form_draft_saved_refreshes_baseline():
    import tkinter as tk
    from standalone.native.surface import FormDraft

    interp = tk.Tcl()
    draft = FormDraft()
    key = ("setup", "provider", "model")
    variable = tk.StringVar(interp, "old")
    draft.attach(key, variable, lambda: None)
    variable.set("new")
    assert draft.edits == {key: "new"}
    draft.saved("setup")
    assert draft.edits == {}
    variable.set("old")
    assert draft.edits == {key: "old"}
    variable.set("new")
    assert draft.edits == {}
    draft.detach()


def test_save_provider_settings_clears_explicit_role_fields_and_rejects_secrets(tmp_path):
    ws = tmp_path / "workspace"
    assert workspace_ui.initialize_workspace(ws)["ok"]
    workspace_ui.save_provider_settings(
        ws,
        {
            "deepseek": {
                "type": "openai_compat",
                "base_url": "https://api.deepseek.com/v1",
                "family": "deepseek",
                "api_key_env": "DEEPSEEK_API_KEY",
                "local": False,
            },
            "openrouter": {
                "type": "openai_compat",
                "base_url": "https://openrouter.ai/api/v1",
                "family": "openrouter",
                "api_key_env": "OPENROUTER_API_KEY",
                "local": False,
            },
        },
        {
            "planner": {"provider": "deepseek", "model": "deepseek-chat"},
            "scout": {"provider": "deepseek", "model": "deepseek-chat"},
            "custom_role": {"provider": "deepseek", "model": "deepseek-chat"},
            "second_opinion": {
                "provider": "deepseek",
                "model": "deepseek-reasoner",
                "candidates": [{"provider": "openrouter", "model": "qwen/qwen3-coder"}],
            },
        },
        {},
    )

    # Omitted keys stay unchanged.
    workspace_ui.save_provider_settings(ws, {}, {"planner": {"model": "deepseek-v2"}}, {})
    roles = workspace_ui.read_routing(ws)["roles"]
    assert roles["planner"]["provider"] == "deepseek"
    assert roles["planner"]["model"] == "deepseek-v2"
    assert roles["second_opinion"]["candidates"] == [
        {"provider": "deepseek", "model": "deepseek-reasoner"},
        {"provider": "openrouter", "model": "qwen/qwen3-coder"},
    ]

    # Explicit empty/null values clear stale assignments and avoid empty role entries.
    workspace_ui.save_provider_settings(
        ws,
        {},
        {
            "planner": {"provider": "", "model": None},
            "scout": {"provider": None, "model": ""},
            "custom_role": {"provider": "", "model": None},
            "second_opinion": {"provider": "", "model": None, "candidates": []},
        },
        {},
    )
    roles = workspace_ui.read_routing(ws)["roles"]
    assert "custom_role" not in roles
    for name in ("planner", "scout"):
        role = roles.get(name, {})
        assert "provider" not in role and "model" not in role and "candidates" not in role
    second = roles.get("second_opinion", {})
    assert "provider" not in second and "model" not in second and "candidates" not in second
    assert FAKE_KEY not in json.dumps(roles)

    # Clearing candidates for second_opinion never re-adds its direct provider.
    workspace_ui.save_provider_settings(
        ws,
        {},
        {"second_opinion": {"provider": "deepseek", "model": "deepseek-reasoner", "candidates": []}},
        {},
    )
    second = workspace_ui.read_routing(ws)["roles"]["second_opinion"]
    assert "candidates" not in second
    workspace_ui.save_provider_settings(
        ws,
        {},
        {"second_opinion": {"provider": None, "model": None}},
        {},
    )
    second = workspace_ui.read_routing(ws)["roles"].get("second_opinion", {})
    assert "provider" not in second and "model" not in second and "candidates" not in second

    with pytest.raises(ValueError):
        workspace_ui.save_provider_settings(ws, {"routerplus": {"api_key": FAKE_KEY}}, {}, {})
    with pytest.raises(ValueError):
        workspace_ui.save_provider_settings(
            ws, {}, {"planner": {"provider": "deepseek", "api_key": FAKE_KEY}}, {}
        )
    routing_text = (ws / "config/routing.yaml").read_text(encoding="utf-8")
    assert FAKE_KEY not in routing_text
    assert not (ws / ".env").exists()


def test_single_provider_with_fake_api_key_reaches_readiness(tmp_path, monkeypatch):
    monkeypatch.delenv("ROUTERPLUS_API_KEY", raising=False)
    ws = tmp_path / "workspace"
    assert workspace_ui.initialize_workspace(ws)["ok"]
    state = workspace_ui.save_provider_settings(
        ws,
        {
            "routerplus": {
                "type": "openai_compat",
                "base_url": "https://api.routerplus.com/v1",
                "family": "routerplus",
                "api_key_env": "ROUTERPLUS_API_KEY",
                "local": False,
            }
        },
        {"scout": {"provider": "routerplus", "model": "test-model"}},
        {"ROUTERPLUS_API_KEY": FAKE_KEY},
    )
    assert state["failures"] == 0, state["diagnostics"]
    assert state["warnings"] == 0, state["diagnostics"]
    assert state["missing_env"] == []
    provider = {item["name"]: item for item in state["providers"]}["routerplus"]
    assert provider["configured"] is True and provider["referenced"] is True
    status = workspace_ui.workspace_status(ws)
    assert status["ready"] is True
    from standalone.native import autonomy_view
    readiness = autonomy_view.readiness(status)
    assert readiness["ready"] is True
    assert readiness["blockers"] == []
    assert readiness["notes"] == []
    combined = " ".join(readiness["blockers"] + readiness["notes"]).casefold()
    assert "setup" not in combined and "diagnostic" not in combined
    assert FAKE_KEY not in json.dumps(state)
    assert FAKE_KEY not in json.dumps(status)
    routing_text = (ws / "config/routing.yaml").read_text(encoding="utf-8")
    assert FAKE_KEY not in routing_text
    env_path = ws / ".env"
    assert env_path.is_file() and stat.S_IMODE(os.stat(env_path).st_mode) == 0o600
    assert workspace_ui.read_env_keys(ws)["ROUTERPLUS_API_KEY"] == FAKE_KEY


def test_fallback_status_does_not_fabricate_configuration_failures(tmp_path, monkeypatch):
    from bounty_hunter.core import diagnostics
    from standalone.native import autonomy_view

    ws = tmp_path / "workspace"
    assert workspace_ui.initialize_workspace(ws)["ok"]

    def unavailable(root, include_controls=False):
        raise RuntimeError("diagnostics unavailable")

    monkeypatch.setattr(diagnostics, "status", unavailable)
    fallback = workspace_ui._fallback_status(ws)
    assert fallback["fallback"] is True
    assert fallback["status_unavailable"] is True
    assert fallback["ready"] is False
    assert fallback["config"]["failures"] == 0
    assert fallback["config"]["warnings"] == 0
    assert fallback.get("error")
    readiness = autonomy_view.readiness(fallback)
    assert readiness["ready"] is False
    assert not any("Fix 1 configuration failure" in line for line in readiness["blockers"])
    assert not any("setup diagnostics" in line.casefold() for line in readiness["blockers"] + readiness["notes"])


def test_readiness_fallback_without_blockers_does_not_blame_setup_diagnostics():
    from standalone.native import autonomy_view

    status = {
        "initialized": True,
        "ready": False,
        "fallback": True,
        "error": "campaign status unavailable",
        "config": {"failures": 0, "warnings": 0},
        "providers": [
            {
                "name": "deepseek",
                "local": False,
                "configured": True,
                "referenced": True,
                "api_key_env": "DEEPSEEK_API_KEY",
            }
        ],
        "roles": {"scout": {"provider": "deepseek", "model": "deepseek-chat"}},
        "missing_env": [],
    }
    result = autonomy_view.readiness(status)
    assert result["ready"] is False
    assert result["blockers"] == [
        "Live campaign status is unavailable: campaign status unavailable. Refresh the workspace status."
    ]
    assert not any("setup diagnostics" in line.casefold() for line in result["blockers"] + result["notes"])

    generic = {**status, "error": "", "fallback": False}
    result = autonomy_view.readiness(generic)
    assert result["ready"] is False
    assert result["blockers"] == [
        "Workspace status is not ready yet. Refresh status or open Health for details."
    ]

    warning_only = {
        **status,
        "ready": True,
        "fallback": False,
        "error": "",
        "config": {"failures": 0, "warnings": 2},
    }
    result = autonomy_view.readiness(warning_only)
    assert result["ready"] is True and result["blockers"] == []
    assert any("open Health for details" in note for note in result["notes"])
    assert not any("Setup diagnostics" in note for note in result["notes"])


def test_save_rules_delegates_dispatch_and_fails_closed(tmp_path, monkeypatch):
    campaign = _campaign()
    real_setter = campaign.set_dispatch
    ws = tmp_path / "workspace"
    assert workspace_ui.initialize_workspace(ws)["ok"]
    marker = ws / "state/scout_dispatch.enabled"

    before = workspace_ui.read_pipeline(ws)
    before_platforms = workspace_ui.read_platforms(ws)
    monkeypatch.setattr(
        campaign,
        "set_dispatch",
        lambda root, enabled: {
            "ok": False,
            "error": f"dispatch blocked: api_key={FAKE_KEY}\nsecond line",
            "dispatch_enabled": False,
        },
    )
    with pytest.raises(ValueError) as failed:
        workspace_ui.save_rules(
            ws,
            dispatch_enabled=True,
            max_leads_per_cycle=4,
            enabled_platforms=["hackerone"],
        )
    message = str(failed.value)
    assert message.startswith("dispatch update failed: ")
    assert FAKE_KEY not in message and "\n" not in message
    assert not marker.exists()
    assert workspace_ui.read_pipeline(ws) == before
    assert workspace_ui.read_platforms(ws) == before_platforms

    monkeypatch.setattr(campaign, "set_dispatch", None)
    with pytest.raises(ValueError, match="unavailable"):
        workspace_ui.save_rules(ws, dispatch_enabled=True)
    assert not marker.exists()

    def raising_setter(root, enabled):
        raise RuntimeError(f"helper exploded {FAKE_KEY}")

    monkeypatch.setattr(campaign, "set_dispatch", raising_setter)
    with pytest.raises(ValueError) as raised:
        workspace_ui.save_rules(ws, dispatch_enabled=True)
    assert FAKE_KEY not in str(raised.value)
    assert not marker.exists()

    calls = []

    def spy_setter(root, enabled):
        calls.append((root, enabled))
        return real_setter(root, enabled)

    monkeypatch.setattr(campaign, "set_dispatch", spy_setter)
    result = workspace_ui.save_rules(ws, dispatch_enabled=True, max_leads_per_cycle=5)
    assert result["ok"] is True and result["dispatch_enabled"] is True
    assert len(calls) == 1 and Path(calls[0][0]) == Path(ws) and calls[0][1] is True
    assert marker.exists()
    saved = workspace_ui.read_pipeline(ws)
    assert saved["pipeline"]["dispatch_enabled"] is True
    assert saved["discovery"]["max_leads_per_cycle"] == 5

    # Failure while disabling must not let the desktop write the marker itself.
    def refuse_setter(root, enabled):
        return {"ok": False, "error": "verification failed", "dispatch_enabled": True}

    monkeypatch.setattr(campaign, "set_dispatch", refuse_setter)
    with pytest.raises(ValueError, match="verification failed"):
        workspace_ui.save_rules(ws, dispatch_enabled=False, max_leads_per_cycle=9)
    assert marker.exists()
    saved = workspace_ui.read_pipeline(ws)
    assert saved["pipeline"]["dispatch_enabled"] is True
    assert saved["discovery"]["max_leads_per_cycle"] == 5


def test_read_regular_bytes_keeps_symlink_safety_and_windows_fallback(tmp_path, monkeypatch):
    target = tmp_path / "target.txt"
    target.write_bytes(b"safe")
    assert workspace_ui._read_regular_bytes(target) == b"safe"
    link = tmp_path / "link.txt"
    link.symlink_to(target)
    with pytest.raises(ValueError):
        workspace_ui._read_regular_bytes(link)

    regular = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_dev=0, st_ino=0, st_size=4)
    other_size = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_dev=0, st_ino=0, st_size=5)
    other_dev = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_dev=2, st_ino=0, st_size=4)
    real_dev = SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_dev=1, st_ino=0, st_size=4)
    with monkeypatch.context() as patch:
        patch.setattr(workspace_ui.os, "name", "nt")
        assert workspace_ui._same_open_file(regular, regular) is True
        assert workspace_ui._same_open_file(regular, other_size) is False
        assert workspace_ui._same_open_file(real_dev, other_dev) is False
