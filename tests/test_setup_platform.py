"""Desktop Setup page workspace initialization without the full CLI."""

import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import sys

import pytest

from standalone.native import workspace_ui

REPO_ROOT = Path(__file__).resolve().parents[1]
EXAMPLE_SECTIONS = ("pipeline", "routing", "platforms", "harnesses", "sandboxes")


def _block_cli(monkeypatch):
    # ``None`` makes ``from bounty_hunter.cli import main`` raise ImportError.
    monkeypatch.setitem(sys.modules, "bounty_hunter.cli", None)


def _expected_env_names():
    return {
        "DEEPSEEK_API_KEY",
        "OPENROUTER_API_KEY",
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
        "H1_API_TOKEN",
        "BUGCROWD_API_TOKEN",
        "INTIGRITI_PAT",
        "YESWEHACK_PAT",
        "BOUNTY_ALERT_WEBHOOK_URL",
        "BOUNTY_ALERT_WEBHOOK_TOKEN",
    }


def test_initialize_workspace_falls_back_when_cli_import_is_blocked(tmp_path, monkeypatch):
    _block_cli(monkeypatch)
    ws = tmp_path / "workspace"
    payload = workspace_ui.initialize_workspace(ws)
    assert payload["ok"] is True
    assert payload["workspace"] == str(ws)
    assert payload["dry_run"] is False
    assert payload["env_example"] == ".env.example"
    assert payload["safe_defaults"] == {
        "dispatch_enabled": False,
        "cron_paused": True,
        "allow_active_testing_default": False,
    }
    expected = [f"config/{name}.yaml" for name in EXAMPLE_SECTIONS] + [".env.example"]
    assert payload["created"] == expected
    assert payload["planned"] == expected
    assert payload["skipped"] == []
    assert (ws / "prompts").is_dir()
    assert not (ws / ".env").exists()
    assert not (ws / "state" / "scout_dispatch.enabled").exists()

    for name in EXAMPLE_SECTIONS:
        dest = ws / "config" / f"{name}.yaml"
        src = REPO_ROOT / "config" / f"{name}.example.yaml"
        assert dest.read_bytes() == src.read_bytes()
        if os.name == "posix":
            assert stat.S_IMODE(os.lstat(dest).st_mode) == 0o600
    if os.name == "posix":
        assert stat.S_IMODE(os.lstat(ws / "config").st_mode) == 0o700
        assert stat.S_IMODE(os.lstat(ws / "prompts").st_mode) == 0o700
        assert stat.S_IMODE(os.lstat(ws / ".env.example").st_mode) == 0o600

    env_text = (ws / ".env.example").read_text(encoding="utf-8")
    for name in _expected_env_names():
        assert f"{name}=\n" in env_text
    for line in env_text.splitlines():
        if line and not line.startswith("#"):
            key, sep, value = line.partition("=")
            assert sep == "=" and key and value == ""

    # A second run never overwrites local edits.
    routing = ws / "config" / "routing.yaml"
    marker = "# keep this existing configuration\n"
    original = routing.read_text(encoding="utf-8")
    routing.write_text(marker + original, encoding="utf-8")
    second = workspace_ui.initialize_workspace(ws)
    assert second["ok"] is True
    assert second["created"] == []
    assert second["planned"] == []
    assert len(second["skipped"]) == 6
    assert "config/routing.yaml" in second["skipped"]
    assert routing.read_text(encoding="utf-8") == marker + original


def test_fallback_refuses_symlinks_and_non_regular_destinations(tmp_path, monkeypatch):
    _block_cli(monkeypatch)
    ws = tmp_path / "workspace"
    ws.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (ws / "config").symlink_to(outside, target_is_directory=True)
    payload = workspace_ui.initialize_workspace(ws)
    assert payload["ok"] is False
    assert payload["error"]
    assert list(outside.iterdir()) == []
    assert not (ws / "prompts").exists()
    assert not (ws / ".env.example").exists()

    (ws / "config").unlink()
    (ws / "config").mkdir()
    target = tmp_path / "outside.yaml"
    target.write_text("untouched", encoding="utf-8")
    (ws / "config" / "routing.yaml").symlink_to(target)
    payload = workspace_ui.initialize_workspace(ws)
    assert payload["ok"] is False
    assert payload["error"]
    assert target.read_text(encoding="utf-8") == "untouched"
    assert not (ws / "config" / "pipeline.yaml").exists()
    assert not (ws / ".env.example").exists()
    assert not (ws / "prompts").exists()

    link = tmp_path / "linked-workspace"
    link.symlink_to(ws, target_is_directory=True)
    refused = workspace_ui.initialize_workspace(link)
    assert refused["ok"] is False
    assert refused["error"]


def test_fallback_env_names_without_yaml_module(tmp_path, monkeypatch):
    _block_cli(monkeypatch)
    monkeypatch.setattr(workspace_ui, "_yaml", lambda: (_ for _ in ()).throw(ImportError("yaml")))
    ws = tmp_path / "workspace"
    payload = workspace_ui.initialize_workspace(ws)
    assert payload["ok"] is True
    env_text = (ws / ".env.example").read_text(encoding="utf-8")
    for name in _expected_env_names():
        assert f"{name}=\n" in env_text


def test_fallback_works_from_copied_packaged_layout(tmp_path, monkeypatch):
    app = tmp_path / "app"
    (app / "config").mkdir(parents=True)
    (app / "src" / "bounty_hunter").mkdir(parents=True)
    shutil.copy2(REPO_ROOT / "pyproject.toml", app / "pyproject.toml")
    (app / "src" / "bounty_hunter" / "__init__.py").write_text("", encoding="utf-8")
    for name in EXAMPLE_SECTIONS:
        src = REPO_ROOT / "config" / f"{name}.example.yaml"
        data = src.read_bytes()
        if name == "routing":
            data += b"# packaged layout copy\n"
        (app / "config" / f"{name}.example.yaml").write_bytes(data)
    shutil.copy2(REPO_ROOT / "standalone" / "native" / "workspace_ui.py", app / "workspace_ui.py")

    spec = importlib.util.spec_from_file_location("packaged_workspace_ui", app / "workspace_ui.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    monkeypatch.setitem(sys.modules, "bounty_hunter.cli", None)

    ws = tmp_path / "workspace"
    payload = module.initialize_workspace(ws)
    assert payload["ok"] is True
    assert len(payload["created"]) == 6
    routing = ws / "config" / "routing.yaml"
    assert routing.read_bytes().endswith(b"# packaged layout copy\n")
    for name in EXAMPLE_SECTIONS:
        assert (ws / "config" / f"{name}.yaml").is_file()
    assert (ws / ".env.example").is_file()
    assert (ws / "prompts").is_dir()


def test_windows_mode_preference_checks_are_gated_to_posix(tmp_path, monkeypatch):
    class WindowsLikeOS:
        def __init__(self, real):
            self._real = real

        @property
        def name(self):
            return "nt"

        def __getattr__(self, attr):
            return getattr(self._real, attr)

    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    ws = tmp_path / "chosen"
    ws.mkdir()
    pref_dir = home / ".cybersnipe"
    pref = pref_dir / "workspace.json"
    pref_dir.mkdir(mode=0o755)
    os.chmod(pref_dir, 0o755)
    pref.write_text(json.dumps({"workspace": str(ws)}), encoding="utf-8")
    os.chmod(pref, 0o644)
    hardlink = tmp_path / "workspace-link.json"
    os.link(pref, hardlink)

    # POSIX remains strict about permissive modes and extra hard links.
    assert workspace_ui.load_workspace_preference() is None
    monkeypatch.setattr(workspace_ui, "os", WindowsLikeOS(os))
    assert workspace_ui.load_workspace_preference() == ws.resolve()

    # On Windows a chmod failure must not reject an otherwise valid private store.
    real_chmod = os.chmod

    def failing_chmod(*args, **kwargs):
        raise OSError("mode bits unsupported")

    monkeypatch.setattr(workspace_ui.os, "chmod", failing_chmod)
    saved = workspace_ui.save_workspace_preference(ws)
    assert saved == ws.resolve()
    assert workspace_ui.load_workspace_preference() == ws.resolve()
    monkeypatch.setattr(workspace_ui.os, "chmod", real_chmod)
    monkeypatch.undo()
    assert workspace_ui.load_workspace_preference() is None


def test_posix_strict_mode_still_rejects_permissive_preference(tmp_path, monkeypatch):
    if os.name != "posix":
        pytest.skip("POSIX-only mode guarantee")
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    ws = tmp_path / "chosen"
    ws.mkdir()
    workspace_ui.save_workspace_preference(ws)
    pref = home / ".cybersnipe" / "workspace.json"
    os.chmod(pref, 0o644)
    assert workspace_ui.load_workspace_preference() is None
    os.chmod(pref, 0o600)
    assert workspace_ui.load_workspace_preference() == ws.resolve()
