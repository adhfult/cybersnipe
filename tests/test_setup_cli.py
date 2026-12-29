"""Tests for the fail-closed workspace setup command."""

import json
import os
import stat
from pathlib import Path

from bounty_hunter import cli
from bounty_hunter.core.config import load_workspace_config

REPO_ROOT = Path(__file__).resolve().parents[1]
EXAMPLE_SECTIONS = ("pipeline", "routing", "platforms", "harnesses", "sandboxes")


def _run_setup(capsys, *argv):
    rc = cli.main(["setup", *argv])
    captured = capsys.readouterr()
    return rc, captured.out, captured.err


def test_setup_creates_examples_and_env_template(tmp_path, capsys):
    ws = tmp_path / "workspace"
    rc, out, err = _run_setup(capsys, "--workspace", str(ws), "--json")
    assert rc == 0, err
    payload = json.loads(out)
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
    assert not (ws / "state" / "scout_dispatch.enabled").exists()

    for name in EXAMPLE_SECTIONS:
        dest = ws / "config" / f"{name}.yaml"
        src = REPO_ROOT / "config" / f"{name}.example.yaml"
        assert dest.read_bytes() == src.read_bytes()
        assert stat.S_IMODE(os.lstat(dest).st_mode) == 0o600
    assert stat.S_IMODE(os.lstat(ws / "config").st_mode) == 0o700
    assert stat.S_IMODE(os.lstat(ws / "prompts").st_mode) == 0o700

    env_text = (ws / ".env.example").read_text(encoding="utf-8")
    assert stat.S_IMODE(os.lstat(ws / ".env.example").st_mode) == 0o600
    for name in (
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
    ):
        assert f"{name}=\n" in env_text
    var_lines = [
        line for line in env_text.splitlines() if line and not line.startswith("#")
    ]
    assert var_lines
    for line in var_lines:
        key, sep, value = line.partition("=")
        assert sep == "=" and key and value == ""
    assert not (ws / ".env").exists()

    cfg = load_workspace_config(ws, allow_example_fallback=False)
    assert cfg.pipeline["pipeline"]["dispatch_enabled"] is False
    assert cfg.pipeline["pipeline"]["cron_paused"] is True
    assert cfg.pipeline["pipeline"]["allow_active_testing_default"] is False


def test_setup_second_run_skips_and_preserves_edits(tmp_path, capsys):
    ws = tmp_path / "workspace"
    rc, _out, _err = _run_setup(capsys, "--workspace", str(ws), "--json")
    assert rc == 0

    routing = ws / "config" / "routing.yaml"
    edited = routing.read_text(encoding="utf-8") + "\n# local edit\n"
    routing.write_text(edited, encoding="utf-8")

    rc, out, err = _run_setup(capsys, "--workspace", str(ws), "--json")
    assert rc == 0, err
    payload = json.loads(out)
    assert payload["ok"] is True
    assert payload["created"] == []
    assert payload["planned"] == []
    assert "config/routing.yaml" in payload["skipped"]
    assert len(payload["skipped"]) == 6
    assert routing.read_text(encoding="utf-8") == edited


def test_setup_dry_run_creates_nothing(tmp_path, capsys):
    ws = tmp_path / "workspace"
    rc, out, err = _run_setup(capsys, "--workspace", str(ws), "--dry-run", "--json")
    assert rc == 0, err
    payload = json.loads(out)
    assert payload["ok"] is True
    assert payload["dry_run"] is True
    assert payload["created"] == []
    assert payload["skipped"] == []
    expected = [f"config/{name}.yaml" for name in EXAMPLE_SECTIONS] + [".env.example"]
    assert payload["planned"] == expected
    assert not ws.exists()


def test_setup_refuses_symlink_config_dir(tmp_path, capsys):
    ws = tmp_path / "workspace"
    ws.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    os.symlink(outside, ws / "config")

    rc, out, err = _run_setup(capsys, "--workspace", str(ws), "--json")
    assert rc == 1
    payload = json.loads(out)
    assert payload["ok"] is False
    assert payload["error"]
    assert list(outside.iterdir()) == []
    assert not (ws / "prompts").exists()
    assert not (ws / ".env.example").exists()


def test_setup_refuses_symlink_destination_file(tmp_path, capsys):
    ws = tmp_path / "workspace"
    (ws / "config").mkdir(parents=True)
    outside = tmp_path / "outside.yaml"
    outside.write_text("untouched", encoding="utf-8")
    os.symlink(outside, ws / "config" / "routing.yaml")

    rc, out, err = _run_setup(capsys, "--workspace", str(ws), "--json")
    assert rc == 1
    payload = json.loads(out)
    assert payload["ok"] is False
    assert payload["error"]
    assert outside.read_text(encoding="utf-8") == "untouched"
    assert not (ws / "config" / "pipeline.yaml").exists()
    assert not (ws / ".env.example").exists()
    assert not (ws / "prompts").exists()


def test_setup_human_output_mentions_next_steps_and_safe_defaults(tmp_path, capsys):
    ws = tmp_path / "workspace"
    rc, out, err = _run_setup(capsys, "--workspace", str(ws))
    assert rc == 0, err
    assert str(ws) in out
    assert "Created:" in out
    assert "config/routing.yaml" in out
    assert "existing files left unchanged" in out.lower()
    assert "Next steps:" in out
    assert "routing.yaml" in out
    assert "harnesses.yaml" in out
    assert "sandboxes.yaml" in out
    assert "doctor" in out
    assert "prompt show" in out
    assert "dispatch_enabled=false" in out
    assert "cron_paused=true" in out
    assert "allow_active_testing_default=false" in out
    assert "Public report submission is never autonomous" in out
    assert "Maintenance page" in out
    assert "Lightpanda" in out
