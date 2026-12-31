"""Tests for the fail-closed workspace setup command."""

import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

from bounty_hunter import cli
from bounty_hunter.core import settings
from bounty_hunter.core.config import load_workspace_config

REPO_ROOT = Path(__file__).resolve().parents[1]
EXAMPLE_SECTIONS = ("pipeline", "routing", "platforms", "harnesses", "sandboxes")
PROMPT_FILES = [
    "config/prompts/families/deepseek.md",
    "config/prompts/families/llama_cpp.md",
    "config/prompts/jobs/day0_sniper.md",
    "config/prompts/jobs/fix_bypass_miner.md",
    "config/prompts/jobs/scout_hourly.md",
]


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

    expected = [f"config/{name}.yaml" for name in EXAMPLE_SECTIONS] + [".env.example"] + PROMPT_FILES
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
    for rel in PROMPT_FILES:
        dest = ws / rel
        src = REPO_ROOT / rel
        assert dest.read_bytes() == src.read_bytes()
        assert stat.S_IMODE(os.lstat(dest).st_mode) == 0o600
    assert stat.S_IMODE(os.lstat(ws / "config").st_mode) == 0o700
    assert stat.S_IMODE(os.lstat(ws / "config" / "prompts").st_mode) == 0o700
    assert stat.S_IMODE(os.lstat(ws / "config" / "prompts" / "families").st_mode) == 0o700
    assert stat.S_IMODE(os.lstat(ws / "config" / "prompts" / "jobs").st_mode) == 0o700
    assert stat.S_IMODE(os.lstat(ws / "prompts").st_mode) == 0o700

    env_text = (ws / ".env.example").read_text(encoding="utf-8")
    assert stat.S_IMODE(os.lstat(ws / ".env.example").st_mode) == 0o600
    for name in (
        "DEEPSEEK_API_KEY",
        "OPENROUTER_API_KEY",
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
        "OPENAI_API_KEY",
        "OPENCODE_API_KEY",
        "ROUTERPLUS_API_KEY",
        "OPENAI_COMPAT_API_KEY",
    ):
        assert f"{name}=" not in env_text
    for name in (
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
    assert cfg.routing["providers"] == {}
    assert all(
        {"provider", "model", "candidates"}.isdisjoint(role)
        for role in cfg.routing["roles"].values()
    )

    # A clean setup needs no provider credentials and emits no config warnings.
    from bounty_hunter.core.config import validate_configs

    diags = validate_configs(ws, env={})
    assert [d for d in diags if d.level in ("fail", "warn")] == []
    assert not any("DEEPSEEK_API_KEY" in d.message or "OPENROUTER_API_KEY" in d.message
                   for d in diags)


def test_setup_second_run_skips_and_preserves_edits(tmp_path, capsys):
    ws = tmp_path / "workspace"
    rc, _out, _err = _run_setup(capsys, "--workspace", str(ws), "--json")
    assert rc == 0

    routing = ws / "config" / "routing.yaml"
    edited = routing.read_text(encoding="utf-8") + "\n# local edit\n"
    routing.write_text(edited, encoding="utf-8")
    prompt = ws / "config" / "prompts" / "jobs" / "scout_hourly.md"
    edited_prompt = prompt.read_text(encoding="utf-8") + "\n<!-- local prompt edit -->\n"
    prompt.write_text(edited_prompt, encoding="utf-8")

    rc, out, err = _run_setup(capsys, "--workspace", str(ws), "--json")
    assert rc == 0, err
    payload = json.loads(out)
    assert payload["ok"] is True
    assert payload["created"] == []
    assert payload["planned"] == []
    assert "config/routing.yaml" in payload["skipped"]
    assert "config/prompts/jobs/scout_hourly.md" in payload["skipped"]
    assert len(payload["skipped"]) == 11
    assert routing.read_text(encoding="utf-8") == edited
    assert prompt.read_text(encoding="utf-8") == edited_prompt


def test_setup_dry_run_creates_nothing(tmp_path, capsys):
    ws = tmp_path / "workspace"
    rc, out, err = _run_setup(capsys, "--workspace", str(ws), "--dry-run", "--json")
    assert rc == 0, err
    payload = json.loads(out)
    assert payload["ok"] is True
    assert payload["dry_run"] is True
    assert payload["created"] == []
    assert payload["skipped"] == []
    expected = [f"config/{name}.yaml" for name in EXAMPLE_SECTIONS] + [".env.example"] + PROMPT_FILES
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


def test_setup_refuses_symlink_prompt_dir(tmp_path, capsys):
    ws = tmp_path / "workspace"
    (ws / "config").mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    os.symlink(outside, ws / "config" / "prompts")

    rc, out, err = _run_setup(capsys, "--workspace", str(ws), "--json")
    assert rc == 1
    payload = json.loads(out)
    assert payload["ok"] is False
    assert "symlink" in payload["error"]
    assert list(outside.iterdir()) == []
    assert not (ws / "config" / "pipeline.yaml").exists()
    assert not (ws / ".env.example").exists()
    assert not (ws / "prompts").exists()


def test_setup_refuses_symlink_prompt_destination(tmp_path, capsys):
    ws = tmp_path / "workspace"
    (ws / "config" / "prompts" / "jobs").mkdir(parents=True)
    outside = tmp_path / "outside.md"
    outside.write_text("untouched", encoding="utf-8")
    os.symlink(outside, ws / "config" / "prompts" / "jobs" / "scout_hourly.md")

    rc, out, err = _run_setup(capsys, "--workspace", str(ws), "--json")
    assert rc == 1
    payload = json.loads(out)
    assert payload["ok"] is False
    assert payload["error"]
    assert outside.read_text(encoding="utf-8") == "untouched"
    assert not (ws / "config" / "pipeline.yaml").exists()
    assert not (ws / "config" / "prompts" / "families" / "deepseek.md").exists()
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


class _WindowsLikeOS:
    """Delegate to the real os module while reporting Windows-like behavior."""

    def __init__(self, real, *, fail_chmod=False, fail_write=False):
        self._real = real
        self._fail_chmod = fail_chmod
        self._fail_write = fail_write

    @property
    def name(self):
        return "nt"

    def chmod(self, *args, **kwargs):
        if self._fail_chmod:
            raise OSError("mode bits unsupported")
        return self._real.chmod(*args, **kwargs)

    def fchmod(self, *args, **kwargs):
        if self._fail_chmod:
            raise OSError("mode bits unsupported")
        return self._real.fchmod(*args, **kwargs)

    def write(self, *args, **kwargs):
        if self._fail_write:
            raise OSError("disk full")
        return self._real.write(*args, **kwargs)

    def __getattr__(self, attr):
        return getattr(self._real, attr)


def test_setup_uses_copied_packaged_layout_examples(tmp_path, monkeypatch, capsys):
    app = tmp_path / "app"
    (app / "config").mkdir(parents=True)
    (app / "src" / "bounty_hunter" / "core").mkdir(parents=True)
    (app / "pyproject.toml").write_text('[project]\nname = "demo"\n', encoding="utf-8")
    for name in EXAMPLE_SECTIONS:
        data = (REPO_ROOT / "config" / f"{name}.example.yaml").read_bytes()
        if name == "routing":
            data += b"# packaged layout copy\n"
        (app / "config" / f"{name}.example.yaml").write_bytes(data)
    shutil.copytree(REPO_ROOT / "config" / "prompts", app / "config" / "prompts")
    monkeypatch.setattr(settings, "__file__", str(app / "src" / "bounty_hunter" / "core" / "settings.py"))
    assert settings.default_repo_root() == app

    ws = tmp_path / "workspace"
    rc, out, err = _run_setup(capsys, "--workspace", str(ws), "--json")
    assert rc == 0, err
    payload = json.loads(out)
    assert payload["ok"] is True
    assert len(payload["created"]) == 11
    assert (ws / "config" / "routing.yaml").read_bytes().endswith(b"# packaged layout copy\n")
    for name in EXAMPLE_SECTIONS:
        assert (ws / "config" / f"{name}.yaml").is_file()
    for rel in PROMPT_FILES:
        assert (ws / rel).is_file()
    assert (ws / ".env.example").is_file()
    assert (ws / "prompts").is_dir()


def test_setup_missing_examples_reports_searched_paths_and_ignores_cwd(tmp_path, monkeypatch, capsys):
    install = tmp_path / "site"
    package = install / "bounty_hunter"
    (package / "core").mkdir(parents=True)
    monkeypatch.setattr(settings, "__file__", str(package / "core" / "settings.py"))
    cwd = tmp_path / "cwd"
    (cwd / "config").mkdir(parents=True)
    for name in EXAMPLE_SECTIONS:
        (cwd / "config" / f"{name}.example.yaml").write_text("pipeline: {}\n", encoding="utf-8")
    monkeypatch.chdir(cwd)

    ws = tmp_path / "workspace"
    rc, out, _err = _run_setup(capsys, "--workspace", str(ws), "--json")
    assert rc == 1
    payload = json.loads(out)
    assert payload["ok"] is False
    assert "missing example configs" in payload["error"]
    assert str(package / "config") in payload["error"]
    assert str(cwd / "config") not in payload["error"]
    assert not ws.exists()


def test_setup_tolerates_unsupported_chmod_on_non_posix(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "os", _WindowsLikeOS(os, fail_chmod=True))
    ws = tmp_path / "workspace"
    rc, out, err = _run_setup(capsys, "--workspace", str(ws), "--json")
    assert rc == 0, err
    payload = json.loads(out)
    assert payload["ok"] is True
    assert len(payload["created"]) == 11
    assert (ws / "config" / "routing.yaml").is_file()
    assert (ws / "config" / "prompts" / "jobs" / "scout_hourly.md").is_file()
    assert (ws / ".env.example").is_file()


def test_setup_keeps_posix_chmod_failure_strict(tmp_path, monkeypatch, capsys):
    class _PosixOS(_WindowsLikeOS):
        @property
        def name(self):
            return "posix"

    posix_like = _PosixOS(os, fail_chmod=True)
    monkeypatch.setattr(cli, "os", posix_like)
    ws = tmp_path / "workspace"
    rc, out, _err = _run_setup(capsys, "--workspace", str(ws), "--json")
    assert rc == 1
    payload = json.loads(out)
    assert payload["ok"] is False
    assert "permissions" in payload["error"]
    assert not (ws / "config" / "pipeline.yaml").exists()


def test_setup_cleans_up_partial_file_after_write_failure(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "os", _WindowsLikeOS(os, fail_write=True))
    ws = tmp_path / "workspace"
    rc, out, _err = _run_setup(capsys, "--workspace", str(ws), "--json")
    assert rc == 1
    payload = json.loads(out)
    assert payload["ok"] is False
    assert "cannot write destination: config/pipeline.yaml" in payload["error"]
    assert not (ws / "config" / "pipeline.yaml").exists()
    assert not (ws / ".env.example").exists()


def test_doctor_skips_posix_proxy_mode_check_on_non_posix(tmp_path, monkeypatch, capsys):
    ws = tmp_path / "workspace"
    proxy_dir = ws / "state" / "researcher-proxies"
    proxy_dir.mkdir(parents=True)
    os.chmod(proxy_dir, 0o755)
    monkeypatch.setattr(cli, "os", _WindowsLikeOS(os))
    rc = cli.main(["doctor", "--workspace", str(ws), "--json"])
    out = capsys.readouterr().out
    payload = json.loads(out)
    checks = {c["name"]: c for c in payload["checks"]}
    assert checks["workspace_and_proxy"]["status"] == "ok"
    assert "should be 0o700" not in checks["workspace_and_proxy"]["detail"]


def test_cli_imports_in_windows_like_environment(tmp_path):
    script = """
import builtins
import subprocess
import sys
import types
from pathlib import Path

root = Path(sys.argv[1])
sys.path[:0] = [str(root / "vendor"), str(root / "src")]
msvcrt = types.ModuleType("msvcrt")
msvcrt.LK_NBLCK = 0
msvcrt.LK_UNLCK = 0
msvcrt.locking = lambda *args, **kwargs: None
sys.modules["msvcrt"] = msvcrt
real_import = builtins.__import__
blocked = {"resource", "fcntl", "termios", "pwd", "grp", "tty", "pty"}

def guarded(name, *args, **kwargs):
    if name.split(".")[0] in blocked:
        raise ModuleNotFoundError(f"No module named {name!r}", name=name)
    return real_import(name, *args, **kwargs)

builtins.__import__ = guarded
import bounty_hunter.cli as cli
from bounty_hunter.browser import engine
from bounty_hunter.core import (
    checkpoint_chain,
    checkpoints,
    config_io,
    diagnostics,
    env,
    plans,
    provenance,
    settings,
)
from bounty_hunter.core.locking import WorkspaceLock
from bounty_hunter.sandboxes import bwrap, workspace
from bounty_hunter.security import proxy_manager
assert cli.build_parser() is not None
assert WorkspaceLock(root / "ws", "demo").path.name == "demo.lock"
assert engine.resource is None
"""
    subprocess.run(
        [sys.executable, "-I", "-S", "-B", "-c", script, str(REPO_ROOT)],
        cwd=tmp_path,
        check=True,
    )
