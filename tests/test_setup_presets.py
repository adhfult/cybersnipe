"""Tests for repo launchers, opt-in setup presets, discovery, and doctor fixes."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from bounty_hunter import cli
from bounty_hunter.core import setup_presets
from bounty_hunter.core.config import validate_configs
from bounty_hunter.core.config_io import load_yaml_file

REPO_ROOT = Path(__file__).resolve().parents[1]
LAUNCHER = REPO_ROOT / "CyberSnipe"
WINDOWS_LAUNCHER = REPO_ROOT / "CyberSnipe.cmd"
PROMPT_FILES = [
    "config/prompts/families/deepseek.md",
    "config/prompts/families/llama_cpp.md",
    "config/prompts/jobs/day0_sniper.md",
    "config/prompts/jobs/fix_bypass_miner.md",
    "config/prompts/jobs/scout_hourly.md",
]
ALL_PRESET_IDS = (
    "local-llama",
    "openai",
    "opencode",
    "opencode-go",
    "routerplus",
    "deepseek",
    "openrouter",
    "anthropic",
    "gemini",
    "custom",
)


def _run(capsys, *argv: str):
    rc = cli.main(list(argv))
    captured = capsys.readouterr()
    return rc, captured.out, captured.err


def _expected_files() -> list[str]:
    return [
        "config/pipeline.yaml",
        "config/routing.yaml",
        "config/platforms.yaml",
        "config/harnesses.yaml",
        "config/sandboxes.yaml",
        ".env.example",
        *PROMPT_FILES,
    ]


def _assert_second_opinion_unassigned(routing: dict) -> None:
    role = routing["roles"]["second_opinion"]
    for key in ("provider", "model", "family", "candidates", "fallbacks"):
        assert key not in role


def test_posix_launcher_runs_version_and_setup_from_another_cwd(tmp_path):
    if os.name != "posix":
        pytest.skip("POSIX launcher")
    assert LAUNCHER.is_file()
    assert stat.S_IMODE(os.lstat(LAUNCHER).st_mode) & 0o111
    env = os.environ.copy()
    env["PYTHONPATH"] = str(tmp_path / "preserved-path")

    cwd = tmp_path / "other-cwd"
    cwd.mkdir()
    version = subprocess.run(
        [str(LAUNCHER), "--version"],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert version.returncode == 0, version.stderr
    assert version.stdout.strip() == "bounty-hunter 0.4.2"

    ws = tmp_path / "dry-run-ws"
    dry = subprocess.run(
        [str(LAUNCHER), "setup", "--dry-run", "--workspace", str(ws), "--json"],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert dry.returncode == 0, dry.stderr
    payload = json.loads(dry.stdout)
    assert payload["ok"] is True
    assert payload["dry_run"] is True
    assert payload["planned"] == _expected_files()
    assert not ws.exists()

    link = tmp_path / "CyberSnipe-link"
    link.symlink_to(LAUNCHER)
    via_link = subprocess.run(
        [str(link), "--version"],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert via_link.returncode == 0, via_link.stderr
    assert via_link.stdout.strip() == "bounty-hunter 0.4.2"


def test_windows_launcher_prefers_venv_then_py_then_python_and_forwards_args():
    text = WINDOWS_LAUNCHER.read_text(encoding="utf-8")
    assert ".venv\\Scripts\\python.exe" in text
    assert "py -3" in text
    assert "python -m bounty_hunter.cli %*" in text
    assert "PYTHONPATH" in text
    assert "%SCRIPT_DIR%" in text
    assert text.index(".venv\\Scripts\\python.exe") < text.index("py -3")
    assert text.index("py -3") < text.index("python -m bounty_hunter.cli")
    assert "API_KEY=" not in text
    assert "SECRET=" not in text


def test_default_setup_keeps_safe_provider_free_defaults(tmp_path, capsys):
    ws = tmp_path / "workspace"
    rc, out, err = _run(capsys, "setup", "--workspace", str(ws), "--json")
    assert rc == 0, err
    payload = json.loads(out)
    assert payload["ok"] is True
    assert payload["created"] == _expected_files()
    assert payload["planned"] == _expected_files()
    assert payload["safe_defaults"] == {
        "dispatch_enabled": False,
        "cron_paused": True,
        "allow_active_testing_default": False,
    }
    assert payload["preset"] is None
    assert payload["preset_applied"] is False
    assert payload["preset_warnings"] == []
    assert not (ws / ".env").exists()
    assert not (ws / "state").exists()
    assert (ws / "config" / "routing.yaml").read_bytes() == (
        REPO_ROOT / "config" / "routing.example.yaml"
    ).read_bytes()
    env_text = (ws / ".env.example").read_text(encoding="utf-8")
    for name in (
        "OPENAI_API_KEY",
        "OPENCODE_API_KEY",
        "ROUTERPLUS_API_KEY",
        "DEEPSEEK_API_KEY",
        "OPENROUTER_API_KEY",
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
        "OPENAI_COMPAT_API_KEY",
    ):
        assert f"{name}=" not in env_text
    routing = load_yaml_file(ws / "config" / "routing.yaml")
    assert routing["providers"] == {}
    assert [d for d in validate_configs(ws, env={}) if d.level in ("warn", "fail")] == []


def test_local_llama_preset_model_dry_run_and_workspace_files(tmp_path, capsys):
    ws = tmp_path / "workspace"
    rc, out, err = _run(
        capsys,
        "setup",
        "--workspace",
        str(ws),
        "--preset",
        "local-llama",
        "--model",
        "local-demo-model",
        "--dry-run",
        "--json",
    )
    assert rc == 0, err
    dry = json.loads(out)
    assert dry["ok"] is True
    assert dry["preset"] == "local-llama"
    assert dry["preset_applied"] is True
    assert dry["preset_provider"] == "local_llama_server"
    assert dry["preset_model"] == "local-demo-model"
    assert dry["planned"] == _expected_files()
    assert dry["preset_warnings"]
    assert any("cross-family" in warning for warning in dry["preset_warnings"])
    assert not ws.exists()

    rc, out, err = _run(
        capsys,
        "setup",
        "--workspace",
        str(ws),
        "--preset",
        "local-llama",
        "--model",
        "local-demo-model",
        "--json",
    )
    assert rc == 0, err
    payload = json.loads(out)
    assert payload["created"] == _expected_files()
    assert payload["skipped"] == []
    assert payload["preset"] == "local-llama"
    assert payload["preset_applied"] is True
    assert payload["safe_defaults"] == {
        "dispatch_enabled": False,
        "cron_paused": True,
        "allow_active_testing_default": False,
    }
    assert not (ws / ".env").exists()
    assert not (ws / "state").exists()
    if os.name == "posix":
        assert stat.S_IMODE(os.lstat(ws / "config" / "routing.yaml").st_mode) == 0o600
        assert stat.S_IMODE(os.lstat(ws / ".env.example").st_mode) == 0o600

    routing = load_yaml_file(ws / "config" / "routing.yaml")
    provider = routing["providers"]["local_llama_server"]
    assert provider == {
        "type": "openai_compat",
        "base_url": "http://127.0.0.1:8080/v1",
        "health_url": "http://127.0.0.1:8080/health",
        "api_key_env": "",
        "family": "llama_cpp",
        "local": True,
        "timeout_seconds": 120,
    }
    for role_name, role in routing["roles"].items():
        if role_name == "second_opinion":
            continue
        assert role["provider"] == "local_llama_server"
        assert role["model"] == "local-demo-model"
    assert "exclude_family_of_role" not in routing["roles"]["reviewer"]
    _assert_second_opinion_unassigned(routing)

    env_text = (ws / ".env.example").read_text(encoding="utf-8")
    for line in env_text.splitlines():
        if line and not line.startswith("#"):
            key, sep, value = line.partition("=")
            assert sep == "=" and key and value == ""
    assert "OPENAI_API_KEY=" not in env_text
    diagnostics = validate_configs(ws, env={})
    assert [d for d in diagnostics if d.level in ("warn", "fail")] == []


def test_cloud_presets_write_only_env_variable_name_and_cross_family_warning(tmp_path, capsys):
    ws = tmp_path / "workspace"
    rc, out, err = _run(
        capsys,
        "setup",
        "--workspace",
        str(ws),
        "--preset",
        "openai",
        "--model",
        "gpt-test",
        "--json",
    )
    assert rc == 0, err
    payload = json.loads(out)
    assert payload["created"] == _expected_files()
    assert payload["preset"] == "openai"
    assert payload["preset_applied"] is True
    assert payload["preset_warnings"]
    assert any("cross-family" in warning for warning in payload["preset_warnings"])
    assert any("second provider" in step for step in payload["next_steps"])

    env_text = (ws / ".env.example").read_text(encoding="utf-8")
    assert "OPENAI_API_KEY=\n" in env_text
    assert "DEEPSEEK_API_KEY=" not in env_text
    assert "ROUTERPLUS_API_KEY=" not in env_text
    for line in env_text.splitlines():
        if line and not line.startswith("#"):
            key, sep, value = line.partition("=")
            assert sep == "=" and key and value == ""

    routing = load_yaml_file(ws / "config" / "routing.yaml")
    provider = routing["providers"]["openai"]
    assert provider["type"] == "openai_compat"
    assert provider["base_url"] == "https://api.openai.com/v1"
    assert provider["api_key_env"] == "OPENAI_API_KEY"
    assert provider["family"] == "openai"
    assert provider["local"] is False
    assert "exclude_family_of_role" not in routing["roles"]["reviewer"]
    _assert_second_opinion_unassigned(routing)
    raw_routing = (ws / "config" / "routing.yaml").read_text(encoding="utf-8")
    assert "sk-live" not in raw_routing
    assert "gpt-test" in raw_routing

    # Without a key doctor/config validation warns about the unset env var name,
    # never about a validation failure; with it configured, no warnings remain.
    unset = validate_configs(ws, env={})
    assert not [d for d in unset if d.level == "fail"]
    assert any("OPENAI_API_KEY" in d.message for d in unset if d.level == "warn")
    configured = validate_configs(ws, env={"OPENAI_API_KEY": "demo"})
    assert [d for d in configured if d.level in ("warn", "fail")] == []


def test_all_preset_ids_work_and_custom_requires_base_url(tmp_path, capsys):
    assert setup_presets.preset_ids() == ALL_PRESET_IDS
    for preset_id in ALL_PRESET_IDS:
        ws = tmp_path / f"dry-{preset_id}"
        argv = [
            "setup",
            "--workspace",
            str(ws),
            "--preset",
            preset_id,
            "--model",
            "demo-model",
            "--dry-run",
            "--json",
        ]
        if preset_id == "custom":
            argv += ["--base-url", "https://endpoint.example.test/v1"]
        rc, out, err = _run(capsys, *argv)
        assert rc == 0, (preset_id, err, out)
        payload = json.loads(out)
        assert payload["ok"] is True
        assert payload["preset"] == preset_id
        assert payload["preset_applied"] is True
        assert not ws.exists()

    ws = tmp_path / "custom-missing"
    rc, out, _err = _run(
        capsys,
        "setup",
        "--workspace",
        str(ws),
        "--preset",
        "custom",
        "--model",
        "demo-model",
        "--json",
    )
    assert rc == 1
    payload = json.loads(out)
    assert payload["ok"] is False
    assert "--base-url" in payload["error"]
    assert not ws.exists()


def test_cloud_preset_requires_model_and_preset_options_require_preset(tmp_path, capsys):
    ws = tmp_path / "workspace"
    rc, out, _err = _run(
        capsys,
        "setup",
        "--workspace",
        str(ws),
        "--preset",
        "openai",
        "--json",
    )
    assert rc == 1
    payload = json.loads(out)
    assert payload["ok"] is False
    assert "--model" in payload["error"]
    assert not ws.exists()

    rc, out, _err = _run(
        capsys,
        "setup",
        "--workspace",
        str(ws),
        "--discover-local",
        "--json",
    )
    assert rc == 1
    payload = json.loads(out)
    assert payload["ok"] is False
    assert "--preset" in payload["error"]
    assert not ws.exists()


def test_existing_routing_is_never_overwritten_by_preset(tmp_path, capsys):
    ws = tmp_path / "workspace"
    rc, _out, err = _run(capsys, "setup", "--workspace", str(ws), "--json")
    assert rc == 0, err
    routing_path = ws / "config" / "routing.yaml"
    edited = routing_path.read_text(encoding="utf-8") + "\n# preserve this local edit\n"
    routing_path.write_text(edited, encoding="utf-8")
    env_path = ws / ".env.example"
    env_before = env_path.read_text(encoding="utf-8")

    rc, out, err = _run(
        capsys,
        "setup",
        "--workspace",
        str(ws),
        "--preset",
        "openai",
        "--model",
        "gpt-test",
        "--json",
    )
    assert rc == 0, err
    payload = json.loads(out)
    assert payload["created"] == []
    assert payload["planned"] == []
    assert len(payload["skipped"]) == 11
    assert "config/routing.yaml" in payload["skipped"]
    assert payload["preset"] == "openai"
    assert payload["preset_applied"] is False
    assert payload["preset_warnings"]
    assert any("already exists" in warning for warning in payload["preset_warnings"])
    assert any("routing.yaml" in step and "preserved" in step for step in payload["next_steps"])
    assert routing_path.read_text(encoding="utf-8") == edited
    assert env_path.read_text(encoding="utf-8") == env_before
    assert "OPENAI_API_KEY=" not in env_before

    rc, out, err = _run(
        capsys,
        "setup",
        "--workspace",
        str(ws),
        "--preset",
        "openai",
        "--model",
        "gpt-test",
    )
    assert rc == 0, err
    assert "Preset: openai not applied" in out
    assert "Preset warning:" in out
    assert "config/routing.yaml already exists" in out
    assert routing_path.read_text(encoding="utf-8") == edited


class _ModelsHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/v1/models":
            body = json.dumps(
                {"data": [{"id": "z-model"}, {"id": "a-model"}, {"id": "a-model"}]}
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format, *args):
        return


def test_local_discovery_uses_loopback_server_and_picks_deterministically(tmp_path, capsys):
    server = HTTPServer(("127.0.0.1", 0), _ModelsHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        ws = tmp_path / "workspace"
        base_url = f"http://127.0.0.1:{port}/v1"
        rc, out, err = _run(
            capsys,
            "setup",
            "--workspace",
            str(ws),
            "--preset",
            "local-llama",
            "--discover-local",
            "--base-url",
            base_url,
            "--dry-run",
            "--json",
        )
        assert rc == 0, err
        payload = json.loads(out)
        assert payload["ok"] is True
        assert payload["preset_model"] == "a-model"
        assert payload["discovered_models"] == ["a-model", "z-model"]
        assert any("a-model" in step and "z-model" in step for step in payload["next_steps"])
        assert not ws.exists()

        rc, out, err = _run(
            capsys,
            "setup",
            "--workspace",
            str(ws),
            "--preset",
            "local-llama",
            "--discover-local",
            "--base-url",
            base_url,
            "--json",
        )
        assert rc == 0, err
        payload = json.loads(out)
        assert payload["created"] == _expected_files()
        routing = load_yaml_file(ws / "config" / "routing.yaml")
        provider = routing["providers"]["local_llama_server"]
        assert provider["base_url"] == base_url
        assert provider["health_url"] == f"http://127.0.0.1:{port}/health"
        assert routing["roles"]["researcher"]["model"] == "a-model"
        assert routing["roles"]["reviewer"]["model"] == "a-model"
        _assert_second_opinion_unassigned(routing)
    finally:
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()


def test_local_discovery_refuses_non_loopback_and_never_sets_allow_remote(
    tmp_path, monkeypatch, capsys
):
    called: list[tuple] = []

    def fake_discover(base_url, **kwargs):
        called.append((base_url, kwargs))
        return {"ok": True, "model_ids": ["m1"], "models": [{"id": "m1"}]}

    monkeypatch.setattr(setup_presets, "discover_local_models", fake_discover)

    ws = tmp_path / "workspace"
    rc, out, _err = _run(
        capsys,
        "setup",
        "--workspace",
        str(ws),
        "--preset",
        "custom",
        "--base-url",
        "https://remote.example.test/v1",
        "--discover-local",
        "--json",
    )
    assert rc == 1
    payload = json.loads(out)
    assert payload["ok"] is False
    assert "non-loopback" in payload["error"]
    assert "127.0.0.1" in payload["error"]
    assert called == []
    assert not ws.exists()

    rc, out, err = _run(
        capsys,
        "setup",
        "--workspace",
        str(ws),
        "--preset",
        "local-llama",
        "--discover-local",
        "--base-url",
        "http://127.0.0.1:9999/v1",
        "--dry-run",
        "--json",
    )
    assert rc == 0, err
    assert called and called[0][0] == "http://127.0.0.1:9999/v1"
    assert called[0][1].get("allow_remote") is False
    assert json.loads(out)["preset_model"] == "m1"
    assert not ws.exists()


def test_local_discovery_failure_is_clean_nonzero_and_writes_nothing(
    tmp_path, monkeypatch, capsys
):
    monkeypatch.setattr(
        setup_presets,
        "discover_local_models",
        lambda *_args, **_kwargs: {"ok": False, "error": "connection refused"},
    )
    ws = tmp_path / "workspace"
    rc, out, _err = _run(
        capsys,
        "setup",
        "--workspace",
        str(ws),
        "--preset",
        "local-llama",
        "--discover-local",
        "--json",
    )
    assert rc == 1
    payload = json.loads(out)
    assert payload["ok"] is False
    assert "discovery failed" in payload["error"]
    assert "connection refused" in payload["error"]
    assert "--model" in payload["error"]
    assert not ws.exists()


def test_doctor_json_has_remediation_for_every_check_and_human_shows_fix(
    tmp_path, monkeypatch, capsys
):
    ws = tmp_path / "workspace"
    (ws / "config").mkdir(parents=True)
    (ws / "config" / "routing.yaml").write_text(
        "providers:\n"
        "  cloud:\n"
        "    type: openai_compat\n"
        "    base_url: https://example.com/v1\n"
        "    api_key_env: CYBER_TEST_UNSET_DOCTOR_KEY\n"
        "    family: cloud\n"
        "    local: false\n"
        "roles:\n"
        "  lead_analyst:\n"
        "    provider: cloud\n"
        "    model: demo\n",
        encoding="utf-8",
    )
    monkeypatch.delenv("CYBER_TEST_UNSET_DOCTOR_KEY", raising=False)
    monkeypatch.setattr(cli.shutil, "which", lambda _name: None)
    monkeypatch.setattr(cli, "find_lightpanda_binary", lambda *_a, **_k: None)
    monkeypatch.setattr(cli, "find_chromium_binary", lambda *_a, **_k: None)

    rc, out, err = _run(capsys, "doctor", "--workspace", str(ws), "--json")
    assert rc in (0, 1), err
    payload = json.loads(out)
    assert payload["checks"]
    for check in payload["checks"]:
        assert isinstance(check.get("remediation"), str)
        assert check["remediation"].strip()
        assert check["remediation"] != "None"
    names = {check["name"] for check in payload["checks"]}
    assert {
        "python",
        "bwrap",
        "lightpanda",
        "chromium",
        "ast-grep",
        "rg",
        "gitleaks",
        "semgrep",
        "foundry",
        "ram_budget",
        "workspace_and_proxy",
        "cli_entrypoint",
        "prompt_overlays",
        "config:routing",
    } <= names
    config_check = next(c for c in payload["checks"] if c["name"] == "config:routing")
    assert config_check["status"] == "warn"
    assert "CYBER_TEST_UNSET_DOCTOR_KEY" in config_check["remediation"]
    assert ".env" in config_check["remediation"]

    rc, out, err = _run(capsys, "doctor", "--workspace", str(ws))
    assert rc in (0, 1), err
    assert "-> fix:" in out
    assert "CYBER_TEST_UNSET_DOCTOR_KEY" in out
    warn_fail_count = sum(
        1 for check in payload["checks"] if check["status"] in ("warn", "fail")
    )
    assert out.count("-> fix:") == warn_fail_count
    assert "[OK" in out and "[WARN]" in out


def test_doctor_workspace_proxy_warning_includes_chmod_remediation(
    tmp_path, monkeypatch, capsys
):
    if os.name != "posix":
        pytest.skip("POSIX mode bits")
    ws = tmp_path / "workspace"
    proxy_dir = ws / "state" / "researcher-proxies"
    proxy_dir.mkdir(parents=True)
    os.chmod(proxy_dir, 0o755)
    monkeypatch.setattr(cli.shutil, "which", lambda _name: None)
    monkeypatch.setattr(cli, "find_lightpanda_binary", lambda *_a, **_k: None)
    monkeypatch.setattr(cli, "find_chromium_binary", lambda *_a, **_k: None)
    rc, out, _err = _run(capsys, "doctor", "--workspace", str(ws), "--json")
    assert rc in (0, 1)
    payload = json.loads(out)
    check = next(c for c in payload["checks"] if c["name"] == "workspace_and_proxy")
    assert check["status"] == "warn"
    assert "should be 0o700" in check["detail"]
    assert "chmod 700" in check["remediation"]
    assert str(proxy_dir) in check["remediation"]
