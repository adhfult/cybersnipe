"""Windows-like regression tests for campaign dispatch/state file handling."""

from __future__ import annotations

import contextlib
import io
import os
from pathlib import Path

import pytest

from bounty_hunter import campaign, cli
from bounty_hunter.core import diagnostics, env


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
        lstat_nlink_zero: bool = False,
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
    with contextlib.redirect_stdout(io.StringIO()):
        rc = cli.main(["setup", "--workspace", str(ws), "--json"])
    assert rc == 0
    return ws


def _patch_windows(monkeypatch, *, fchmod: str = "missing", lstat_nlink_zero: bool = True):
    monkeypatch.setattr(
        campaign,
        "os",
        _OsProxy(fchmod=fchmod, lstat_nlink_zero=lstat_nlink_zero),
    )
    monkeypatch.setattr(
        diagnostics,
        "os",
        _OsProxy(fchmod=fchmod, lstat_nlink_zero=lstat_nlink_zero),
    )


@pytest.mark.parametrize("fchmod_mode", ["missing", "raises"])
def test_set_dispatch_enable_disable_on_windows_like_os(tmp_path: Path, monkeypatch, fchmod_mode: str) -> None:
    ws = _setup_workspace(tmp_path)
    pipeline_path = ws / "config" / "pipeline.yaml"
    marker = ws / "state" / "scout_dispatch.enabled"
    _patch_windows(monkeypatch, fchmod=fchmod_mode, lstat_nlink_zero=True)

    enabled = campaign.set_dispatch(ws, True)
    assert enabled["ok"] is True, enabled
    assert enabled["dispatch_enabled"] is True
    assert enabled["dispatch_gate"] == "Enabled"
    assert enabled["marker"] == "Enabled"
    assert "dispatch_enabled: true" in pipeline_path.read_text(encoding="utf-8")
    assert marker.read_text(encoding="utf-8") == "enabled\n"
    assert campaign.campaign_status(ws)["dispatch_gate"] == "Enabled"

    disabled = campaign.set_dispatch(ws, False)
    assert disabled["ok"] is True, disabled
    assert disabled["dispatch_enabled"] is False
    assert disabled["dispatch_gate"] == "Disabled"
    assert disabled["marker"] == "Absent"
    assert "dispatch_enabled: false" in pipeline_path.read_text(encoding="utf-8")
    assert not marker.exists()


def test_private_file_helpers_work_on_windows_like_os(tmp_path: Path, monkeypatch) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    monkeypatch.setattr(campaign, "os", _OsProxy(fchmod="missing", lstat_nlink_zero=True))

    campaign._write_campaign_state(ws, {"running": True, "cycle": 4})
    state = campaign.load_campaign_state(ws)
    assert state["running"] is True
    assert state["cycle"] == 4

    campaign._append_campaign_log(ws, "hello windows")
    lines, error = campaign._log_tail(ws)
    assert error is None
    assert lines == ["hello windows"]

    target = ws / "state" / "payload.bin"
    campaign._atomic_write_private(target, b"payload-bytes")
    assert campaign._read_regular_bytes(target) == b"payload-bytes"

    (ws / ".env").write_text("WINDOWS_KEY=value\n", encoding="utf-8")
    monkeypatch.setattr(env, "os", _OsProxy(lstat_nlink_zero=True))
    assert env.read_workspace_env(ws) == {"WINDOWS_KEY": "value"}


def test_dispatch_marker_windows_nlink_zero_and_posix_strict(tmp_path: Path, monkeypatch) -> None:
    root = tmp_path / "restore"
    marker = root / "state" / "scout_dispatch.enabled"
    marker.parent.mkdir(parents=True)
    marker.write_text("enabled\n", encoding="utf-8")

    # Windows-like environment: nlink 0 and unreliable samestat still reads Enabled.
    monkeypatch.setattr(
        diagnostics,
        "os",
        _OsProxy(lstat_nlink_zero=True, samestat_false=True),
    )
    assert diagnostics.dispatch_marker(root) == "Enabled"

    # POSIX stays strict about hard links and symlinks.
    if os.name == "posix":
        monkeypatch.undo()
        assert diagnostics.dispatch_marker(root) == "Enabled"
        hardlink = marker.with_name("scout_dispatch.link")
        os.link(marker, hardlink)
        assert diagnostics.dispatch_marker(root) == "Unknown"
        hardlink.unlink()
        marker.unlink()
        target = tmp_path / "elsewhere"
        target.write_text("enabled\n", encoding="utf-8")
        marker.symlink_to(target)
        assert diagnostics.dispatch_marker(root) == "Unknown"


def test_posix_permission_and_samestat_failures_remain_strict(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(
        campaign,
        "os",
        _OsProxy(name="posix", chmod_raises=True, samestat_false=True),
    )
    with pytest.raises(ValueError):
        campaign._ensure_private_dir(tmp_path / "private")

    target = tmp_path / "target"
    target.write_bytes(b"data")
    with pytest.raises(ValueError, match="file changed while opening"):
        campaign._read_regular_bytes(target)

    monkeypatch.setattr(
        campaign,
        "os",
        _OsProxy(name="posix", fchmod="raises", chmod_raises=True, samestat_false=True),
    )
    with pytest.raises(OSError):
        campaign._atomic_write_private(tmp_path / "written", b"data")
    assert not (tmp_path / "written").exists()


def test_set_dispatch_rollback_leaves_config_and_marker_unchanged(tmp_path: Path, monkeypatch) -> None:
    ws = _setup_workspace(tmp_path)
    pipeline_path = ws / "config" / "pipeline.yaml"
    marker = ws / "state" / "scout_dispatch.enabled"
    original = pipeline_path.read_bytes()

    _patch_windows(monkeypatch, fchmod="missing", lstat_nlink_zero=True)
    monkeypatch.setattr(
        campaign,
        "dispatch_policy",
        lambda _cfg: {"effective": "Blocked", "marker": "Unknown"},
    )
    failed_enable = campaign.set_dispatch(ws, True)
    assert failed_enable["ok"] is False
    assert pipeline_path.read_bytes() == original
    assert not marker.exists()

    # Disabling from an enabled state must roll back the marker and config too.
    monkeypatch.undo()
    ws2 = _setup_workspace(tmp_path / "second")
    pipeline2 = ws2 / "config" / "pipeline.yaml"
    marker2 = ws2 / "state" / "scout_dispatch.enabled"
    assert campaign.set_dispatch(ws2, True)["ok"] is True
    original2 = pipeline2.read_bytes()
    original_marker = marker2.read_bytes()

    _patch_windows(monkeypatch, fchmod="raises", lstat_nlink_zero=True)
    monkeypatch.setattr(
        campaign,
        "dispatch_policy",
        lambda _cfg: {"effective": "Blocked", "marker": "Unknown"},
    )
    failed_disable = campaign.set_dispatch(ws2, False)
    assert failed_disable["ok"] is False
    assert pipeline2.read_bytes() == original2
    assert marker2.read_bytes() == original_marker


def test_run_campaign_start_state_error_includes_sanitized_reason(tmp_path: Path, monkeypatch) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()

    def _fail_state(*_args, **_kwargs):
        raise ValueError("api_key=supersecret123 token=topsecret456")

    monkeypatch.setattr(campaign, "_write_campaign_state", _fail_state)
    result = campaign.run_campaign(ws)
    assert result["ok"] is False
    assert result["status"] == "error"
    assert "unable to start campaign state" in result["error"]
    assert "ValueError" in result["error"]
    assert "supersecret123" not in result["error"]
    assert "topsecret456" not in result["error"]
    assert "<redacted>" in result["error"]
