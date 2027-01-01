"""Failure containment and isolated acceptance of the maintenance wheel only."""

import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tomllib
import venv

import pytest

from tools import verify_review
from tools.prepare_review import TEST_ID


def test_checker_signature_binds_the_exact_executable_and_namespace(tmp_path):
    if not shutil.which("ssh-keygen"):
        pytest.skip("requires local OpenSSH")
    from tools.prepare_review import CHECKER_NAMESPACE, _fixture_signature
    name = "check-backup-sample"
    data = b"synthetic checker"
    items = {name: data, "SHA256SUMS": b"fixture"}
    for file, body in items.items():
        (tmp_path / file).write_bytes(body)
    _fixture_signature(tmp_path, tmp_path / "disposable", items)
    assert (name + ".sig").encode() in items["REVIEW.sha256"]

    def verify(payload, namespace):
        return subprocess.run(["ssh-keygen", "-Y", "verify", "-f", "test-signers", "-I", TEST_ID,
                               "-n", namespace, "-s", name + ".sig"], cwd=tmp_path, input=payload,
                              capture_output=True, timeout=15).returncode

    assert verify(data, CHECKER_NAMESPACE) == 0
    assert verify(data + b"!", CHECKER_NAMESPACE) != 0
    assert verify(data, "cybersnipe-review-test") != 0


def test_signed_maintenance_upgrade_preserves_previous_version_and_user_files(tmp_path, monkeypatch):
    pytest.importorskip("ensurepip")
    if not shutil.which("uv") or not shutil.which("ssh-keygen"):
        pytest.skip("requires local uv and OpenSSH")
    from tools.build_admin import build, sources
    from tools.export_bundle import ROOT, release_files
    from tools.prepare_review import _fixture_signature

    inputs = sources(dict(release_files(ROOT)))
    version = tomllib.loads(inputs["pyproject.toml"].decode())["project"]["version"]
    kit = tmp_path / "review"
    wheel = build(kit, inputs)
    sums = f"{hashlib.sha256(wheel.read_bytes()).hexdigest()}  {wheel.name}\n".encode()
    (kit / "SHA256SUMS").write_bytes(sums)
    _fixture_signature(kit, tmp_path / "disposable", {"SHA256SUMS": sums})
    previous = tmp_path / "previous"
    previous.mkdir()
    (previous / "settings").write_text("existing")
    for variable in ("BOUNTY_WORKSPACE", "APPDATA", "PYTHONPATH", "PIP_TARGET"):
        monkeypatch.setenv(variable, str(previous))
    destination = tmp_path / "new environment"
    result = verify_review.install_admin(kit, kit / "test-signers", TEST_ID, version,
                                         destination, test_only=True)
    assert result["installed"] and result["doctor_verified"] and result["test_only"]
    assert result["version"] == version and (destination / "pyvenv.cfg").is_file()
    with pytest.raises(ValueError, match="unused"):
        verify_review.install_admin(kit, kit / "test-signers", TEST_ID, version, previous, test_only=True)
    assert list(previous.iterdir()) == [previous / "settings"]
    assert (previous / "settings").read_text() == "existing"


@pytest.fixture
def trial(tmp_path, monkeypatch):
    kit = tmp_path / "kit"
    kit.mkdir()
    for name in ("SHA256SUMS", "SHA256SUMS.sig", "signers", "workspace_care-1.2.3-py3-none-any.whl"):
        (kit / name).write_bytes(b"synthetic")
    target = tmp_path / "trial"
    monkeypatch.setattr(verify_review, "verify_admin", lambda *a, **kw: {"version": "1.2.3"})

    def install():
        return verify_review.install_admin(kit, kit / "signers", TEST_ID, "1.2.3", target, test_only=True)
    return install, target


@pytest.mark.parametrize(("failure", "error"), [
    ("venv", OSError), ("ensurepip", subprocess.CalledProcessError), ("pip", subprocess.CalledProcessError),
    ("version", ValueError), ("doctor", ValueError), ("json", json.JSONDecodeError),
    ("interrupt", KeyboardInterrupt),
])
def test_failed_trial_removes_only_new_environment(trial, failure, error, monkeypatch):
    install, target = trial
    previous = target.parent / "previous"
    previous.mkdir()
    (previous / "keep").write_bytes(b"untouched")
    monkeypatch.setenv("BOUNTY_WORKSPACE", str(previous))
    monkeypatch.setenv("PYTHONPATH", str(previous))
    monkeypatch.setenv("PIP_TARGET", str(previous))

    def create(builder, folder):
        (folder / "partial").write_text("incomplete")
        if failure == "venv":
            raise OSError("synthetic setup failure")

    def run(args, *, env, cwd, **kwargs):
        assert not {"BOUNTY_WORKSPACE", "PYTHONPATH", "PIP_TARGET"}.intersection(env)
        assert Path(env["HOME"]) == cwd and cwd.is_relative_to(target.parent)
        if failure in ("pip", "ensurepip") and failure in args:
            raise subprocess.CalledProcessError(1, args)
        data = b""
        if "-c" in args:
            data = b"0.0.0" if failure == "version" else b"1.2.3"
        if "doctor" in args:
            if failure == "interrupt":
                raise KeyboardInterrupt
            report = {"version": "1.2.3", "operation": "doctor", "sqlite": "3.45"}
            if failure == "doctor":
                report["error"] = "unavailable"
            data = b"invalid" if failure == "json" else json.dumps(report).encode()
        return subprocess.CompletedProcess(args, 0, stdout=data)

    monkeypatch.setattr(venv.EnvBuilder, "create", create)
    monkeypatch.setattr(subprocess, "run", run)
    with pytest.raises(error):
        install()
    assert not target.exists()
    assert {path.name for path in target.parent.iterdir()} == {"kit", "previous"}
    assert (previous / "keep").read_bytes() == b"untouched"


def test_failed_install_does_not_clean_a_replacement_directory(trial, monkeypatch):
    install, target = trial

    def swap(builder, folder):
        folder.rename(folder.with_name("original"))
        folder.mkdir()
        (folder / "keep").write_text("other window")
        raise OSError("destination changed")

    monkeypatch.setattr(venv.EnvBuilder, "create", swap)
    with pytest.raises(OSError):
        install()
    assert (target / "keep").read_text() == "other window"
