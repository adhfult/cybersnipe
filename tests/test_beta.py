"""Exercise the real portable archive in isolation, including its negative paths."""

import hashlib
import json
import os
import shutil
import subprocess
import sys
from zipfile import ZipFile

import pytest

from tools.prepare_review import TEST_ID, prepare


@pytest.fixture(scope="module")
def kit(tmp_path_factory):
    if not shutil.which("uv") or not shutil.which("ssh-keygen"):
        pytest.skip("offline wheel build and disposable test signer require uv and OpenSSH")
    root = tmp_path_factory.mktemp("beta")
    archive = root / "demo.zip"
    checksum = prepare(archive, beta=True)
    assert checksum == hashlib.sha256(archive.read_bytes()).hexdigest()
    with ZipFile(archive) as bundle:
        assert bundle.getinfo("CyberSnipe-TEST/Start.command").external_attr >> 16 & 0o100
        bundle.extractall(root / "private trial")
    return root / "private trial/CyberSnipe-TEST"


def test_signed_beta_includes_offline_instructions(kit):
    manifest = (kit / "REVIEW.sha256").read_bytes()
    subprocess.run(["ssh-keygen", "-Y", "verify", "-f", "test-signers", "-I", TEST_ID,
                    "-n", "cybersnipe-review-test", "-s", "REVIEW.sha256.sig"],
                   cwd=kit, input=manifest, check=True, capture_output=True)
    listed = set()
    for line in manifest.decode().splitlines():
        digest, name = line.split("  ", 1)
        assert hashlib.sha256((kit / name).read_bytes()).hexdigest() == digest
        listed.add(name)
    assert {"launch.py", "Start.command", "Start Windows.cmd", "START HERE.html"} <= listed
    assert set(p.name for p in kit.iterdir()) == listed | {"test-signers", "SHA256SUMS.sig", "REVIEW.sha256", "REVIEW.sha256.sig"}
    guide = (kit / "START HERE.html").read_text(encoding="utf-8")
    assert "default-src 'none'" in guide and "<script" not in guide and "https://" not in guide
    assert "@VERSION@" not in guide and "@SCENE@" not in guide and "@FONT@" not in guide


def test_portable_check_ignores_existing_workspace_and_cleans_up(kit, tmp_path):
    external = tmp_path / "external"
    external.mkdir()
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    env = dict(os.environ, TMPDIR=str(scratch), BOUNTY_WORKSPACE=str(external))
    result = subprocess.run(["sh", kit / "Start.command", "--check"], env=env, cwd=external,
                            capture_output=True, text=True, check=True, timeout=30)
    meta = json.loads((kit / "provenance.json").read_bytes())
    assert json.loads(result.stdout) == {
        "version": meta["version"], "build": meta["wheel_sha256"][:12], "platform": sys.platform,
        "python": "%d.%d" % sys.version_info[:2], "check": "passed",
    }
    assert not result.stderr and not list(external.iterdir()) and not list(scratch.iterdir())


def test_launcher_rejects_missing_or_changed_wheel_and_workspace_override(kit, tmp_path):
    launcher = shutil.copy(kit / "launch.py", tmp_path)
    wheel, = kit.glob("*.whl")

    def refused(args, message):
        result = subprocess.run([sys.executable, "-I", "-S", "-B", launcher, *args],
                                capture_output=True, text=True, timeout=30)
        assert result.returncode and message in result.stderr and not result.stdout

    refused(["--check"], "Extract the entire ZIP")
    (tmp_path / wheel.name).write_bytes(wheel.read_bytes() + b"altered")
    refused(["--check"], "package changed")
    refused(["--workspace", str(tmp_path)], "temporary workspace")
