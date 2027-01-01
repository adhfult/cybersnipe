"""Deterministic desktop provenance and detached OpenSSH release tests."""

import hashlib
import json
import shutil
import subprocess
import sys

import pytest

from tools import build_native
from tools import desktop_release
from tools.export_bundle import ROOT


def _sources():
    return {
        "release.sha256": b"0123456789abcdef  example.txt\n",
        "uv.lock": b"version = 1\n",
        "standalone/native/runtimes.json": b'{"go": {"sha256": "' + b"0" * 64 + b'"}}\n',
    }


def _make_release(folder, targets=None, *, version="0.4.2", sources=None):
    targets = tuple(build_native.TARGETS) if targets is None else tuple(targets)
    folder.mkdir(parents=True, exist_ok=True)
    artifacts = {}
    checks = []
    for index, target in enumerate(targets):
        name = build_native.expected_artifact(target)
        data = b"artifact:" + target.encode("ascii") + b":" + bytes([index])
        (folder / name).write_bytes(data)
        record = build_native.artifact_record(folder / name)
        artifacts[target] = record
        checks.append(f"{record['sha256']}  {name}\n")
    build_native.write_build_manifest(folder, checks, sources or _sources(), version, artifacts)
    return folder


def _ssh_key(tmp_path):
    if not shutil.which("ssh-keygen"):
        pytest.skip("OpenSSH ssh-keygen is not installed")
    key = tmp_path / "disposable-key"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "",
                    "-C", desktop_release.TEST_IDENTITY, "-f", str(key)],
                   check=True, capture_output=True, timeout=30)
    return key


def _signers(path, identity, key):
    path.write_bytes(identity.encode("ascii") + b" " + key.with_suffix(".pub").read_bytes())
    return path


@pytest.fixture
def release(tmp_path):
    return _make_release(tmp_path / "release")


@pytest.fixture
def signer(tmp_path):
    key = _ssh_key(tmp_path)
    signers = _signers(tmp_path / "allowed-signers", "desktop-fixture", key)
    return key, signers


def test_build_metadata_is_deterministic_and_subset_scoped():
    files = _sources()
    records = {
        "linux": {"bytes": 3, "sha256": hashlib.sha256(b"one").hexdigest()},
        "win64": {"bytes": 4, "sha256": hashlib.sha256(b"two!").hexdigest()},
    }
    first = build_native.encode_metadata(build_native.build_metadata(files, "0.4.2", records))
    second = build_native.encode_metadata(build_native.build_metadata(
        files, "0.4.2", dict(reversed(list(records.items())))))
    assert first == second
    metadata = json.loads(first)
    assert metadata["schema"] == build_native.METADATA_SCHEMA
    assert metadata["project"] == build_native.PROJECT_NAME
    assert metadata["version"] == "0.4.2"
    assert set(metadata["artifacts"]) == {
        build_native.expected_artifact("linux"),
        build_native.expected_artifact("win64"),
    }
    assert metadata["artifacts"][build_native.expected_artifact("linux")] == records["linux"]
    assert metadata["sources"] == {
        "release.sha256": hashlib.sha256(files["release.sha256"]).hexdigest(),
        "uv.lock": hashlib.sha256(files["uv.lock"]).hexdigest(),
        "standalone/native/runtimes.json": hashlib.sha256(
            files["standalone/native/runtimes.json"]).hexdigest(),
    }
    text = first.decode("utf-8")
    assert "timestamp" not in text
    assert "SHA256SUMS" not in text
    assert "build-metadata.json" not in text
    with pytest.raises(ValueError):
        build_native.build_metadata(files, "bad", records)
    with pytest.raises(ValueError):
        build_native.build_metadata(files, "0.4.2", {})
    with pytest.raises(ValueError):
        build_native.build_metadata(files, "0.4.2", {"unknown": records["linux"]})
    with pytest.raises(ValueError):
        build_native.build_metadata(files, "0.4.2", {"linux": {"bytes": True, "sha256": "0" * 64}})
    with pytest.raises(ValueError):
        build_native.build_metadata(
            {key: value for key, value in files.items() if key != "uv.lock"}, "0.4.2", records)


def test_manifest_includes_metadata_digest_and_subset_targets(tmp_path):
    files = _sources()
    outputs = []
    for name in ("first", "second"):
        out = tmp_path / name
        out.mkdir()
        target = "linux"
        artifact = build_native.expected_artifact(target)
        (out / artifact).write_bytes(b"synthetic linux artifact")
        record = build_native.artifact_record(out / artifact)
        build_native.write_build_manifest(out, [f"{record['sha256']}  {artifact}\n"],
                                          files, "0.4.2", {target: record})
        outputs.append(out)
    assert (outputs[0] / "build-metadata.json").read_bytes() == (
        outputs[1] / "build-metadata.json").read_bytes()
    assert (outputs[0] / "SHA256SUMS").read_bytes() == (
        outputs[1] / "SHA256SUMS").read_bytes()
    out = outputs[0]
    artifact = build_native.expected_artifact("linux")
    record = build_native.artifact_record(out / artifact)
    lines = (out / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
    metadata_bytes = (out / "build-metadata.json").read_bytes()
    assert lines == [
        f"{record['sha256']}  {artifact}",
        f"{hashlib.sha256(metadata_bytes).hexdigest()}  build-metadata.json",
    ]
    parsed = desktop_release.parse_checksums((out / "SHA256SUMS").read_bytes())
    assert parsed == {
        artifact: record["sha256"],
        "build-metadata.json": hashlib.sha256(metadata_bytes).hexdigest(),
    }
    metadata = json.loads(metadata_bytes)
    assert set(metadata["artifacts"]) == {artifact}
    assert b"build-metadata.json" not in metadata_bytes


@pytest.mark.parametrize("payload", [
    b"", b"abc", b"0" * 63 + b"  x\n", b"0" * 64 + b"  ../x\n",
    b"0" * 64 + b" x\n", b"0" * 64 + b"  a\n" + b"0" * 64 + b"  a\n",
    b"0" * 64 + b"  a\r\n", b"\xff",
])
def test_parse_checksums_rejects_malformed_manifests(payload):
    with pytest.raises(ValueError):
        desktop_release.parse_checksums(payload)


def test_parse_metadata_rejects_malformed_fields():
    base = build_native.build_metadata(_sources(), "0.4.2", {
        "linux": {"bytes": 1, "sha256": "a" * 64},
    })
    assert desktop_release.parse_metadata(build_native.encode_metadata(base)) == base
    artifact = build_native.expected_artifact("linux")

    def broken(mutator):
        copy = json.loads(json.dumps(base))
        mutator(copy)
        return build_native.encode_metadata(copy)

    cases = [
        lambda meta: meta.update(schema=2),
        lambda meta: meta.update(schema=True),
        lambda meta: meta.update(project="other"),
        lambda meta: meta.update(version="not-a-version"),
        lambda meta: meta["sources"].pop("uv.lock"),
        lambda meta: meta["sources"].update({"uv.lock": "0" * 63}),
        lambda meta: meta["artifacts"].clear(),
        lambda meta: meta["artifacts"].update({"Other.exe": {"bytes": 1, "sha256": "a" * 64}}),
        lambda meta: meta["artifacts"][artifact].update(bytes=True),
        lambda meta: meta["artifacts"][artifact].update(bytes=-1),
        lambda meta: meta["artifacts"][artifact].update(sha256="A" * 64),
        lambda meta: meta.__setitem__("timestamp", "2027-01-01"),
    ]
    for mutate in cases:
        with pytest.raises(ValueError):
            desktop_release.parse_metadata(broken(mutate))
    with pytest.raises(ValueError):
        desktop_release.parse_metadata(b'{"schema":1,"schema":1}')
    with pytest.raises(ValueError):
        desktop_release.parse_metadata(b"not json")
    with pytest.raises(ValueError):
        desktop_release.parse_metadata(
            b'{"schema":1,"project":"x","version":"1","artifacts":{},"sources":{},"x":NaN}')


def test_sign_and_verify_round_trip(tmp_path, release, signer):
    key, signers = signer
    signed = desktop_release.sign(release, key, identity="desktop-fixture")
    assert signed["signed"] and signed["verified"]
    assert signed["namespace"] == desktop_release.RELEASE_NAMESPACE
    assert signed["test_only"] is False
    assert signed["version"] == "0.4.2"
    assert signed["files_verified"] == 6
    signature = release / "SHA256SUMS.sig"
    assert signature.is_file() and not signature.is_symlink()
    assert key.is_relative_to(tmp_path)
    assert {entry.name for entry in release.iterdir()} == (
        set(desktop_release.ARTIFACTS) | {"build-metadata.json", "SHA256SUMS", "SHA256SUMS.sig"})
    verified = desktop_release.verify(release, signers, "desktop-fixture")
    assert verified["verified"] is True
    assert verified["version"] == "0.4.2"
    assert verified["artifacts_verified"] == 5
    assert verified["files_verified"] == 6
    assert verified["namespace"] == desktop_release.RELEASE_NAMESPACE
    assert verified["test_only"] is False


@pytest.mark.parametrize("tamper", ["artifact", "missing", "extra", "metadata", "signature"])
def test_verify_rejects_tampering(release, signer, tamper):
    key, signers = signer
    desktop_release.sign(release, key, identity="desktop-fixture")
    if tamper == "artifact":
        target = release / desktop_release.ARTIFACTS[-1]
        target.write_bytes(target.read_bytes() + b"tamper")
    elif tamper == "missing":
        (release / desktop_release.ARTIFACTS[0]).unlink()
    elif tamper == "extra":
        (release / "extra.txt").write_bytes(b"extra")
    elif tamper == "metadata":
        metadata = json.loads((release / "build-metadata.json").read_bytes())
        metadata["version"] = "9.9.9"
        (release / "build-metadata.json").write_bytes(
            (json.dumps(metadata, sort_keys=True, indent=2) + "\n").encode())
    else:
        (release / "SHA256SUMS.sig").write_bytes(b"not a signature")
    with pytest.raises(ValueError):
        desktop_release.verify(release, signers, "desktop-fixture")


def test_sign_refuses_inconsistent_metadata_and_verify_catches_resigned_tamper(release, signer):
    key, signers = signer
    metadata_path = release / "build-metadata.json"
    metadata = json.loads(metadata_path.read_bytes())
    artifact = next(iter(metadata["artifacts"]))
    metadata["artifacts"][artifact]["sha256"] = "0" * 64
    metadata_bytes = (json.dumps(metadata, sort_keys=True, indent=2) + "\n").encode()
    metadata_path.write_bytes(metadata_bytes)
    sums_path = release / "SHA256SUMS"
    lines = sums_path.read_text(encoding="utf-8").splitlines()
    sums_path.write_text("\n".join(
        f"{hashlib.sha256(metadata_bytes).hexdigest()}  build-metadata.json"
        if line.endswith("  build-metadata.json") else line
        for line in lines) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="metadata"):
        desktop_release.sign(release, key, identity="desktop-fixture")
    assert not (release / "SHA256SUMS.sig").exists()
    subprocess.run(["ssh-keygen", "-Y", "sign", "-f", str(key), "-n",
                    desktop_release.RELEASE_NAMESPACE, "SHA256SUMS"],
                   cwd=release, check=True, capture_output=True, timeout=30)
    with pytest.raises(ValueError, match="metadata"):
        desktop_release.verify(release, signers, "desktop-fixture")


def test_verify_rejects_wrong_identity_and_foreign_signature(tmp_path, release, signer):
    key, signers = signer
    desktop_release.sign(release, key, identity="desktop-fixture")
    with pytest.raises(ValueError, match="signature"):
        desktop_release.verify(release, signers, "someone-else")
    other_dir = tmp_path / "other"
    other_dir.mkdir()
    other_key = _ssh_key(other_dir)
    other_signers = _signers(tmp_path / "other-signers", "desktop-fixture", other_key)
    with pytest.raises(ValueError, match="signature"):
        desktop_release.verify(release, other_signers, "desktop-fixture")


def test_test_only_namespace_and_identity_guard(tmp_path, release):
    key = _ssh_key(tmp_path)
    signers = _signers(tmp_path / "test-signers", desktop_release.TEST_IDENTITY, key)
    with pytest.raises(ValueError, match="test"):
        desktop_release.sign(release, key, identity=desktop_release.TEST_IDENTITY)
    with pytest.raises(ValueError, match="test"):
        desktop_release.sign(release, key, identity="desktop-fixture", test_only=True)
    signed = desktop_release.sign(release, key, identity=desktop_release.TEST_IDENTITY, test_only=True)
    assert signed["namespace"] == desktop_release.TEST_NAMESPACE and signed["test_only"]
    verified = desktop_release.verify(release, signers, desktop_release.TEST_IDENTITY, test_only=True)
    assert verified["verified"] and verified["test_only"]
    assert verified["namespace"] == desktop_release.TEST_NAMESPACE
    with pytest.raises(ValueError, match="test signature"):
        desktop_release.verify(release, signers, desktop_release.TEST_IDENTITY)
    with pytest.raises(ValueError, match="test signature"):
        desktop_release.verify(release, signers, "desktop-fixture", test_only=True)
    with pytest.raises(ValueError, match="signature"):
        desktop_release.verify(release, signers, "desktop-fixture")


def test_sign_refuses_existing_signature_and_tampered_tree(tmp_path, release, signer):
    key, _signers_path = signer
    desktop_release.sign(release, key, identity="desktop-fixture")
    original = (release / "SHA256SUMS.sig").read_bytes()
    with pytest.raises(ValueError, match="already exists"):
        desktop_release.sign(release, key, identity="desktop-fixture")
    assert (release / "SHA256SUMS.sig").read_bytes() == original

    bad = _make_release(tmp_path / "bad")
    target = bad / desktop_release.ARTIFACTS[0]
    target.write_bytes(target.read_bytes() + b"changed")
    with pytest.raises(ValueError, match="checksum"):
        desktop_release.sign(bad, key, identity="desktop-fixture")
    assert not (bad / "SHA256SUMS.sig").exists()

    fresh = _make_release(tmp_path / "missing-key")
    with pytest.raises(ValueError, match="key"):
        desktop_release.sign(fresh, tmp_path / "absent-key", identity="desktop-fixture")
    assert not (fresh / "SHA256SUMS.sig").exists()


def test_symlink_rejection_and_subset_verification(tmp_path, release, signer):
    key, signers = signer
    desktop_release.sign(release, key, identity="desktop-fixture")
    target = release / desktop_release.ARTIFACTS[0]
    outside = tmp_path / "outside-artifact"
    outside.write_bytes(target.read_bytes())
    original = target.read_bytes()
    target.unlink()
    target.symlink_to(outside)
    with pytest.raises(ValueError, match="regular file"):
        desktop_release.verify(release, signers, "desktop-fixture")
    target.unlink()
    target.write_bytes(original)
    assert desktop_release.verify(release, signers, "desktop-fixture")["verified"]

    metadata_path = release / "build-metadata.json"
    metadata_bytes = metadata_path.read_bytes()
    outside_metadata = tmp_path / "outside-metadata.json"
    outside_metadata.write_bytes(metadata_bytes)
    metadata_path.unlink()
    metadata_path.symlink_to(outside_metadata)
    with pytest.raises(ValueError, match="regular file"):
        desktop_release.verify(release, signers, "desktop-fixture")
    metadata_path.unlink()
    metadata_path.write_bytes(metadata_bytes)

    signature_path = release / "SHA256SUMS.sig"
    signature_bytes = signature_path.read_bytes()
    outside_signature = tmp_path / "outside.sig"
    outside_signature.write_bytes(signature_bytes)
    signature_path.unlink()
    signature_path.symlink_to(outside_signature)
    with pytest.raises(ValueError, match="signature"):
        desktop_release.verify(release, signers, "desktop-fixture")

    linked = tmp_path / "linked"
    _make_release(linked)
    real_sums = tmp_path / "real-sums"
    (linked / "SHA256SUMS").rename(real_sums)
    (linked / "SHA256SUMS").symlink_to(real_sums)
    with pytest.raises(ValueError, match="regular file"):
        desktop_release.sign(linked, key, identity="desktop-fixture")
    assert not (linked / "SHA256SUMS.sig").exists()

    subset = _make_release(tmp_path / "subset", targets=("linux",))
    desktop_release.sign(subset, key, identity="desktop-fixture")
    with pytest.raises(ValueError, match="missing desktop artifact"):
        desktop_release.verify(subset, signers, "desktop-fixture")
    verified = desktop_release.verify(subset, signers, "desktop-fixture", allow_subset=True)
    assert verified["verified"] and verified["artifacts_verified"] == 1


def test_library_error_paths(tmp_path, release):
    with pytest.raises(ValueError, match="release directory"):
        desktop_release.verify(tmp_path / "missing", tmp_path / "signers", "fixture")
    with pytest.raises(ValueError, match="missing signer identity"):
        desktop_release.verify(release, tmp_path / "signers", "")
    with pytest.raises(ValueError, match="allowed signers"):
        desktop_release.verify(release, tmp_path / "signers", "fixture")
    with pytest.raises(ValueError, match="release directory"):
        desktop_release.sign(tmp_path / "missing", tmp_path / "key", identity="fixture")
    (release / "SHA256SUMS").write_bytes(b"malformed\n")
    with pytest.raises(ValueError, match="malformed"):
        desktop_release.sign(release, tmp_path / "key", identity="fixture")


def test_cli_sign_verify_and_failure_json(tmp_path, release):
    key = _ssh_key(tmp_path)
    signers = _signers(tmp_path / "signers", "desktop-fixture", key)

    def cli(*args):
        return subprocess.run(
            [sys.executable, "-m", "tools.desktop_release", *map(str, args)],
            cwd=ROOT, capture_output=True, text=True, timeout=60)

    result = cli("sign", release, "--key", key, "--identity", "desktop-fixture")
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    assert payload["verified"] is True and payload["signed"] is True
    assert "PRIVATE KEY" not in result.stdout and "PRIVATE KEY" not in result.stderr

    result = cli("verify", release, "--signers", signers, "--identity", "desktop-fixture")
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    assert payload["verified"] is True and payload["artifacts_verified"] == 5

    (release / desktop_release.ARTIFACTS[0]).write_bytes(b"tampered")
    result = cli("verify", release, "--signers", signers, "--identity", "desktop-fixture")
    assert result.returncode != 0
    payload = json.loads(result.stdout)
    assert payload["verified"] is False and payload["error"]

    fresh = _make_release(tmp_path / "fresh")
    result = cli("sign", fresh, "--key", tmp_path / "missing-key", "--identity", "desktop-fixture")
    assert result.returncode != 0
    payload = json.loads(result.stdout)
    assert payload["verified"] is False and payload["error"]
    assert not (fresh / "SHA256SUMS.sig").exists()
