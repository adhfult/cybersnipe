"""Local checks of malformed build inputs without installing any altered wheel."""

import json
from zipfile import ZipFile

import pytest

from tools.check_wheel import check_contents
from tools.export_bundle import ROOT
from tools.release_audit import inventory, save_reports


def sample():
    files = {
        "pyproject.toml": b'[project]\nname="sample"\nversion="1"\nlicense="MIT"',
        "uv.lock": b'''[[package]]
name = "sample"
version = "1"
source = { editable = "." }
[[package]]
name = "library"
version = "2"
source = { registry = "https://pypi.org/simple" }
wheels = [{ url = "example.whl", hash = "sha256:abcd" }]
''',
        "docs/locked-licenses.json": b'{"library==2":{"expression":"MIT","source":"license"}}',
    }
    bom = {
        "bomFormat": "CycloneDX", "specVersion": "1.5",
        "metadata": {"component": {"name": "sample", "version": "1", "bom-ref": "a"}},
        "components": [{"name": "library", "version": "2", "bom-ref": "b",
                        "externalReferences": [{"type": "distribution", "url": "example.whl",
                                                "hashes": [{"alg": "SHA-256", "content": "abcd"}]}]}],
        "dependencies": [{"ref": "a", "dependsOn": ["b"]}, {"ref": "b"}],
    }
    return files, bom


def test_license_metadata_and_coverage():
    files, bom = sample()
    assert inventory(bom, files) == 1
    assert bom["components"][0]["licenses"] == [{"expression": "MIT"}]
    files["docs/locked-licenses.json"] = b"{}"
    with pytest.raises(ValueError, match="license"):
        inventory(bom, files)


def test_stale_dependency_references():
    files, bom = sample()
    bom["dependencies"][0]["dependsOn"] = ["missing"]
    with pytest.raises(ValueError, match="references"):
        inventory(bom, files)
    files["uv.lock"] = files["uv.lock"].replace(b"abcd", b"dcba")
    with pytest.raises(ValueError, match="distribution"):
        inventory(bom, files)


def test_no_overwrite_of_reports(tmp_path):
    output = tmp_path / "reports"
    save_reports(output, {"test.json": {"ok": True}})
    with pytest.raises(FileExistsError):
        save_reports(output, {"test.json": {}})
    assert json.loads((output / "test.json").read_bytes()) == {"ok": True}


@pytest.mark.parametrize("alteration", ["extra", "changed", "record"])
def test_bad_wheel_rejected_before_install(tmp_path, alteration):
    files = {"pyproject.toml": b'[project]\nname="sample"\nversion="1"\nscripts={}',
             "LICENSE": b"test", "src/bounty_hunter/dashboard.css": b"",
             "src/bounty_hunter/dashboard.svg": b"", "src/bounty_hunter/geist.woff2": b"",
             "src/bounty_hunter/Geist-OFL.md": b"", "src/bounty_hunter/defaults/pipeline.example.json": b"{}"}
    for p in (ROOT / "src/bounty_hunter/roles/prompts").glob("*.md"):
        files[str(p.relative_to(ROOT))] = b"test"
    path = tmp_path / "test.whl"
    info = "sample-1.dist-info/"
    with ZipFile(path, "w") as wheel:
        for name, data in files.items():
            if name.startswith("src/"):
                wheel.writestr(name[4:], data)
        wheel.writestr(info + "licenses/LICENSE", b"new" if alteration == "changed" else b"test")
        wheel.writestr(info + "METADATA", b"Name: sample\nVersion: 1\n")
        wheel.writestr(info + "entry_points.txt", b"[console_scripts]\n")
        for name in ("WHEEL", "RECORD", "top_level.txt"):
            wheel.writestr(info + name, b"")
        if alteration == "extra":
            wheel.writestr("unlisted.py", b"")
    error = {"extra": "layout", "changed": "differs", "record": "incomplete"}
    with pytest.raises(ValueError, match=error[alteration]):
        check_contents(path, files)


def test_dependency_review_rejects_changed_origin_and_weak_hash(tmp_path):
    from tools.review_lock import review

    files, _ = sample()
    lock = files.pop("uv.lock").replace(b"example.whl", b"https://files.pythonhosted.org/packages/test.whl")
    lock = lock.replace(b"sha256:abcd", b"sha256:" + b"a" * 64)
    (tmp_path / "docs").mkdir()
    for name, data in files.items():
        (tmp_path / name).write_bytes(data)
    target = tmp_path / "uv.lock"
    target.write_bytes(lock)
    assert review(tmp_path)["distributions"] == 1
    for before, after in ((b"files.pythonhosted.org", b"example.invalid"), (b"sha256:", b"other:"),
                          (b"pypi.org", b"example.invalid")):
        target.write_bytes(lock.replace(before, after))
        with pytest.raises(ValueError):
            review(tmp_path)


def test_signature_and_artifacts(tmp_path):
    import hashlib
    import shutil
    import subprocess
    from tools.verify_review import verify

    if not shutil.which("ssh-keygen"):
        pytest.skip("OpenSSH not installed")
    key = tmp_path / "fixture"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "fixture", "-f", key],
                   check=True, capture_output=True)
    signers = tmp_path / "signers"
    signers.write_bytes(b"fixture " + key.with_suffix(".pub").read_bytes())
    review = tmp_path / "reports"
    meta = {"project": "bounty-hunter", "version": "0.0.1", "identical_builds": 2, "artifacts": {}}
    for name in ["bounty-pipeline.tar.gz", "bounty_hunter-0.0.1-py3-none-any.whl"]:
        data = name.encode()
        (tmp_path / name).write_bytes(data)
        meta["artifacts"][name] = {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}
    bom = {"metadata": {"component": {"name": meta["project"], "version": meta["version"]}}}
    save_reports(review, {"build-metadata.json": meta, "sbom.cdx.json": bom})
    subprocess.run(["ssh-keygen", "-Y", "sign", "-f", key, "-n", "bounty-hunter-release", "SHA256SUMS"],
                   cwd=review, check=True, capture_output=True)
    assert verify(review, signers, "fixture", artifacts=tmp_path)["artifacts_verified"] == 2
    assert verify(review, signers, "fixture")["artifacts_verified"] == 0
    with pytest.raises(ValueError, match="signature"):
        verify(review, signers, "other")
    (tmp_path / "bounty-pipeline.tar.gz").write_bytes(b"wrong")
    with pytest.raises(ValueError, match="artifact"):
        verify(review, signers, "fixture", artifacts=tmp_path)
    (review / "sbom.cdx.json").write_bytes(b"{}")
    with pytest.raises(ValueError, match="modified report"):
        verify(review, signers, "fixture")
    (review / "SHA256SUMS").write_bytes(b"new")
    with pytest.raises(ValueError, match="signature"):
        verify(review, signers, "fixture")

    from tools.verify_review import verify_admin

    admin = tmp_path / "admin"
    admin.mkdir()
    name = "workspace_care-0.0.1-py3-none-any.whl"
    (admin / name).write_bytes(b"synthetic")
    digest = hashlib.sha256(b"synthetic").hexdigest()
    (admin / "SHA256SUMS").write_text(f"{digest}  {name}\n")
    subprocess.run(["ssh-keygen", "-Y", "sign", "-f", key, "-n", "workspace-care-release", "SHA256SUMS"],
                   cwd=admin, check=True, capture_output=True)
    assert verify_admin(admin, signers, "fixture", "0.0.1")["artifacts_verified"] == 1
    with pytest.raises(ValueError, match="signature"):
        verify(admin, signers, "fixture")
    (admin / name).write_bytes(b"changed")
    with pytest.raises(ValueError, match="mismatch"):
        verify_admin(admin, signers, "fixture", "0.0.1")


def test_installer_rejects_unsigned_or_existing_destination(tmp_path):
    from tools.verify_review import install_admin
    destination = tmp_path / "new"
    with pytest.raises(ValueError):
        install_admin(tmp_path, tmp_path / "signers", "fixture", "0.3.0", destination)
    assert not destination.exists()
    destination.mkdir()
    with pytest.raises(ValueError, match="unused"):
        install_admin(tmp_path, tmp_path / "signers", "fixture", "0.3.0", destination)
    assert not list(destination.iterdir())
