"""Assemble a standalone test release for an offline reviewer. No real signing identities."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import tomllib
from zipfile import ZipFile, ZIP_DEFLATED

from tools.build_admin import build, smoke, sources
from tools.export_bundle import ROOT, release_files
from tools.verify_review import verify_admin

TEST_ID = "cybersnipe-offline-test"
DOCUMENTS = ("docs/THREAT_MODEL.md", "docs/ASSURANCE.md", "docs/REVIEW.md",
             "tools/verify_review.py", "LICENSE", "src/bounty_hunter/Geist-OFL.md")


def _fixture_signature(folder, key):
    def ssh(*args):
        subprocess.run(["ssh-keygen", *args], cwd=folder, check=True, capture_output=True, timeout=30)

    ssh("-q", "-t", "ed25519", "-N", "", "-C", TEST_ID, "-f", key)
    public = key.with_suffix(".pub").read_bytes()
    (folder / "test-signers").write_bytes(TEST_ID.encode() + b" " + public)
    ssh("-Y", "sign", "-f", key, "-n", "workspace-care-test", "SHA256SUMS")
    ssh("-Y", "sign", "-f", key, "-n", "cybersnipe-review-test", "REVIEW.sha256")


def prepare(output):
    files = dict(release_files(ROOT))
    version = tomllib.loads(files["standalone/pyproject.toml"].decode())["project"]["version"]
    with TemporaryDirectory() as temp:
        root = Path(temp).resolve()
        folder = root / "review"
        folder.mkdir()
        inputs = sources(files)
        first, second = (build(root / name, inputs) for name in ("first", "second"))
        data = first.read_bytes()
        if data != second.read_bytes() or first.name != second.name:
            raise ValueError("non-reproducible wheel")
        smoke(first, root)
        checksum = hashlib.sha256(data).hexdigest()
        items = {Path(k).name: files[k] for k in DOCUMENTS}
        provenance = {"test_only": True, "version": version, "wheel_sha256": checksum,
                      "source_manifest_sha256": hashlib.sha256(files["release.sha256"]).hexdigest(),
                      "lock_sha256": hashlib.sha256(files["uv.lock"]).hexdigest()}
        items["provenance.json"] = json.dumps(provenance, indent=2, sort_keys=True).encode()
        items[first.name] = data
        items["SHA256SUMS"] = f"{checksum}  {first.name}\n".encode()
        items["REVIEW.sha256"] = "".join(
            f"{hashlib.sha256(body).hexdigest()}  {name}\n" for name, body in sorted(items.items())).encode()
        for name, body in items.items():
            (folder / name).write_bytes(body)
        _fixture_signature(folder, root / "disposable")
        verify_admin(folder, folder / "test-signers", TEST_ID, version, test_only=True)
        output.parent.mkdir(parents=True, exist_ok=True)
        with ZipFile(output, "x", compression=ZIP_DEFLATED) as archive:
            for name in (*items, "test-signers", "SHA256SUMS.sig", "REVIEW.sha256.sig"):
                archive.write(folder / name, "CyberSnipe-TEST/" + name)
    return hashlib.sha256(output.read_bytes()).hexdigest()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new ZIP file")
    print("Test package SHA-256", prepare(parser.parse_args().output))
