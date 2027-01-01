"""Assemble a standalone test release for an offline reviewer. No real signing identities."""

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import tomllib
from zipfile import ZipFile, ZIP_DEFLATED

from tools.build_admin import build, smoke, sources
from tools.export_bundle import ROOT, release_files
from tools.verify_review import verify_admin

TEST_ID = "cybersnipe-offline-test"
DOCUMENTS = ("docs/THREAT_MODEL.md", "docs/ASSURANCE.md", "docs/REVIEW.md",
             "docs/CASE_RECOVERY.md", "docs/STATEMENTS.md", "docs/RELEASE_NOTES.md",
             "tools/verify_review.py", "LICENSE", "LICENSE-MIT", "LICENSE-APACHE", "src/bounty_hunter/Geist-OFL.md")


CHECKER_NAMESPACE = "cybersnipe-backup-checker-test"


def _backup_checkers(root, files):
    """Build only the independent case-file verifier from the reviewed Go file."""
    source = root / "verify_case_backup.go"
    source.write_bytes(files["tools/" + source.name])
    env = dict(os.environ, CGO_ENABLED="0", GOTOOLCHAIN="local", GOPROXY="off", GOSUMDB="off",
               GOENV="off", GOFLAGS="", GOWORK="off")
    goroot = subprocess.check_output(["go", "env", "GOROOT"], cwd=root, env=env, text=True).strip()
    items = {"Go-LICENSE.txt": (Path(goroot) / "LICENSE").read_bytes(), source.name: source.read_bytes()}
    for system in ("linux", "windows", "darwin"):
        for arch in ("amd64", "arm64"):
            suffix = ".exe" if system == "windows" else ""
            name = f"check-backup-{system}-{arch}{suffix}"
            subprocess.run(["go", "build", "-trimpath", "-buildvcs=false", "-ldflags=-s -w",
                            "-o", name, source.name], cwd=root, env=dict(env, GOOS=system, GOARCH=arch),
                           check=True, timeout=240)
            items[name] = (root / name).read_bytes()
    return items


def _fixture_signature(folder, key, items):
    def ssh(*args):
        subprocess.run(["ssh-keygen", *args], cwd=folder, check=True, capture_output=True, timeout=30)

    ssh("-q", "-t", "ed25519", "-N", "", "-C", TEST_ID, "-f", key)
    public = key.with_suffix(".pub").read_bytes()
    (folder / "test-signers").write_bytes(TEST_ID.encode() + b" " + public)
    ssh("-Y", "sign", "-f", key, "-n", "workspace-care-test", "SHA256SUMS")
    for name in list(items):
        if name.startswith("check-backup-"):
            (folder / name).chmod(0o755)
            ssh("-Y", "sign", "-f", key, "-n", CHECKER_NAMESPACE, name)
            signature = name + ".sig"
            items[signature] = (folder / signature).read_bytes()
            subprocess.run(["ssh-keygen", "-Y", "verify", "-f", "test-signers", "-I", TEST_ID,
                            "-n", CHECKER_NAMESPACE, "-s", signature], input=items[name], cwd=folder,
                           check=True, capture_output=True, timeout=30)
    items["REVIEW.sha256"] = "".join(
        f"{hashlib.sha256(body).hexdigest()}  {name}\n" for name, body in sorted(items.items())).encode()
    (folder / "REVIEW.sha256").write_bytes(items["REVIEW.sha256"])
    ssh("-Y", "sign", "-f", key, "-n", "cybersnipe-review-test", "REVIEW.sha256")


def beta_files(files, version, checksum):
    """Pin the checked wheel and embed the existing artwork for fully offline setup."""
    launcher = files["standalone/launch.py"].replace(b"@VERSION@", version.encode())
    guide = files["standalone/welcome.html"].replace(b"@VERSION@", version.encode())
    for marker, asset in ((b"@SCENE@", "dashboard.svg"), (b"@FONT@", "geist.woff2")):
        guide = guide.replace(marker, base64.b64encode(files["src/bounty_hunter/" + asset]))
    return {
        "START HERE.html": guide.replace(b"@BUILD@", checksum[:12].encode()),
        "Start Windows.cmd": files["standalone/start.cmd"].replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"),
        "Start.command": files["standalone/start.sh"].replace(b"\r\n", b"\n"),
        "launch.py": launcher.replace(b"@WHEEL_SHA256@", checksum.encode()),
    }


def prepare(output, *, beta=False, checkers=False):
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
        if beta:
            items.update(beta_files(files, version, checksum))
        if checkers:
            items.update(_backup_checkers(root, files))
        for name, body in items.items():
            (folder / name).write_bytes(body)
        if beta:
            (folder / "Start.command").chmod(0o755)
            subprocess.run([sys.executable, "-I", "-S", "-B", "launch.py", "--check"], cwd=folder,
                           check=True, timeout=30, stdout=subprocess.DEVNULL)
        _fixture_signature(folder, root / "disposable", items)
        verify_admin(folder, folder / "test-signers", TEST_ID, version, test_only=True)
        output.parent.mkdir(parents=True, exist_ok=True)
        with ZipFile(output, "x", compression=ZIP_DEFLATED) as archive:
            for name in (*items, "test-signers", "SHA256SUMS.sig", "REVIEW.sha256.sig"):
                archive.write(folder / name, "CyberSnipe-TEST/" + name)
    return hashlib.sha256(output.read_bytes()).hexdigest()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new ZIP file")
    parser.add_argument("--beta", action="store_true", help="include portable demo launchers and offline guide")
    parser.add_argument("--checkers", action="store_true", help="include test-signed native backup checkers (Go 1.27)")
    args = parser.parse_args()
    print("Test package SHA-256", prepare(args.output, beta=args.beta, checkers=args.checkers))
