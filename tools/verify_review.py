"""Use a trusted copy of this verifier and an independently provisioned SSH signers file."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess


def _read(root: Path, name: str) -> bytes:
    path = root / name
    if path.is_symlink() or not path.is_file():
        raise ValueError("expected a regular file")
    return path.read_bytes()


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _authenticated(review: Path, signers: Path, identity: str, namespace: str) -> bytes:
    checksums = _read(review, "SHA256SUMS")
    signature = review / "SHA256SUMS.sig"
    if not identity or signature.is_symlink() or not signature.is_file():
        raise ValueError("missing signature or signer")
    result = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", signers, "-I", identity,
                             "-n", namespace, "-s", signature],
                            input=checksums, capture_output=True, timeout=15)
    if result.returncode:
        raise ValueError("release signature verification failed")
    return checksums


def verify_admin(review: Path, signers: Path, identity: str, version: str, *, test_only=False) -> dict:
    """Check the single, version-pinned standalone wheel without executing candidate code."""
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError("invalid release version")
    if test_only != (identity == "cybersnipe-offline-test"):
        raise ValueError("test signature requires explicit test mode")
    namespace = "workspace-care-test" if test_only else "workspace-care-release"
    checksums = _authenticated(review, signers, identity, namespace)
    name = f"workspace_care-{version}-py3-none-any.whl"
    expected = f"{_digest(_read(review, name))}  {name}\n".encode()
    if checksums != expected:
        raise ValueError("standalone artifact mismatch")
    return {"version": version, "artifacts_verified": 1, "test_only": test_only}


def install_admin(review: Path, signers: Path, identity: str, version: str, destination: Path, *, test_only=False) -> dict:
    """Verify a private copy and install only those bytes in a fresh local environment."""
    import os
    import sys
    import tempfile
    import venv

    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError("invalid version")
    target = destination.absolute()
    if target.resolve() != target or not target.parent.is_dir() or os.path.lexists(target):
        raise ValueError("choose an unused destination in a trusted directory")
    wheel = f"workspace_care-{version}-py3-none-any.whl"
    with tempfile.TemporaryDirectory() as folder:
        stage = Path(folder)
        for name in (wheel, "SHA256SUMS", "SHA256SUMS.sig"):
            (stage / name).write_bytes(_read(review, name))
        result = verify_admin(stage, signers.resolve(strict=True), identity, version, test_only=test_only)
        target.mkdir(mode=0o700)
        venv.EnvBuilder(with_pip=True).create(target)
        python = target / ("Scripts/python.exe" if sys.platform == "win32" else "bin/python")
        env = {k: v for k, v in os.environ.items() if not k.startswith(("PIP_", "PYTHON"))}
        env["PIP_CONFIG_FILE"] = os.devnull
        subprocess.run([python, "-I", "-m", "pip", "--isolated", "--disable-pip-version-check",
                        "install", "--no-index", "--no-deps", "--no-cache-dir", stage / wheel],
                       cwd=stage, env=env, check=True, capture_output=True, timeout=90)
    return dict(result, installed=True)


def verify(review: Path, signers: Path, identity: str, *, artifacts: Path | None = None) -> dict:
    """Authenticate the exact report set before trusting names, digests or metadata."""
    checksums = _authenticated(review, signers, identity, "bounty-hunter-release")
    expected = {"build-metadata.json", "sbom.cdx.json"}
    reports = {}
    for line in checksums.decode("ascii").splitlines():
        digest, name = line.split("  ", 1)
        if name not in expected:
            raise ValueError("unexpected report")
        expected.remove(name)
        data = _read(review, name)
        if _digest(data) != digest:
            raise ValueError("modified report")
        reports[name] = json.loads(data)
    if expected:
        raise ValueError("missing report")
    meta = reports["build-metadata.json"]
    component = reports["sbom.cdx.json"]["metadata"]["component"]
    version = meta["version"]
    if (not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version)
            or meta["project"] != "bounty-hunter" or component["name"] != meta["project"]
            or component["version"] != version or meta["identical_builds"] < 2):
        raise ValueError("inconsistent package evidence")
    names = {"bounty-pipeline.tar.gz", f"bounty_hunter-{version}-py3-none-any.whl"}
    if set(meta["artifacts"]) != names:
        raise ValueError("invalid artifact list")
    if artifacts is not None:
        for name, record in meta["artifacts"].items():
            data = _read(artifacts, name)
            if len(data) != record["bytes"] or _digest(data) != record["sha256"]:
                raise ValueError("artifact differs from signed metadata")
    return {"version": version, "reports_verified": len(reports), "artifacts_verified": len(names) if artifacts else 0}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("review", type=Path)
    parser.add_argument("--signers", type=Path, required=True)
    parser.add_argument("--identity", required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--artifacts", type=Path)
    mode.add_argument("--admin-version", help="expected standalone wheel version")
    parser.add_argument("--install-to", type=Path, help="install a verified standalone wheel into a new venv")
    parser.add_argument("--test-only", action="store_true", help="accept disposable test signatures only")
    args = parser.parse_args()
    if args.test_only and not args.admin_version:
        parser.error("--test-only requires --admin-version")
    if args.install_to and not args.admin_version:
        parser.error("--install-to requires --admin-version")
    try:
        if args.install_to:
            result = install_admin(args.review, args.signers, args.identity, args.admin_version, args.install_to, test_only=args.test_only)
        elif args.admin_version is not None:
            result = verify_admin(args.review, args.signers, args.identity, args.admin_version, test_only=args.test_only)
        else:
            result = verify(args.review, args.signers, args.identity, artifacts=args.artifacts)
        print(json.dumps(result))
    except (KeyError, TypeError, ValueError, OSError, subprocess.SubprocessError):
        parser.exit(1, "Signature, evidence or installation check failed.\n")
