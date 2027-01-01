"""Sign and verify desktop beta releases with detached OpenSSH signatures."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

RELEASE_NAMESPACE = "cybersnipe-desktop-release"
TEST_NAMESPACE = "cybersnipe-desktop-test"
TEST_IDENTITY = "cybersnipe-desktop-test"

CHECKSUMS_NAME = "SHA256SUMS"
SIGNATURE_NAME = "SHA256SUMS.sig"
METADATA_NAME = "build-metadata.json"
PROJECT_NAME = "cybersnipe-desktop-beta"
SOURCE_NAMES = ("release.sha256", "uv.lock", "standalone/native/runtimes.json")
ARTIFACTS = (
    "CyberSnipe-Beta-Windows-x64.exe",
    "CyberSnipe-Beta-Windows-ARM64.exe",
    "CyberSnipe-Beta-Mac-Intel.zip",
    "CyberSnipe-Beta-Mac-Apple-Silicon.zip",
    "CyberSnipe-Beta-Linux-x64.tar.gz",
)
VERSION_RE = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(?:[0-9A-Za-z.+-]*)?")
HEX_RE = re.compile(r"[0-9a-f]{64}")
LINE_RE = re.compile(r"([0-9a-f]{64})  ([A-Za-z0-9][A-Za-z0-9._-]*)")


def _read_regular(root: Path, name: str) -> bytes:
    path = root / name
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"expected a regular file: {name}")
    return path.read_bytes()


def parse_checksums(data):
    """Parse the strict two-space checksum manifest format."""
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("invalid checksum manifest")
    try:
        text = bytes(data).decode("ascii")
    except UnicodeDecodeError:
        raise ValueError("invalid checksum manifest") from None
    if not text:
        raise ValueError("empty checksum manifest")
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    if not lines:
        raise ValueError("empty checksum manifest")
    checksums = {}
    for line in lines:
        match = LINE_RE.fullmatch(line)
        if not match:
            raise ValueError("malformed checksum manifest")
        digest, name = match.groups()
        if name in checksums:
            raise ValueError("duplicate checksum manifest entry")
        checksums[name] = digest
    return checksums


def _unique_pairs(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("duplicate build metadata field")
        result[key] = value
    return result


def _reject_constant(value):
    raise ValueError("invalid build metadata")


def parse_metadata(data):
    """Parse and validate the desktop build provenance document."""
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("invalid build metadata")
    try:
        metadata = json.loads(bytes(data).decode("utf-8"), object_pairs_hook=_unique_pairs,
                              parse_constant=_reject_constant)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ValueError("invalid build metadata") from None
    if not isinstance(metadata, dict) or set(metadata) != {
            "schema", "project", "version", "artifacts", "sources"}:
        raise ValueError("invalid build metadata fields")
    if type(metadata["schema"]) is not int or metadata["schema"] != 1:
        raise ValueError("unsupported build metadata schema")
    if metadata["project"] != PROJECT_NAME:
        raise ValueError("invalid build metadata project")
    version = metadata["version"]
    if not isinstance(version, str) or not VERSION_RE.fullmatch(version):
        raise ValueError("invalid build metadata version")
    sources = metadata["sources"]
    if not isinstance(sources, dict) or set(sources) != set(SOURCE_NAMES):
        raise ValueError("invalid build metadata sources")
    for name in SOURCE_NAMES:
        digest = sources[name]
        if not isinstance(digest, str) or not HEX_RE.fullmatch(digest):
            raise ValueError("invalid build metadata source digest")
    artifacts = metadata["artifacts"]
    if not isinstance(artifacts, dict) or not artifacts:
        raise ValueError("invalid build metadata artifacts")
    if not set(artifacts) <= set(ARTIFACTS):
        raise ValueError("unexpected build metadata artifact")
    for record in artifacts.values():
        if not isinstance(record, dict) or set(record) != {"bytes", "sha256"}:
            raise ValueError("invalid build metadata artifact record")
        size = record["bytes"]
        if type(size) is not int or size < 0:
            raise ValueError("invalid build metadata artifact size")
        digest = record["sha256"]
        if not isinstance(digest, str) or not HEX_RE.fullmatch(digest):
            raise ValueError("invalid build metadata artifact digest")
    return metadata


def _validate_release(root: Path, *, allow_subset: bool, sums_data: bytes | None = None):
    if not root.is_dir():
        raise ValueError("release directory not found")
    if sums_data is None:
        sums_data = _read_regular(root, CHECKSUMS_NAME)
    checksums = parse_checksums(sums_data)
    allowed_entries = set(checksums) | {CHECKSUMS_NAME, SIGNATURE_NAME}
    if any(entry.name not in allowed_entries for entry in root.iterdir()):
        raise ValueError("unexpected file in release directory")
    if METADATA_NAME not in checksums:
        raise ValueError("missing build metadata in checksum manifest")
    artifact_names = set(checksums) - {METADATA_NAME}
    expected = set(ARTIFACTS)
    if not artifact_names:
        raise ValueError("no desktop artifacts in checksum manifest")
    if artifact_names - expected:
        raise ValueError("unexpected release artifact")
    if not allow_subset and expected - artifact_names:
        raise ValueError("missing desktop artifact")
    contents = {}
    for name, digest in checksums.items():
        data = _read_regular(root, name)
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError(f"checksum mismatch: {name}")
        contents[name] = data
    metadata = parse_metadata(contents[METADATA_NAME])
    if set(metadata["artifacts"]) != artifact_names:
        raise ValueError("metadata artifacts do not match checksum manifest")
    for name, record in metadata["artifacts"].items():
        data = contents[name]
        if record["bytes"] != len(data) or record["sha256"] != checksums[name]:
            raise ValueError(f"artifact does not match metadata: {name}")
    return checksums, metadata


def _authenticate(signature: Path, signers: Path, identity: str, namespace: str, payload: bytes):
    result = subprocess.run(
        ["ssh-keygen", "-Y", "verify", "-f", str(signers), "-I", identity,
         "-n", namespace, "-s", str(signature)],
        input=payload, capture_output=True, timeout=15)
    if result.returncode != 0:
        raise ValueError("release signature verification failed")


def sign(release_dir, key, identity=None, *, test_only=False):
    """Validate a release tree and create its detached OpenSSH signature."""
    root = Path(release_dir).absolute()
    if not root.is_dir():
        raise ValueError("release directory not found")
    if identity is not None and (not isinstance(identity, str) or not identity):
        raise ValueError("invalid signer identity")
    if test_only:
        if identity is not None and identity != TEST_IDENTITY:
            raise ValueError("test signature requires the test identity")
        namespace = TEST_NAMESPACE
    else:
        if identity == TEST_IDENTITY:
            raise ValueError("test signature requires explicit test mode")
        namespace = RELEASE_NAMESPACE
    sums_data = _read_regular(root, CHECKSUMS_NAME)
    signature = root / SIGNATURE_NAME
    if os.path.lexists(signature):
        raise ValueError("release signature already exists")
    checksums, metadata = _validate_release(root, allow_subset=True, sums_data=sums_data)
    key_path = Path(key).absolute()
    if not key_path.is_file():
        raise ValueError("signing key not found")
    result = subprocess.run(
        ["ssh-keygen", "-Y", "sign", "-f", str(key_path), "-n", namespace, CHECKSUMS_NAME],
        cwd=root, input=b"", capture_output=True, timeout=30)
    if result.returncode != 0:
        if signature.is_file() and not signature.is_symlink():
            try:
                signature.unlink()
            except OSError:
                pass
        raise ValueError("release signing failed")
    if signature.is_symlink() or not signature.is_file():
        raise ValueError("release signature was not created")
    return {
        "signed": True,
        "verified": True,
        "version": metadata["version"],
        "files_verified": len(checksums),
        "namespace": namespace,
        "test_only": bool(test_only),
    }


def verify(release_dir, signers, identity, *, test_only=False, allow_subset=False):
    """Authenticate and validate a desktop release without executing its files."""
    root = Path(release_dir).absolute()
    if not root.is_dir():
        raise ValueError("release directory not found")
    if not isinstance(identity, str) or not identity:
        raise ValueError("missing signer identity")
    if test_only != (identity == TEST_IDENTITY):
        raise ValueError("test signature requires explicit test mode")
    namespace = TEST_NAMESPACE if test_only else RELEASE_NAMESPACE
    signers_path = Path(signers).absolute()
    if not signers_path.is_file():
        raise ValueError("missing allowed signers file")
    sums_data = _read_regular(root, CHECKSUMS_NAME)
    signature = root / SIGNATURE_NAME
    if signature.is_symlink() or not signature.is_file():
        raise ValueError("missing signature")
    _authenticate(signature, signers_path, identity, namespace, sums_data)
    checksums, metadata = _validate_release(root, allow_subset=allow_subset, sums_data=sums_data)
    return {
        "verified": True,
        "identity": identity,
        "version": metadata["version"],
        "files_verified": len(checksums),
        "artifacts_verified": len(metadata["artifacts"]),
        "namespace": namespace,
        "test_only": bool(test_only),
    }


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    signer = commands.add_parser("sign", help="create a detached OpenSSH signature for SHA256SUMS")
    signer.add_argument("release_dir", type=Path)
    signer.add_argument("--key", required=True, type=Path, help="OpenSSH private key outside the release")
    signer.add_argument("--identity", help="signer identity guard for the allowed-signers file")
    signer.add_argument("--test", "--test-only", dest="test_only", action="store_true",
                        help="use the disposable test namespace and identity guard")
    verifier = commands.add_parser("verify", help="verify signed desktop release files without running them")
    verifier.add_argument("release_dir", type=Path)
    verifier.add_argument("--signers", required=True, type=Path)
    verifier.add_argument("--identity", required=True)
    verifier.add_argument("--test", "--test-only", dest="test_only", action="store_true",
                          help="accept disposable test signatures only")
    verifier.add_argument("--allow-subset", action="store_true",
                          help="accept a consistent subset from partial --target builds")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        if args.command == "sign":
            result = sign(args.release_dir, args.key, args.identity, test_only=args.test_only)
        else:
            result = verify(args.release_dir, args.signers, args.identity,
                            test_only=args.test_only, allow_subset=args.allow_subset)
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        message = str(exc) if isinstance(exc, ValueError) else "desktop release operation failed"
        print(json.dumps({"verified": False, "error": message}, sort_keys=True))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
