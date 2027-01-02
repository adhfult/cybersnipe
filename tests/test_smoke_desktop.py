"""Offline tests for tools.smoke_desktop using synthetic release artifacts."""

import hashlib
import io
import json
from pathlib import Path
import plistlib
import stat
import struct
import subprocess
import sys
import tarfile
import time
from zipfile import ZipInfo, ZipFile, ZIP_DEFLATED

import pytest

from tools.smoke_desktop import (
    ARTIFACT_NAMES,
    PAYLOAD_MARKERS,
    CheckError,
    parse_sha256sums,
    safe_extract_linux_tar,
    verify_release,
)

ROOT = Path(__file__).resolve().parents[1]


def payload_zip_bytes(markers=PAYLOAD_MARKERS):
    buffer = io.BytesIO()
    with ZipFile(buffer, "w", ZIP_DEFLATED) as archive:
        for name in markers:
            info = ZipInfo(name)
            info.external_attr = (stat.S_IFREG | 0o600) << 16
            archive.writestr(info, b"fixture")
    return buffer.getvalue()


def pe_bytes(machine=0x8664, size=1024 * 1024 + 512):
    header = bytearray(0x100)
    header[0:2] = b"MZ"
    struct.pack_into("<I", header, 0x3C, 0x80)
    header[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<H", header, 0x84, machine)
    struct.pack_into("<H", header, 0x80 + 20, 0xF0)
    struct.pack_into("<H", header, 0x80 + 24, 0x20B)
    return bytes(header) + b"\0" * (size - len(header))


def macho_bytes(cputype, payload):
    header = struct.pack("<IIIIIIII", 0xFEEDFACF, cputype, 3, 2, 1, 8, 0, 0)
    return header + b"\0" * 8 + payload


def write_zip(path, entries):
    with ZipFile(path, "w", ZIP_DEFLATED) as archive:
        for name, data, mode in entries:
            info = ZipInfo(name)
            info.external_attr = ((stat.S_IFREG | mode) << 16)
            archive.writestr(info, data)


def mac_zip(path, *, arch="x86_64", payload=None, plist=None, icon=b"icns" + b"\0" * 16,
            executable_mode=0o755):
    cputype = {"x86_64": 0x01000007, "arm64": 0x0100000C}[arch]
    if payload is None:
        payload = payload_zip_bytes()
    if plist is None:
        info = {
            "CFBundleName": "CyberSnipe",
            "CFBundleDisplayName": "CyberSnipe",
            "CFBundleExecutable": "CyberSnipe",
            "CFBundleIdentifier": "io.github.adhfult.cybersnipe.beta",
            "CFBundlePackageType": "APPL",
            "CFBundleVersion": "0.4.2",
            "CFBundleShortVersionString": "0.4.2",
        }
        plist = plistlib.dumps(info)
    write_zip(path, [
        ("CyberSnipe.app/Contents/Info.plist", plist, 0o600),
        ("CyberSnipe.app/Contents/MacOS/CyberSnipe", macho_bytes(cputype, payload), executable_mode),
        ("CyberSnipe.app/Contents/Resources/AppIcon.icns", icon, 0o600),
    ])


def linux_launcher(script=None, payload=None):
    if script is None:
        script = b"#!/bin/sh\nexit 0\n"
    if not script.endswith(b"\n"):
        script += b"\n"
    if payload is None:
        payload = payload_zip_bytes()
    return script + payload


def write_tar(path, entries):
    """entries: list of (name, data, mode, tar_type, linkname)"""
    with tarfile.open(path, "w:gz") as archive:
        for entry in entries:
            name, data, mode, kind, linkname = entry
            info = tarfile.TarInfo(name)
            info.mtime = 1704067200
            info.mode = mode
            info.type = kind
            if linkname is not None:
                info.linkname = linkname
            if kind in (tarfile.REGTYPE, tarfile.AREGTYPE):
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
            else:
                info.size = 0
                archive.addfile(info)
    return path


def refresh_manifest(release_dir):
    lines = []
    names = list(ARTIFACT_NAMES)
    if (release_dir / "build-metadata.json").exists():
        names.append("build-metadata.json")
    for name in names:
        path = release_dir / name
        if not path.exists():
            continue
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        lines.append(f"{digest}  {name}\n")
    (release_dir / "SHA256SUMS").write_text("".join(lines), encoding="ascii")


def build_release(root):
    root.mkdir(parents=True)
    (root / "CyberSnipe-Beta-Windows-x64.exe").write_bytes(pe_bytes(0x8664))
    (root / "CyberSnipe-Beta-Windows-ARM64.exe").write_bytes(pe_bytes(0xAA64))
    mac_zip(root / "CyberSnipe-Beta-Mac-Intel.zip", arch="x86_64")
    mac_zip(root / "CyberSnipe-Beta-Mac-Apple-Silicon.zip", arch="arm64")
    write_tar(root / "CyberSnipe-Beta-Linux-x64.tar.gz", [
        ("CyberSnipe", linux_launcher(), 0o755, tarfile.REGTYPE, None),
    ])
    refresh_manifest(root)
    return root


def test_valid_release_and_cli_json(tmp_path):
    release = build_release(tmp_path / "release")
    report = verify_release(release)
    assert report["ok"] is True
    assert all(item["ok"] for item in report["artifacts"].values())
    assert report["execution"] == {"requested": False, "ok": True, "detail": "not requested"}

    def run_cli(*args):
        return subprocess.run(
            [sys.executable, "-m", "tools.smoke_desktop", str(release), *args],
            cwd=ROOT, capture_output=True, text=True, timeout=30,
        )

    first = run_cli("--json")
    assert first.returncode == 0
    payload = json.loads(first.stdout)
    assert payload["ok"] is True
    second = run_cli("--json")
    assert second.stdout == first.stdout
    human = run_cli()
    assert human.returncode == 0 and "PASS" in human.stdout
    assert "CyberSnipe-Beta-Windows-x64.exe" in human.stdout

    missing = subprocess.run(
        [sys.executable, "-m", "tools.smoke_desktop", str(tmp_path / "absent"), "--json"],
        cwd=ROOT, capture_output=True, text=True, timeout=30,
    )
    assert missing.returncode == 1
    assert json.loads(missing.stdout)["ok"] is False


@pytest.mark.parametrize("line", [
    "zz" * 32 + "  file\n",
    "a" * 63 + "  file\n",
    "a" * 64 + " file\n",
    "a" * 64 + "  /etc/passwd\n",
    "a" * 64 + "  ../escape\n",
    "a" * 64 + "  sub/file\n",
    "a" * 64 + "  file\n" + "b" * 64 + "  file\n",
    "a" * 64 + "  file\r\n",
    "\n",
])
def test_strict_sha256sums_parser(line):
    with pytest.raises(CheckError):
        parse_sha256sums(line.encode())


def test_tampered_manifest_and_artifact(tmp_path):
    release = build_release(tmp_path / "release")
    manifest = (release / "SHA256SUMS").read_text()
    name = "CyberSnipe-Beta-Windows-x64.exe"
    lines = []
    for line in manifest.splitlines():
        if line.endswith(name):
            line = "0" * 64 + "  " + name
        lines.append(line)
    (release / "SHA256SUMS").write_text("\n".join(lines) + "\n")
    report = verify_release(release)
    assert report["ok"] is False
    assert report["artifacts"][name]["ok"] is False
    assert any("digest mismatch" in error for error in report["artifacts"][name]["errors"])

    release = build_release(tmp_path / "release2")
    (release / name).write_bytes(pe_bytes(0x8664, 1024 * 1024 + 999))
    report = verify_release(release)
    assert report["ok"] is False
    assert report["artifacts"][name]["errors"] == ["SHA256SUMS digest mismatch"]

    release2 = build_release(tmp_path / "release3")
    manifest_lines = (release2 / "SHA256SUMS").read_text().splitlines()
    (release2 / "SHA256SUMS").write_text("\n".join(manifest_lines[:-1]) + "\n")
    assert verify_release(release2)["ok"] is False


def test_layout_rejects_extra_symlinks_and_allows_signatures(tmp_path):
    release = build_release(tmp_path / "release")
    (release / "SHA256SUMS.sig").write_text("signature\n")
    (release / "CyberSnipe-Beta-Linux-x64.tar.gz.sig").write_text("signature\n")
    assert verify_release(release)["ok"] is True
    (release / "unexpected.txt").write_text("extra")
    report = verify_release(release)
    assert report["ok"] is False
    assert any("unexpected release entry" in error for error in report["checks"][1]["errors"])

    release = build_release(tmp_path / "release2")
    victim = release / "CyberSnipe-Beta-Windows-x64.exe"
    backup = tmp_path / "backup.exe"
    backup.write_bytes(victim.read_bytes())
    victim.unlink()
    victim.symlink_to(backup)
    report = verify_release(release)
    assert report["ok"] is False
    assert any("not a regular file" in error or "symlink" in error
               for error in report["checks"][1]["errors"])


def test_build_metadata_consistency(tmp_path):
    release = build_release(tmp_path / "release")
    artifacts = {}
    for name in ARTIFACT_NAMES:
        data = (release / name).read_bytes()
        artifacts[name] = {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}
    metadata = {
        "schema": 1,
        "project": "cybersnipe-desktop-beta",
        "version": "0.4.2",
        "artifacts": artifacts,
        "sources": {
            "release.sha256": "a" * 64,
            "uv.lock": "b" * 64,
            "standalone/native/runtimes.json": "c" * 64,
        },
    }
    (release / "build-metadata.json").write_text(json.dumps(metadata))
    refresh_manifest(release)
    assert verify_release(release)["ok"] is True

    metadata["version"] = "9.9.9"
    (release / "build-metadata.json").write_text(json.dumps(metadata))
    refresh_manifest(release)
    report = verify_release(release)
    assert report["ok"] is False
    assert any("version mismatch" in error for error in report["checks"][-1]["errors"])
    metadata["version"] = "0.4.2"
    (release / "build-metadata.json").write_text(json.dumps(metadata))
    refresh_manifest(release)

    # Metadata must be listed in SHA256SUMS when present.
    manifest_lines = [
        line for line in (release / "SHA256SUMS").read_text().splitlines()
        if not line.endswith("  build-metadata.json")
    ]
    original_manifest = (release / "SHA256SUMS").read_text()
    (release / "SHA256SUMS").write_text("\n".join(manifest_lines) + "\n")
    assert verify_release(release)["ok"] is False
    (release / "SHA256SUMS").write_text(original_manifest)

    metadata["artifacts"]["CyberSnipe-Beta-Mac-Intel.zip"]["bytes"] += 1
    (release / "build-metadata.json").write_text(json.dumps(metadata))
    refresh_manifest(release)
    report = verify_release(release)
    assert report["ok"] is False
    assert any("size mismatch" in error for error in report["checks"][-1]["errors"])

    metadata["artifacts"]["CyberSnipe-Beta-Mac-Intel.zip"]["bytes"] -= 1
    metadata["artifacts"]["CyberSnipe-Beta-Mac-Intel.zip"]["sha256"] = "0" * 64
    (release / "build-metadata.json").write_text(json.dumps(metadata))
    refresh_manifest(release)
    assert verify_release(release)["ok"] is False

    metadata["artifacts"]["CyberSnipe-Beta-Mac-Intel.zip"]["sha256"] = artifacts["CyberSnipe-Beta-Mac-Intel.zip"]["sha256"]
    metadata["artifacts"]["extra.bin"] = {"sha256": "0" * 64, "bytes": 1}
    (release / "build-metadata.json").write_text(json.dumps(metadata))
    refresh_manifest(release)
    assert verify_release(release)["ok"] is False

    (release / "build-metadata.json").write_text("{not json")
    refresh_manifest(release)
    assert verify_release(release)["ok"] is False


def test_windows_pe_architecture_and_bounds(tmp_path):
    release = build_release(tmp_path / "release")
    (release / "CyberSnipe-Beta-Windows-x64.exe").write_bytes(pe_bytes(0xAA64))
    refresh_manifest(release)
    report = verify_release(release)
    assert report["ok"] is False
    assert "Windows executable architecture mismatch" in report["artifacts"]["CyberSnipe-Beta-Windows-x64.exe"]["errors"]

    release = build_release(tmp_path / "release2")
    (release / "CyberSnipe-Beta-Windows-ARM64.exe").write_bytes(pe_bytes(0x8664))
    refresh_manifest(release)
    assert verify_release(release)["ok"] is False

    release = build_release(tmp_path / "release3")
    bad = bytearray(pe_bytes(0x8664, 1024 * 1024 + 512))
    bad[0:2] = b"XX"
    (release / "CyberSnipe-Beta-Windows-x64.exe").write_bytes(bytes(bad))
    refresh_manifest(release)
    report = verify_release(release)
    assert "missing MZ header" in report["artifacts"]["CyberSnipe-Beta-Windows-x64.exe"]["errors"]

    release = build_release(tmp_path / "release4")
    (release / "CyberSnipe-Beta-Windows-x64.exe").write_bytes(pe_bytes(0x8664, 1024 * 1024))
    refresh_manifest(release)
    report = verify_release(release)
    assert "Windows executable is too small" in report["artifacts"]["CyberSnipe-Beta-Windows-x64.exe"]["errors"]


def test_macos_zip_validation(tmp_path):
    release = build_release(tmp_path / "release")
    mac_zip(release / "CyberSnipe-Beta-Mac-Intel.zip", arch="arm64")
    refresh_manifest(release)
    report = verify_release(release)
    assert report["ok"] is False
    assert any("architecture mismatch" in e for e in report["artifacts"]["CyberSnipe-Beta-Mac-Intel.zip"]["errors"])

    release = build_release(tmp_path / "release2")
    bad_plist = plistlib.dumps({"CFBundleName": "CyberSnipe"})
    mac_zip(release / "CyberSnipe-Beta-Mac-Intel.zip", arch="x86_64", plist=bad_plist)
    refresh_manifest(release)
    assert verify_release(release)["ok"] is False

    release = build_release(tmp_path / "release3")
    mac_zip(release / "CyberSnipe-Beta-Mac-Apple-Silicon.zip", arch="arm64",
            payload=payload_zip_bytes(PAYLOAD_MARKERS[:-1]))
    refresh_manifest(release)
    assert verify_release(release)["ok"] is False

    release = build_release(tmp_path / "release4")
    traversal = release / "CyberSnipe-Beta-Mac-Intel.zip"
    write_zip(traversal, [("../escape.txt", b"x", 0o600)])
    refresh_manifest(release)
    report = verify_release(release)
    assert report["ok"] is False
    assert any("unsafe member path" in e or "absolute" in e
               for e in report["artifacts"]["CyberSnipe-Beta-Mac-Intel.zip"]["errors"])

    release = build_release(tmp_path / "release5")
    victim = release / "CyberSnipe-Beta-Mac-Intel.zip"
    with ZipFile(victim, "w", ZIP_DEFLATED) as archive:
        for name, data in [
            ("CyberSnipe.app/Contents/Info.plist", plistlib.dumps({
                "CFBundleName": "CyberSnipe", "CFBundleExecutable": "CyberSnipe",
                "CFBundleIdentifier": "io.github.adhfult.cybersnipe.beta",
                "CFBundleVersion": "0.4.2", "CFBundleShortVersionString": "0.4.2",
             })),
            ("CyberSnipe.app/Contents/MacOS/CyberSnipe", macho_bytes(0x01000007, payload_zip_bytes())),
            ("CyberSnipe.app/Contents/Resources/AppIcon.icns", b"icns" + b"\0" * 16),
        ]:
            archive.writestr(name, data)
        link = ZipInfo("CyberSnipe.app/Contents/link")
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        archive.writestr(link, b"/etc/passwd")
    refresh_manifest(release)
    report = verify_release(release)
    assert report["ok"] is False
    assert any("symlink member" in e for e in report["artifacts"]["CyberSnipe-Beta-Mac-Intel.zip"]["errors"])

    release = build_release(tmp_path / "release6")
    macho_without_payload = macho_bytes(0x01000007, b"")
    write_zip(release / "CyberSnipe-Beta-Mac-Intel.zip", [
        ("CyberSnipe.app/Contents/Info.plist", plistlib.dumps({
            "CFBundleName": "CyberSnipe", "CFBundleExecutable": "CyberSnipe",
            "CFBundleIdentifier": "io.github.adhfult.cybersnipe.beta",
            "CFBundleVersion": "0.4.2", "CFBundleShortVersionString": "0.4.2",
        }), 0o600),
        ("CyberSnipe.app/Contents/MacOS/CyberSnipe", macho_without_payload, 0o755),
        ("CyberSnipe.app/Contents/Resources/AppIcon.icns", b"icns" + b"\0" * 16, 0o600),
    ])
    refresh_manifest(release)
    report = verify_release(release)
    assert any("missing embedded payload" in e for e in report["artifacts"]["CyberSnipe-Beta-Mac-Intel.zip"]["errors"])


def test_linux_tar_validation_and_direct_layout(tmp_path):
    release = build_release(tmp_path / "release")
    (release / "CyberSnipe-Beta-Linux-x64.tar.gz").unlink()
    # Non-executable launcher
    write_tar(release / "CyberSnipe-Beta-Linux-x64.tar.gz", [
        ("CyberSnipe", linux_launcher(), 0o644, tarfile.REGTYPE, None),
    ])
    refresh_manifest(release)
    report = verify_release(release)
    assert any("not executable" in e for e in report["artifacts"]["CyberSnipe-Beta-Linux-x64.tar.gz"]["errors"])

    def make_with_entries(entries):
        release2 = build_release(tmp_path / f"release-{len(list(tmp_path.iterdir()))}")
        (release2 / "CyberSnipe-Beta-Linux-x64.tar.gz").unlink()
        write_tar(release2 / "CyberSnipe-Beta-Linux-x64.tar.gz", entries)
        refresh_manifest(release2)
        return verify_release(release2)

    report = make_with_entries([
        ("CyberSnipe", linux_launcher(), 0o755, tarfile.REGTYPE, None),
        ("../escape", b"x", 0o600, tarfile.REGTYPE, None),
    ])
    assert report["ok"] is False
    assert any("unsafe member path" in e for e in report["artifacts"]["CyberSnipe-Beta-Linux-x64.tar.gz"]["errors"])

    report = make_with_entries([
        ("CyberSnipe", b"x", 0o755, tarfile.SYMTYPE, "target"),
    ])
    assert any("link member" in e for e in report["artifacts"]["CyberSnipe-Beta-Linux-x64.tar.gz"]["errors"])

    report = make_with_entries([
        ("CyberSnipe", b"x", 0o755, tarfile.LNKTYPE, "other"),
    ])
    assert any("link member" in e for e in report["artifacts"]["CyberSnipe-Beta-Linux-x64.tar.gz"]["errors"])

    report = make_with_entries([
        ("CyberSnipe", linux_launcher(payload=payload_zip_bytes(PAYLOAD_MARKERS[:-1])),
         0o755, tarfile.REGTYPE, None),
    ])
    assert any("incomplete Linux bundled runtime" in e
               for e in report["artifacts"]["CyberSnipe-Beta-Linux-x64.tar.gz"]["errors"])

    # Direct bundled layout without an embedded payload is also accepted.
    release = build_release(tmp_path / "direct")
    (release / "CyberSnipe-Beta-Linux-x64.tar.gz").unlink()
    entries = [("CyberSnipe", b"#!/bin/sh\nexit 0\n", 0o755, tarfile.REGTYPE, None)]
    entries.extend((name, b"x", 0o600, tarfile.REGTYPE, None) for name in PAYLOAD_MARKERS)
    write_tar(release / "CyberSnipe-Beta-Linux-x64.tar.gz", entries)
    refresh_manifest(release)
    assert verify_release(release)["ok"] is True


def test_safe_tar_extraction_rejects_links_and_traversal(tmp_path):
    destination = tmp_path / "extract"
    for index, entries in enumerate([
        [("CyberSnipe", b"#!/bin/sh\nexit 0\n", 0o755, tarfile.REGTYPE, None),
         ("link", b"", 0o777, tarfile.SYMTYPE, "/etc/passwd")],
        [("CyberSnipe", b"#!/bin/sh\nexit 0\n", 0o755, tarfile.REGTYPE, None),
         ("hard", b"", 0o777, tarfile.LNKTYPE, "CyberSnipe")],
        [("CyberSnipe", b"#!/bin/sh\nexit 0\n", 0o755, tarfile.REGTYPE, None),
         ("../escape.txt", b"bad", 0o600, tarfile.REGTYPE, None)],
    ]):
        archive = write_tar(tmp_path / f"bad{index}.tar.gz", entries)
        target = destination / str(index)
        with pytest.raises(CheckError):
            safe_extract_linux_tar(archive, target)
        assert not (target / "link").exists()
        assert not (tmp_path / "escape.txt").exists()

    good = write_tar(tmp_path / "good.tar.gz", [
        ("CyberSnipe", b"#!/bin/sh\necho ok\n", 0o755, tarfile.REGTYPE, None),
        ("sub/data.txt", b"payload", 0o600, tarfile.REGTYPE, None),
    ])
    target = tmp_path / "good"
    safe_extract_linux_tar(good, target)
    assert (target / "CyberSnipe").read_bytes() == b"#!/bin/sh\necho ok\n"
    assert (target / "CyberSnipe").stat().st_mode & 0o111
    assert (target / "sub/data.txt").read_text() == "payload"


def execution_script(behavior="ok"):
    if behavior == "ok":
        body = """#!/bin/sh
set -eu
case "${OPENAI_API_KEY:-}" in "") ;; *) echo leaked >&2; exit 9;; esac
[ -n "${HOME:-}" ] && [ -d "$HOME" ]
[ -d "${TMPDIR:-}" ] && [ -d "${XDG_CONFIG_HOME:-}" ] && [ -d "${XDG_CACHE_HOME:-}" ]
[ -n "${BOUNTY_WORKSPACE:-}" ]
case "$1" in
  --self-test) printf 'self-test ok\\n'; exit 0 ;;
  --help) printf 'usage: CyberSnipe\\n'; exit 0 ;;
  *) exit 2 ;;
esac
"""
    elif behavior == "fail":
        body = """#!/bin/sh
case "$1" in
  --self-test) echo failed >&2; exit 3 ;;
  --help) echo "usage: CyberSnipe"; exit 0 ;;
  *) exit 2 ;;
esac
"""
    else:
        body = """#!/bin/sh
sleep 5
exit 0
"""
    return body.encode()


def test_execute_linux_success_isolation(tmp_path, monkeypatch):
    release = build_release(tmp_path / "release")
    (release / "CyberSnipe-Beta-Linux-x64.tar.gz").unlink()
    write_tar(release / "CyberSnipe-Beta-Linux-x64.tar.gz", [
        ("CyberSnipe", linux_launcher(execution_script("ok")), 0o755, tarfile.REGTYPE, None),
    ])
    refresh_manifest(release)
    monkeypatch.setenv("OPENAI_API_KEY", "must-not-leak")
    report = verify_release(release, execute_linux=True, timeout=5)
    assert report["ok"] is True
    execution = report["execution"]
    assert execution["requested"] is True and execution["ok"] is True
    assert set(execution["commands"]) == {"self_test", "help"}
    assert all(item["exit_code"] == 0 for item in execution["commands"].values())
    assert execution["commands"]["self_test"]["stdout_bytes"] > 0
    text = json.dumps(report)
    assert "must-not-leak" not in text
    assert "self-test ok" not in text


def test_execute_linux_failure_and_timeout(tmp_path):
    def run(behavior, timeout):
        root = tmp_path / behavior
        release = build_release(root / "release")
        (release / "CyberSnipe-Beta-Linux-x64.tar.gz").unlink()
        write_tar(release / "CyberSnipe-Beta-Linux-x64.tar.gz", [
            ("CyberSnipe", linux_launcher(execution_script(behavior)), 0o755, tarfile.REGTYPE, None),
        ])
        refresh_manifest(release)
        return verify_release(release, execute_linux=True, timeout=timeout)

    failed = run("fail", 5)
    assert failed["ok"] is False
    assert failed["execution"]["ok"] is False
    assert failed["execution"]["commands"]["self_test"]["exit_code"] == 3
    assert failed["execution"]["commands"]["help"]["ok"] is True

    started = time.monotonic()
    timed_out = run("slow", 0.4)
    assert time.monotonic() - started < 4
    assert timed_out["ok"] is False
    assert timed_out["execution"]["commands"]["self_test"]["timed_out"] is True
    assert timed_out["execution"]["commands"]["self_test"]["ok"] is False
