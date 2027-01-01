"""Release packaging accepts the top-level launchers with safe executable modes."""

import hashlib
from pathlib import Path
import tarfile

import pytest

from tools.export_bundle import _check_path, check_privacy, export


def test_top_level_launchers_are_reviewed_release_paths():
    _check_path("CyberSnipe")
    _check_path("CyberSnipe.cmd")
    check_privacy("CyberSnipe", b"#!/bin/sh\nexec python -m bounty_hunter.cli \"$@\"\n")
    check_privacy("CyberSnipe.cmd", b"@echo off\r\npython -m bounty_hunter.cli %*\r\n")
    for name in ("launcher", "tools/launcher", "CyberSnipe.exe", "config/CyberSnipe"):
        with pytest.raises(ValueError):
            _check_path(name)


def test_source_export_marks_only_posix_launchers_executable(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    files = {
        "CyberSnipe": b"#!/bin/sh\nexit 0\n",
        "CyberSnipe.cmd": b"@echo off\r\nexit /b 0\r\n",
        "scripts/helper.sh": b"#!/bin/sh\nexit 0\n",
        "docs/readme.md": b"readme\n",
    }
    lines = []
    for name, data in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        lines.append(f"{hashlib.sha256(data).hexdigest()}  {name}\n")
    manifest = root / "release.sha256"
    manifest.write_text("".join(lines), encoding="utf-8")
    archive = export(root, tmp_path / "out")
    with tarfile.open(archive) as bundle:
        modes = {member.name.removeprefix("bounty-pipeline/"): member.mode for member in bundle}
    assert modes == {
        "CyberSnipe": 0o755,
        "CyberSnipe.cmd": 0o644,
        "scripts/helper.sh": 0o755,
        "docs/readme.md": 0o644,
        "release.sha256": 0o644,
    }
