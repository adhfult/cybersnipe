"""Exercise the standalone Go checker with portable Python exports."""

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess

import pytest

from bounty_hunter.case_projects import record
from bounty_hunter.case_recovery import sidecar, write_backup
from bounty_hunter.local_cases import SAMPLES


@pytest.fixture(scope="module")
def checker(tmp_path_factory):
    go = shutil.which("go")
    if not go:
        pytest.skip("standalone backup checker requires Go 1.27 or newer")
    env = dict(os.environ, GOTOOLCHAIN="local", GOPROXY="off", GOSUMDB="off", GOENV="off",
               GOFLAGS="", GOWORK="off", CGO_ENABLED="0", GOMAXPROCS="2")
    version = subprocess.run([go, "version"], env=env, capture_output=True, text=True, timeout=15)
    match = re.search(r"\bgo(\d+)\.(\d+)", version.stdout)
    if version.returncode or not match or tuple(map(int, match.groups())) < (1, 27):
        pytest.skip("standalone backup checker requires Go 1.27 or newer")
    directory = tmp_path_factory.mktemp("checker")
    binary = directory / ("check-backup.exe" if os.name == "nt" else "check-backup")
    source = Path(__file__).resolve().parents[1] / "tools" / "verify_case_backup.go"
    subprocess.run([go, "build", "-trimpath", "-buildvcs=false", "-o", binary, source],
                   cwd=directory, env=env, check=True, timeout=180)
    return binary


@pytest.fixture
def backup(tmp_path):
    path = tmp_path / "private project.json"
    items = [dict(fields=sample, tags=["monthly"], notes="Private notes · 東京", history=[])
             for sample in SAMPLES]
    record(items[0])
    record(items[0])
    record(items[1])
    return path, write_backup(path, items)


def check(binary, path, digest, expected):
    result = subprocess.run([binary, "-expect", digest, path], cwd=path.parent, capture_output=True,
                            text=True, timeout=10)
    assert result.returncode == expected, result.stderr
    assert all(value not in result.stdout + result.stderr
               for value in ("Private notes", path.name, SAMPLES[0]["title"], digest))
    return result


def replace_pair(path, data):
    digest = hashlib.sha256(data).hexdigest()
    path.write_bytes(data)
    sidecar(path).write_bytes((digest + "\n").encode("ascii"))
    return digest


def test_checker_reads_python_export_without_writing_or_disclosing_values(checker, backup):
    path, digest = backup
    before = {file: file.read_bytes() for file in path.parent.iterdir()}
    result = check(checker, path, digest, 0)
    assert "Cases 3. Comparisons 3." in result.stdout
    assert not result.stderr
    assert {file: file.read_bytes() for file in path.parent.iterdir()} == before


def test_replaced_project_and_sidecar_still_need_original_digest(checker, backup):
    path, trusted = backup
    project = json.loads(path.read_bytes())
    project["cases"][0]["notes"] = "Changed"
    replacement = replace_pair(path, json.dumps(project).encode())
    check(checker, path, replacement, 0)
    assert "digest" in check(checker, path, trusted, 1).stderr


def test_portable_export_normalizes_alternate_iso_times(checker, tmp_path):
    path = tmp_path / "imported.json"
    history = [{"fields": SAMPLES[0], "time": "2026-11-01 01:00:00+02:00"}]
    digest = write_backup(path, [dict(fields=SAMPLES[0], tags=[], notes="", history=history)])
    assert b"2026-10-31T23:00:00+00:00" in path.read_bytes()
    check(checker, path, digest, 0)


def test_wrong_sidecar_fails_even_when_external_digest_matches(checker, backup):
    path, trusted = backup
    sidecar(path).write_bytes(b"0" * 64 + b"\n")
    check(checker, path, trusted, 1)


@pytest.mark.parametrize("invalid", ["version", "unexpected decision", "missing field", "history", "duplicate"])
def test_matching_checksums_cannot_override_invalid_structure(checker, backup, invalid):
    path, _ = backup
    project = json.loads(path.read_bytes())
    case = project["cases"][0]
    if invalid == "version":
        project["format"] = "cybersnipe-project-99"
    elif invalid == "unexpected decision":
        case["review"] = {"accepted": True}
    elif invalid == "missing field":
        del case["fields"]["scope"]
    elif invalid == "history":
        case["history"][0]["time"] = "not a timestamp"
    data = json.dumps(project).encode()
    if invalid == "duplicate":
        data = b'{"format":"cybersnipe-project-1",' + data[1:]
    digest = replace_pair(path, data)
    assert "structure" in check(checker, path, digest, 1).stderr
