"""Check local release integrity without retaining or publishing installable artifacts."""

import argparse
import hashlib
from importlib.metadata import version
import json
import os
from pathlib import Path
import platform
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import tomllib

from tools.check_wheel import verify
from tools.export_bundle import ROOT, export, release_files


def digest(data):
    return hashlib.sha256(data).hexdigest()


def inventory(bom, files):
    """Bind uv's full graph to the reviewed lock, artifact hashes and license notes."""
    if (bom["bomFormat"], bom["specVersion"]) != ("CycloneDX", "1.5"):
        raise ValueError("unexpected inventory format")
    bom.pop("serialNumber", None)
    bom["metadata"].pop("timestamp", None)
    root = bom["metadata"]["component"]
    project = tomllib.loads(files["pyproject.toml"].decode())["project"]
    if any(root[key] != project[key] for key in ("name", "version")):
        raise ValueError("unexpected inventory root")
    root["licenses"] = [{"expression": project["license"]}]
    licenses = json.loads(files["docs/locked-licenses.json"])
    pending = {(item["name"], item["version"]): item for item in bom["components"]}
    if len(pending) != len(bom["components"]):
        raise ValueError("duplicate inventory component")
    count = 0
    found_root = False
    for package in tomllib.loads(files["uv.lock"].decode())["package"]:
        key = package["name"], package["version"]
        if key == (root["name"], root["version"]):
            if found_root or package["source"] != {"editable": "."}:
                raise ValueError("unexpected lockfile root")
            found_root = True
            continue
        if package["source"] != {"registry": "https://pypi.org/simple"}:
            raise ValueError("unreviewed dependency origin")
        item = pending.pop(key, None)
        note = licenses.pop("==".join(key), None)
        if not item or not note:
            raise ValueError("missing component or license review")
        artifacts = package.get("wheels", []) + ([package["sdist"]] if "sdist" in package else [])
        locked = {(a["url"], a["hash"]) for a in artifacts}
        refs = item["externalReferences"]
        found = {(r["url"], "sha256:" + h["content"]) for r in refs if r["type"] == "distribution"
                 for h in r["hashes"] if h["alg"] == "SHA-256"}
        if (not locked or locked != found or len(found) != len(refs)
                or any(len(ref["hashes"]) != 1 for ref in refs)):
            raise ValueError("distribution references differ from uv.lock")
        count += len(locked)
        if note["source"] not in {"wheel", "classifier", "license", "license_expression"}:
            raise ValueError("unreviewed license source")
        if note["source"] == "wheel" and note["hash"] not in {w["hash"] for w in package.get("wheels", [])}:
            raise ValueError("license evidence does not match this version")
        item["licenses"] = ([{"expression": note["expression"]}] if note.get("expression")
                            else [{"license": {"name": note["name"]}}])
    if not found_root:
        raise ValueError("missing lockfile root")
    if pending or licenses:
        raise ValueError("stale inventory or license notes")
    refs = {item["bom-ref"] for item in [root, *bom["components"]]}
    edges = bom["dependencies"]
    if (len(refs) != len(bom["components"]) + 1 or len(edges) != len(refs)
            or {d["ref"] for d in edges} != refs
            or any(set(d.get("dependsOn", [])) - refs for d in edges)):
        raise ValueError("inconsistent inventory references")
    return count


def build(folder, files):
    folder.mkdir()
    archive = export(ROOT, folder)
    with tarfile.open(archive) as bundle:
        remaining = {"bounty-pipeline/" + name: data for name, data in files.items()}
        for member in bundle:
            if not member.isfile() or remaining.pop(member.name, None) != bundle.extractfile(member).read():
                raise ValueError("unexpected source archive entry")
        if remaining:
            raise ValueError("incomplete source archive")
    source = folder / "source"
    for name, data in files.items():
        if name.startswith("src/") or name in {"pyproject.toml", "README.md", "LICENSE"}:
            path = source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
    subprocess.run(["uv", "build", "--quiet", "--offline", "--no-build-isolation", "--wheel",
                    "--python", sys.executable, "--out-dir", folder, source],
                   env=dict(os.environ, SOURCE_DATE_EPOCH="1704067200"),
                   stdout=subprocess.DEVNULL, check=True)
    wheel, = folder.glob("*.whl")
    return archive, wheel


def save_reports(output, reports):
    output.mkdir(parents=True, exist_ok=False)
    checksums = []
    for name, report in reports.items():
        data = (json.dumps(report, sort_keys=True, indent=2) + "\n").encode()
        (output / name).write_bytes(data)
        checksums.append(f"{digest(data)}  {name}\n")
    (output / "SHA256SUMS").write_text("".join(checksums))


def audit(output):
    files = dict(release_files(ROOT))
    bom = json.loads(subprocess.check_output(
        ["uv", "export", "--offline", "--locked", "--all-extras", "--format", "cyclonedx1.5"], cwd=ROOT))
    count = inventory(bom, files)
    with tempfile.TemporaryDirectory() as tmp:
        first = build(Path(tmp) / "first", files)
        second = build(Path(tmp) / "second", files)
        for a, b in zip(first, second, strict=True):
            if a.name != b.name or a.read_bytes() != b.read_bytes():
                raise ValueError("builds differ")
        verify(first[1], files)
        report = {
            "project": bom["metadata"]["component"]["name"],
            "version": bom["metadata"]["component"]["version"],
            "python": platform.python_version(), "sqlite": sqlite3.sqlite_version,
            "platform": platform.system(), "architecture": platform.machine(),
            "uv": subprocess.check_output(["uv", "--version"], text=True).split()[1],
            "build_tools": {name: version(name) for name in ("setuptools", "wheel")},
            "manifest_sha256": digest(files["release.sha256"]), "lock_sha256": digest(files["uv.lock"]),
            "reviewed_files": len(files) - 1, "components": len(bom["components"]),
            "distributions": count, "identical_builds": 2,
            "artifacts": {p.name: {"sha256": digest(p.read_bytes()), "bytes": p.stat().st_size}
                          for p in first},
        }
    if output:
        save_reports(output, {"sbom.cdx.json": bom, "build-metadata.json": report})
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="write checksums and reports to a new directory")
    args = parser.parse_args()
    print(json.dumps(audit(args.output), sort_keys=True))
