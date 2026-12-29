"""Build an independent local-only maintenance wheel from reviewed source files."""

import argparse
from email.parser import BytesParser
import hashlib
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import tomllib
from zipfile import ZipFile

from tools.export_bundle import ROOT, release_files
from tools.inventory import MAINTENANCE_MODULES


def sources(files):
    """Use a separate import namespace so both distributions can coexist."""
    project = files["standalone/pyproject.toml"]
    version = tomllib.loads(project.decode())["project"]["version"]
    if version != tomllib.loads(files["pyproject.toml"].decode())["project"]["version"]:
        raise ValueError("inconsistent package versions")
    data = {"pyproject.toml": project, "LICENSE": files["LICENSE"]}
    target = "src/workspace_care/"
    data[target + "__init__.py"] = f'__version__ = "{version}"\n'.encode()
    data[target + "core/__init__.py"] = b""
    for module in sorted(MAINTENANCE_MODULES - {"bounty_hunter"}):
        name = module.removeprefix("bounty_hunter.").replace(".", "/") + ".py"
        data[target + name] = files["src/bounty_hunter/" + name]
    for name in ("defaults/pipeline.example.json", "dashboard.css", "dashboard.svg", "geist.woff2", "Geist-OFL.md"):
        data[target + name] = files["src/bounty_hunter/" + name]
    return data


def build(root, data):
    for name, blob in data.items():
        path = root / "source" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(blob)
    subprocess.run(["uv", "build", "--offline", "--no-build-isolation", "--quiet", "--wheel",
                    "--python", sys.executable, "--out-dir", root, root / "source"],
                   check=True, env=dict(os.environ, SOURCE_DATE_EPOCH="1704067200"))
    wheel, = root.glob("*.whl")
    with ZipFile(wheel) as archive:
        expected = {k[4:]: v for k, v in data.items() if k.startswith("src/")}
        meta, = [n for n in archive.namelist() if n.endswith(".dist-info/METADATA")]
        prefix = meta.removesuffix("METADATA")
        extras = {"METADATA", "WHEEL", "entry_points.txt", "RECORD", "top_level.txt", "licenses/LICENSE"}
        if sorted(archive.namelist()) != sorted([*expected, *(prefix + x for x in extras)]):
            raise ValueError("unexpected wheel layout")
        if any(archive.read(name) != content for name, content in expected.items()):
            raise ValueError("incorrect source bytes")
        info = BytesParser().parsebytes(archive.read(meta))
        if info["Name"] != "workspace-care" or info.get_all("Requires-Dist"):
            raise ValueError("unexpected package or dependency")
    return wheel


def smoke(wheel, root):
    venv = root / "check"
    subprocess.run(["uv", "venv", "--offline", "--quiet", "--python", sys.executable, venv], check=True)
    python = venv / "bin/python"
    cmd = python.with_name("workspace-care")
    env = {k: v for k, v in os.environ.items() if k not in {"PYTHONPATH", "PYTHONHOME", "BOUNTY_WORKSPACE"}}
    workspace = root / "portable workspace"
    workspace.mkdir()
    for repeat in (False, True):
        subprocess.run(["uv", "pip", "install", "--offline", "--quiet", "--no-deps", "--python", python,
                        *(["--reinstall"] if repeat else []), wheel], check=True, cwd=root)
        subprocess.run([python, "-I", "-c", "import importlib.util as u; assert not u.find_spec('bounty_hunter')"],
                       check=True, cwd=root)
        subprocess.run([cmd, "doctor", "--json"], cwd=root, env=env, check=True,
                       stdout=subprocess.DEVNULL)
        if not repeat:
            subprocess.run([cmd, "configure", "--workspace", workspace, "--apply", "--json"],
                           env=env, cwd=root, check=True, stdout=subprocess.DEVNULL)
        subprocess.run([cmd, "tick", "--workspace", workspace, "--json"], cwd=root,
                       stdout=subprocess.DEVNULL, env=env, check=True)
        subprocess.run([cmd, "status", "--workspace", workspace, "--json"], cwd=root,
                       stdout=subprocess.DEVNULL, env=env, check=True)
    subprocess.run(["uv", "pip", "uninstall", "--quiet", "--offline", "--python", python, "workspace-care"],
                   check=True, cwd=root)
    if not (workspace / "state/maintenance-plan.json").is_file():
        raise RuntimeError("uninstall changed workspace settings")
    if cmd.exists():
        raise ValueError("entry point left behind after uninstall")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="new directory for wheel and checksums")
    args = parser.parse_args()
    data = sources(dict(release_files(ROOT)))
    with TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        first, second = [build(root / tag, data) for tag in ("a", "b")]
        content = first.read_bytes()
        if first.name != second.name or content != second.read_bytes():
            raise ValueError("inconsistent maintenance builds")
        smoke(first, root)
        digest = hashlib.sha256(content).hexdigest()
        if args.output:
            args.output.mkdir(parents=True, exist_ok=False)
            (args.output / first.name).write_bytes(content)
            (args.output / "SHA256SUMS").write_text(f"{digest}  {first.name}\n")
        print("Independent maintenance wheel verified", first.name, digest)


if __name__ == "__main__":
    main()
