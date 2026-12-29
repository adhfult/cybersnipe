"""Install a release wheel offline and verify its safety resources outside the source tree."""

import base64
import configparser
import csv
from email.parser import BytesParser
import hashlib
import io
import json
import os
import stat
import tomllib
from pathlib import Path
import subprocess
import sys
import tempfile
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
CHECK = """
from pathlib import Path
from bounty_hunter.core.config import load_workspace_config
from bounty_hunter.core.prompts import PromptComposer

config = load_workspace_config(Path.cwd())
if config.sources["pipeline"] != "package:pipeline.example.json":
    raise RuntimeError("package defaults missing")
settings = config.pipeline["pipeline"]
if (settings["dispatch_enabled"], settings["cron_paused"], settings["allow_active_testing_default"]) != (False, True, False):
    raise RuntimeError("unsafe package defaults")
composer = PromptComposer(workspace=Path.cwd())
for name in ("submitter", "reviewer", "second_opinion"):
    if composer.compose(name).layers[0].source == "builtin:fallback":
        raise RuntimeError("missing safety contract")
"""


MAKE_FIXTURE = """
from contextlib import closing
from pathlib import Path
import sqlite3
from bounty_hunter.core.migrations import migrate

Path("state").mkdir()
with closing(sqlite3.connect("state/pipeline.db")) as db:
    migrate(db)
"""


def check_contents(wheel, files):
    project = tomllib.loads(files["pyproject.toml"].decode())["project"]
    info = project["name"].replace("-", "_") + "-" + project["version"] + ".dist-info/"
    expected = {name[4:]: data for name, data in files.items() if name.startswith("src/")}
    resources = {name for name in expected if not name.endswith(".py")}
    prompts = {"bounty_hunter/roles/prompts/" + p.name
               for p in (ROOT / "src/bounty_hunter/roles/prompts").glob("*.md")}
    assets = {"dashboard.css", "dashboard.svg", "geist.woff2", "Geist-OFL.md", "defaults/pipeline.example.json"}
    if resources != prompts | {"bounty_hunter/" + name for name in assets}:
        raise ValueError("unexpected wheel resources or missing safety contracts")
    expected[info + "licenses/LICENSE"] = files["LICENSE"]
    others = {"METADATA", "WHEEL", "entry_points.txt", "top_level.txt", "RECORD"}
    allowed = set(expected) | {info + name for name in others}
    with ZipFile(wheel) as archive:
        if (set(archive.namelist()) != allowed or len(archive.namelist()) != len(allowed)
                or any(stat.S_ISLNK(entry.external_attr >> 16) for entry in archive.infolist())):
            raise ValueError("unexpected wheel layout")
        for name, data in expected.items():
            if archive.read(name) != data:
                raise ValueError("wheel file differs from reviewed source")
        metadata = BytesParser().parsebytes(archive.read(info + "METADATA"))
        if any(metadata.get_all(key) != [project[key.lower()]] for key in ("Name", "Version")):
            raise ValueError("incorrect wheel identity")
        entry_points = configparser.ConfigParser(interpolation=None)
        entry_points.optionxform = str
        entry_points.read_string(archive.read(info + "entry_points.txt").decode())
        if (entry_points.sections() != ["console_scripts"]
                or dict(entry_points["console_scripts"]) != project["scripts"]):
            raise ValueError("incorrect console scripts")
        record = info + "RECORD"
        rows = csv.reader(io.StringIO(archive.read(record).decode()))
        for name, digest, size in rows:
            if name not in allowed:
                raise ValueError("unknown or duplicate RECORD entry")
            allowed.remove(name)
            if name == record:
                expected_digest, expected_size = "", ""
            else:
                data = archive.read(name)
                encoded = base64.urlsafe_b64encode(hashlib.sha256(data).digest())
                expected_digest, expected_size = "sha256=" + encoded.decode().rstrip("="), str(len(data))
            if (digest, size) != (expected_digest, expected_size):
                raise ValueError("invalid wheel RECORD")
        if allowed:
            raise ValueError("incomplete wheel RECORD")


def verify(wheel, files):
    check_contents(wheel, files)
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["uv", "venv", "--offline", "--python", sys.executable, "venv"], cwd=tmp, check=True)
        python = Path(tmp) / "venv/bin/python"
        subprocess.run(["uv", "pip", "install", "--offline", "--no-deps", "--python", python,
                        wheel.resolve()], cwd=tmp, check=True)
        subprocess.run([python, "-I", "-c", CHECK], cwd=tmp, check=True)
        env = {k: v for k, v in os.environ.items() if k not in {"PYTHONPATH", "PYTHONHOME"}}

        def run_cli(*args):
            result = subprocess.check_output(
                [python.with_name("bounty-maintenance"), *args, "--json"], cwd=tmp, env=env, timeout=30,
            )
            return json.loads(result)

        subprocess.run([python, "-I", "-c", (
            "from pathlib import Path; from bounty_hunter.dashboard import make_server; "
            "from secrets import token_urlsafe; "
            "server = make_server(Path.cwd(), 0, None, token_urlsafe(32)); server.server_close()"
        )], cwd=tmp, check=True)
        report = run_cli("status", "--workspace", tmp)
        if not report["healthy"] or report["configuration"]["providers"]["declared"]:
            raise RuntimeError("unexpected clean installation health")
        subprocess.run([python, "-I", "-c", MAKE_FIXTURE], cwd=tmp, check=True)
        run_cli("backup", "state/pipeline.db", "snapshot.db")
        drill = run_cli("checkup", "--workspace", tmp, "--backup", "snapshot.db", "--max-age-hours", "1")
        if not drill["healthy"] or drill["recovery"]["state"] != "verified":
            raise RuntimeError("installed recovery drill failed")
        run_cli("schedule", "--workspace", tmp)
        if len(run_cli("history", "--workspace", tmp)["samples"]) != 1:
            raise RuntimeError("installed maintenance history missing")
    print("Installed wheel safety resources and maintenance entry point verified")


if __name__ == "__main__":
    if __package__:
        from .export_bundle import release_files
    else:
        from export_bundle import release_files
    verify(Path(sys.argv[1]), dict(release_files(ROOT)))
