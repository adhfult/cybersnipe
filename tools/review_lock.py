"""Check registry sources, hashes and license coverage before installing dependencies."""

import json
from pathlib import Path
import re
import tomllib


def review(root):
    project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    packages = tomllib.loads((root / "uv.lock").read_text(encoding="utf-8"))["package"]
    notes = json.loads((root / "docs/locked-licenses.json").read_bytes())
    counts = {"components": 0, "distributions": 0, "classifier_only": 0}
    found_project = False
    for package in packages:
        if package["name"] == project["name"]:
            if found_project or package["version"] != project["version"] or package["source"] != {"editable": "."}:
                raise ValueError("invalid project record")
            found_project = True
            continue
        if package["source"] != {"registry": "https://pypi.org/simple"}:
            raise ValueError("unapproved registry")
        key = package["name"] + "==" + package["version"]
        note = notes.pop(key, None)
        if not note or not (note.get("expression") or note.get("name")):
            raise ValueError("missing dependency review")
        counts["classifier_only"] += note["source"] == "classifier"
        counts["components"] += 1
        files = list(package.get("wheels", []))
        if note["source"] == "wheel" and note["hash"] not in {f["hash"] for f in files}:
            raise ValueError("license evidence mismatch")
        if "sdist" in package:
            files.append(package["sdist"])
        if not files:
            raise ValueError("missing distribution")
        for artifact in files:
            if (not re.fullmatch(r"https://files\.pythonhosted\.org/packages/[A-Za-z0-9_./%+-]+", artifact["url"])
                    or not re.fullmatch(r"sha256:[0-9a-f]{64}", artifact["hash"])):
                raise ValueError("unreviewed artifact URL or digest")
            counts["distributions"] += 1
    if notes or not found_project:
        raise ValueError("unmatched dependency records")
    return counts


if __name__ == "__main__":
    print(json.dumps(review(Path(__file__).resolve().parents[1]), sort_keys=True))
