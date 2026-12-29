"""Exercise reviewed files only, in an independent Linux environment per Python version."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

from tools.export_bundle import ROOT, release_files
from tools.release_audit import save_reports
from tools.review_lock import review


def exercise(files, version):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for name, data in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        review(root)
        env = dict(os.environ, UV_PROJECT_ENVIRONMENT=str(root / ".venv"),
                   UV_OFFLINE="1", UV_PYTHON_DOWNLOADS="never", PYTHONNOUSERSITE="1")
        for key in ("PYTHONHOME", "PYTHONPATH", "VIRTUAL_ENV", "UV_PYTHON"):
            env.pop(key, None)
        subprocess.run(["uv", "sync", "--locked", "--offline", "--quiet", "--python", version,
                        "--extra", "dev", "--no-install-project"], cwd=root, env=env, check=True)
        subprocess.run(["bash", "tools/check_offline.sh", "--output", "reports"],
                       cwd=root, env=env, check=True)
        report = json.loads((root / "reports/build-metadata.json").read_bytes())
        if not report["python"].startswith(version + "."):
            raise ValueError("unexpected Python interpreter")
        report["sbom_sha256"] = hashlib.sha256((root / "reports/sbom.cdx.json").read_bytes()).hexdigest()
        return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="save results to a new directory")
    args = parser.parse_args()
    files = dict(release_files(ROOT))
    results = {}
    for version in ("3.11", "3.12", "3.13", "3.14"):
        print(f"Checking CPython {version}", flush=True)
        results[version] = exercise(files, version)
    if args.output:
        save_reports(args.output, {"compatibility.json": results})
    print("Offline checks passed for", ", ".join(results))


if __name__ == "__main__":
    main()
