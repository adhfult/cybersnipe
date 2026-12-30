"""Count potential privacy issues without printing file contents, names or identities."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import subprocess

from tools.export_bundle import FONT, ROOT, check_privacy


def _git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT, stderr=subprocess.DEVNULL)


def _scan(data, python=False):
    if data.startswith(b"wOF2"):
        try:
            check_privacy(FONT, data)
        except ValueError:
            return "unrecognized font"
        return None
    try:
        check_privacy("sample.py" if python else "sample.md", data)
    except ValueError as exc:
        return str(exc)
    if re.search(rb"(?im)^\s*(?:channel_id|chat_id|phone|recipient)\s*[:=]\s*['\"]?[+-]?\d{7,}", data):
        return "possible contact identifier"
    return None


# Exact file and finding pairs from the checkout review. Keep the raw finding
# counts visible. Any byte change, rename or new category reopens the review.
# This table does not apply to history, source exports or Gitleaks.
_REVIEWED = {
    # A sandbox cache path and an example API route resemble home directories.
    "profiles/bounty-reviewer/skills/security/bounty-case-review-triage/SKILL.md":
        ("09c4307abbee0276c82e17a19bc32ecad1b9ee4c3e12468c479c42ef6a448ca3", "home directory"),
    "profiles/bounty-submitter/skills/report-writing/SKILL.md":
        ("772d23f7d4e0a670657425b1dc0ac4e3d3de7d189191721c2347121d5ff145f1", "home directory"),
    # Two URL rejection cases and synthetic email strings in mocked responses.
    "tests/test_browser_cdp_scope_e2e.py":
        ("efc7ca9b2f99cfed48d38708ae8fc4698ea4d6f2d30a9fb50b3112ed52e51533", "embedded URL credentials"),
    "tests/test_registry_guard.py":
        ("d920b155ac85440ea5514b4020d0c196468f3ca14d47ba81d34fd65ecddb4b5e", "embedded URL credentials"),
    "tests/test_discovery_and_sdks.py":
        ("5cf7fba756a2b0d239c69edd7a1a01b2c2954c4c9905c8896975067950244f10", "personal email"),
}


# Reviewed screenshots and app artwork are repository-only. No binary
# exception is added to the release exporter or the historical scan.
_REVIEWED_IMAGES = {
    ".github/assets/cases.png": "696a86bfcbe9fffb71f6a747ebcd9d2638102cfeb79dba0b5dc68baea30027a6",
    ".github/assets/logo.png": "18b1d4b0bcad7c55a459363a3942fe8be0458545aee912461897942ae8b81222",
    ".github/assets/review-light.png": "223c05c56f8f01543a2f7f299f963cc9d6a1596f7b2ef6528a4690037a46e938",
    ".github/assets/review.png": "aa4341a67e9e3a8fd109ae6bfbc3756e646e96d6f69fe05880dedd80746d7201",
    ".github/assets/welcome.png": "5e36fff9da6fb7c3daf8c71ba95cbfd44c601141da42ce9327343b033c57cf8b",
}


def _reviewed(name, data, finding):
    if finding == "non-text release file":
        return _REVIEWED_IMAGES.get(name) == hashlib.sha256(data).hexdigest()
    if name not in _REVIEWED:
        return False
    digest, category = _REVIEWED[name]
    return (finding == f"possible {category} in release content"
            and hashlib.sha256(data).hexdigest() == digest)


def checkout():
    flags, reviewed = Counter(), Counter()
    count = 0
    for raw in _git("ls-files", "-co", "--exclude-standard", "-z").split(b"\0"):
        path = ROOT / raw.decode("utf-8", errors="surrogateescape")
        if not raw:
            continue
        count += 1
        if path.is_symlink() or not path.is_file() or path.resolve() != path:
            flags["unreviewed link or special file"] += 1
            continue
        content = path.read_bytes()
        finding = _scan(content if raw == FONT.encode() else raw + b"\n" + content,
                        path.suffix == ".py")
        if finding:
            flags[finding] += 1
            if _reviewed(raw.decode("utf-8", "surrogateescape"), content, finding):
                reviewed[finding] += 1
    return {"files": count, "flags": flags, "reviewed": reviewed, "unreviewed": flags - reviewed}


def history():
    objects = _git("rev-list", "--objects", "--all", "--no-object-names")
    flags, counts = Counter(), Counter()
    with subprocess.Popen(["git", "cat-file", "--batch"], cwd=ROOT, stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as proc:
        for oid in objects.splitlines():
            proc.stdin.write(oid + b"\n")
            proc.stdin.flush()
            _, kind, size = proc.stdout.readline().split()
            data = proc.stdout.read(int(size))
            if proc.stdout.read(1) != b"\n":
                raise ValueError("incomplete Git object")
            if kind == b"commit":
                data = data.partition(b"\n\n")[2]  # Exclude author metadata.
            elif kind != b"blob":
                continue
            counts[kind.decode()] += 1
            finding = _scan(data)
            if finding:
                flags[finding] += 1
        proc.stdin.close()
        if proc.wait():
            raise ValueError("incomplete object scan")
    return {"objects": counts, "flags": flags,
            "shallow": _git("rev-parse", "--is-shallow-repository").strip() == b"true"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-current", action="store_true",
                        help="Check the checkout only and fail on any unreviewed finding")
    args = parser.parse_args()
    current = checkout()
    report = {"current": current}
    if not args.check_current:
        report["reachable_history"] = history()
    print(json.dumps(report, indent=2))
    if args.check_current and current["unreviewed"]:
        raise SystemExit(1)
