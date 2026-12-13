"""Fix packet verification and repository fixability scoring.

Combines ``fix_guard`` (validating ``fix.json``, ``fix.patch``, and ``fix-test/``
with before/after exit-code proof) and ``fixability`` (tree-based scoring across
Python, Node, Go, Ruby, Rust, Solidity/Foundry, PHP, and Java).
Pure Python stdlib; zero Hermes imports.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
from pathlib import Path
from typing import Any, Iterable

FIX_NAME = "fix.json"
PATCH_NAME = "fix.patch"
TEST_DIR = "fix-test"
REQUIRED = {
    "finding_id",
    "pinned_ref",
    "files_changed",
    "rationale",
    "before",
    "after",
    "test_command",
}
_MOVING_REFS = frozenset({"master", "main", "head", "latest"})

_GENERATED = re.compile(
    r"(^|/)(compiled|dist|build|out|vendor|vendored|node_modules|third_party|thirdparty|"
    r"externals|generated|gen|__generated__|\.next|coverage)(/|$)",
    re.I,
)
_GENERATED_FILE = re.compile(
    r"(\.min\.js|\.bundle\.js|\.chunk\.js|\.map|\.pb\.go|_pb2\.py|\.generated\.\w+|"
    r"\.g\.dart|\.designer\.cs)$",
    re.I,
)

_BUILDABLE: dict[str, str] = {
    ".py": "python",
    ".js": "node",
    ".mjs": "node",
    ".cjs": "node",
    ".ts": "node",
    ".tsx": "node",
    ".jsx": "node",
    ".go": "go",
    ".rb": "ruby",
    ".rs": "rust",
    ".sol": "solidity",
    ".php": "php",
    ".java": "java",
    ".kt": "kotlin",
    ".c": "c",
    ".cc": "c",
    ".cpp": "c",
    ".h": "c",
    ".lua": "lua",
}

AVAILABLE_TOOLCHAINS: frozenset[str] = frozenset(
    {"python", "node", "go", "ruby", "rust", "solidity", "php", "java"}
)

_TOOLCHAIN_BINARIES: dict[str, tuple[str, ...]] = {
    "python": ("python3", "python"),
    "node": ("node",),
    "go": ("go",),
    "ruby": ("ruby",),
    "rust": ("cargo", "rustc"),
    "solidity": ("forge", "solc"),
    "php": ("php",),
    "java": ("javac", "java"),
}


class FixError(Exception):
    """The fix packet is missing, malformed, or self-contradictory."""


def _require(condition: Any, message: str) -> None:
    if not condition:
        raise FixError(message)


def _check_contained_file(root: Path, path: Path, label: str) -> None:
    _require(not path.is_symlink(), f"{label} must not be a symlink")
    _require(path.is_file(), f"no {label} in {root}")
    try:
        resolved = path.resolve(strict=True)
        resolved.relative_to(root.resolve(strict=True))
    except (OSError, ValueError) as exc:
        raise FixError(f"{label} escapes {root}: {exc}") from exc


def verify_fix(finding_dir: Path | str) -> dict[str, Any]:
    """Validate ``fix.json``, ``fix.patch``, and ``fix-test/``. Returns parsed fix record."""
    finding_dir = Path(finding_dir)
    _require(finding_dir.is_dir(), f"finding directory does not exist: {finding_dir}")
    root_real = finding_dir.resolve(strict=True)

    fix_path = finding_dir / FIX_NAME
    _check_contained_file(finding_dir, fix_path, FIX_NAME)
    try:
        fix = json.loads(fix_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise FixError(f"{FIX_NAME} is not readable JSON: {exc}") from exc
    _require(isinstance(fix, dict), f"{FIX_NAME} must be a JSON object")

    missing = REQUIRED - set(fix)
    _require(not missing, f"{FIX_NAME} missing keys: {sorted(missing)}")

    patch_path = finding_dir / PATCH_NAME
    _check_contained_file(finding_dir, patch_path, PATCH_NAME)
    try:
        text = patch_path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise FixError(f"cannot read {PATCH_NAME}: {exc}") from exc
    _require(text.strip(), f"{PATCH_NAME} is empty")
    _require(
        ("--- " in text and "+++ " in text) or text.startswith("diff "),
        f"{PATCH_NAME} does not look like a unified diff",
    )
    _require("@@" in text, f"{PATCH_NAME} has no hunk header")

    ref = fix.get("pinned_ref")
    _require(isinstance(ref, str) and ref.strip(), "pinned_ref must be a non-empty string")
    _require(
        ref.strip().lower() not in _MOVING_REFS,
        f"pinned_ref must be an exact tag/branch/SHA, not {ref!r}",
    )

    changed = fix.get("files_changed")
    _require(isinstance(changed, list) and changed, "files_changed must be a non-empty list")
    for name in changed:
        _require(isinstance(name, str) and name.strip(), "files_changed entries must be strings")
        _require(
            not name.startswith("/") and ".." not in Path(name).parts,
            f"files_changed entry must be a relative path inside the repo: {name!r}",
        )
        _require(name in text, f"files_changed lists {name!r} but {PATCH_NAME} does not touch it")

    test_dir = finding_dir / TEST_DIR
    _require(not test_dir.is_symlink() and test_dir.is_dir(), f"no {TEST_DIR}/ in {finding_dir}")
    _require(
        test_dir.resolve(strict=True).parent == root_real or root_real in test_dir.resolve(strict=True).parents,
        f"{TEST_DIR}/ escapes {finding_dir}",
    )
    tests: list[Path] = []
    for p in test_dir.rglob("*"):
        _require(not p.is_symlink(), f"{TEST_DIR}/ contains symlink {p.name!r}")
        if p.is_file():
            p.resolve(strict=True).relative_to(root_real)
            tests.append(p)
    _require(tests, f"{TEST_DIR}/ contains no files")

    for key in ("before", "after"):
        entry = fix.get(key)
        _require(isinstance(entry, dict), f"{key} must be an object with exit_code and output")
        code = entry.get("exit_code")
        _require(
            isinstance(code, int) and not isinstance(code, bool),
            f"{key}.exit_code must be an integer",
        )
    _require(
        fix["before"]["exit_code"] != 0,
        "before.exit_code must be nonzero: the regression test has to FAIL on the unfixed ref",
    )
    _require(
        fix["after"]["exit_code"] == 0,
        "after.exit_code must be 0: the regression test has to PASS on the patched ref",
    )

    command = fix.get("test_command")
    _require(isinstance(command, str) and command.strip(), "test_command must be non-empty")

    rationale = fix.get("rationale")
    _require(
        isinstance(rationale, str) and len(rationale.strip()) >= 40,
        "rationale must explain the change (at least 40 characters)",
    )
    return fix


def verify_or_explain(finding_dir: Path | str) -> tuple[bool, str]:
    """``(ok, message)`` -- never raises."""
    try:
        fix = verify_fix(finding_dir)
    except FixError as exc:
        return False, str(exc)
    return (
        True,
        f"fix for {fix['finding_id']} touches {len(fix['files_changed'])} file(s) at {fix['pinned_ref']}",
    )


def _ext(path: str) -> str:
    match = re.search(r"(\.[A-Za-z0-9]+)$", path)
    return match.group(1).lower() if match else ""


def is_generated(path: str) -> bool:
    """True when a patch to this path would be overwritten by a build or vendor update."""
    return bool(_GENERATED.search(path) or _GENERATED_FILE.search(path))


def detect_available_toolchains() -> set[str]:
    """Probe PATH for supported language toolchains."""
    found: set[str] = set()
    for lang, bins in _TOOLCHAIN_BINARIES.items():
        if any(shutil.which(b) for b in bins):
            found.add(lang)
    return found


def assess_fixability(
    paths: Iterable[str],
    *,
    available_toolchains: Iterable[str] | None = None,
) -> dict[str, Any]:
    """Score a repository tree on whether a fix found here can be delivered and proven."""
    toolchains = (
        frozenset(available_toolchains)
        if available_toolchains is not None
        else AVAILABLE_TOOLCHAINS
    )
    fixable: list[str] = []
    generated: list[str] = []
    languages: set[str] = set()
    for path in paths:
        if not isinstance(path, str) or not path:
            continue
        if is_generated(path):
            generated.append(path)
            continue
        lang = _BUILDABLE.get(_ext(path))
        if lang:
            fixable.append(path)
            languages.add(lang)

    buildable = sorted(languages & toolchains)
    unbuildable = sorted(languages - toolchains)

    total = len(fixable) + len(generated)
    source_ratio = (len(fixable) / total) if total else 0.0

    reasons: list[str] = []
    if not fixable:
        reasons.append("no source files in a language we can build")
    if unbuildable:
        reasons.append(f"needs toolchains not installed: {', '.join(unbuildable)}")
    if not buildable and fixable:
        reasons.append("source present but no buildable toolchain")
    if total and source_ratio < 0.5:
        reasons.append(f"mostly generated code ({len(generated)} of {total} files)")

    score = source_ratio
    if not buildable:
        score *= 0.25
    if not fixable:
        score = 0.0

    return {
        "score": round(score, 3),
        "fixable_files": len(fixable),
        "generated_files": len(generated),
        "languages": sorted(languages),
        "buildable": buildable,
        "unbuildable": unbuildable,
        "reasons": reasons,
    }


def fixability_note(assessment: dict[str, Any]) -> str:
    """One-line human summary for a case or card body."""
    if assessment.get("score", 0) >= 0.6 and not assessment.get("reasons"):
        return (
            f"fixable: {assessment['fixable_files']} source files, "
            f"toolchains {', '.join(assessment['buildable']) or 'none'}"
        )
    reasons = "; ".join(assessment.get("reasons") or ["low source ratio"])
    return f"fix risk ({assessment.get('score', 0):.2f}): {reasons}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify a fix packet.")
    parser.add_argument("finding_dir", help="the finding directory")
    args = parser.parse_args(argv)
    ok, message = verify_or_explain(Path(args.finding_dir))
    print(("OK: " if ok else "FAILED: ") + message)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
