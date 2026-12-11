"""Validate a fix packet: a patch that actually fixes the finding it claims to fix.

A finding is not a fix. The fixer stage must produce:

    fix.patch        a unified diff against the PINNED ref
    fix-test/        a regression test that FAILS on the unfixed ref and PASSES on the patched ref
    fix.json         what changed, why, and the before/after test evidence

This module verifies the packet's structure and its internal consistency. It cannot itself run
the regression test (that needs the target's toolchain); it verifies that the evidence claims
are present, refer to real files, and are not contradictory. The reviewer re-runs the test.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

FIX_NAME = "fix.json"
PATCH_NAME = "fix.patch"
TEST_DIR = "fix-test"

REQUIRED = {"finding_id", "pinned_ref", "files_changed", "rationale",
            "before", "after", "test_command"}


class FixError(Exception):
    """The fix packet is missing, malformed, or self-contradictory."""


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise FixError(message)


def verify_fix(finding_dir: Path) -> dict[str, Any]:
    """Validate ``fix.json`` and the files it names. Returns the parsed fix record."""
    finding_dir = Path(finding_dir)
    path = finding_dir / FIX_NAME
    _require(path.is_file(), f"no {FIX_NAME} in {finding_dir}")
    try:
        fix = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise FixError(f"{FIX_NAME} is not readable JSON: {exc}") from exc
    _require(isinstance(fix, dict), f"{FIX_NAME} must be a JSON object")

    missing = REQUIRED - set(fix)
    _require(not missing, f"{FIX_NAME} missing keys: {sorted(missing)}")

    # The patch must exist and must actually be a diff.
    patch = finding_dir / PATCH_NAME
    _require(patch.is_file(), f"no {PATCH_NAME} in {finding_dir}")
    try:
        text = patch.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise FixError(f"cannot read {PATCH_NAME}: {exc}") from exc
    _require(text.strip(), f"{PATCH_NAME} is empty")
    _require(("--- " in text and "+++ " in text) or text.startswith("diff "),
             f"{PATCH_NAME} does not look like a unified diff")
    _require("@@" in text, f"{PATCH_NAME} has no hunk header")

    # A fix against a moving branch cannot be verified later.
    ref = fix.get("pinned_ref")
    _require(isinstance(ref, str) and ref.strip(), "pinned_ref must be a non-empty string")
    _require(ref.strip().lower() not in ("master", "main", "head", "latest"),
             f"pinned_ref must be an exact tag/branch/SHA, not {ref!r}")

    # files_changed must be a non-empty list of relative paths, and the diff must touch them.
    changed = fix.get("files_changed")
    _require(isinstance(changed, list) and changed, "files_changed must be a non-empty list")
    for name in changed:
        _require(isinstance(name, str) and name.strip(), "files_changed entries must be strings")
        _require(not name.startswith("/") and ".." not in Path(name).parts,
                 f"files_changed entry must be a relative path inside the repo: {name!r}")
        _require(name in text, f"files_changed lists {name!r} but {PATCH_NAME} does not touch it")

    # The regression test must exist and be a real file.
    test_dir = finding_dir / TEST_DIR
    _require(test_dir.is_dir(), f"no {TEST_DIR}/ in {finding_dir}")
    tests = [p for p in test_dir.rglob("*") if p.is_file()]
    _require(tests, f"{TEST_DIR}/ contains no files")

    # Before/after evidence: the test must fail unfixed and pass fixed. Both must be recorded
    # with the command that produced them, and they must not be the same result.
    for key in ("before", "after"):
        entry = fix.get(key)
        _require(isinstance(entry, dict), f"{key} must be an object with exit_code and output")
        _require("exit_code" in entry, f"{key}.exit_code is required")
    _require(fix["before"]["exit_code"] != 0,
             "before.exit_code must be nonzero: the regression test has to FAIL on the unfixed ref")
    _require(fix["after"]["exit_code"] == 0,
             "after.exit_code must be 0: the regression test has to PASS on the patched ref")

    command = fix.get("test_command")
    _require(isinstance(command, str) and command.strip(), "test_command must be non-empty")

    rationale = fix.get("rationale")
    _require(isinstance(rationale, str) and len(rationale.strip()) >= 40,
             "rationale must explain the change (at least 40 characters)")

    return fix


def verify_or_explain(finding_dir: Path) -> tuple[bool, str]:
    """``(ok, message)`` -- never raises."""
    try:
        fix = verify_fix(finding_dir)
    except FixError as exc:
        return False, str(exc)
    return True, (f"fix for {fix['finding_id']} touches {len(fix['files_changed'])} file(s) "
                  f"at {fix['pinned_ref']}")


def main(argv=None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Verify a fix packet.")
    parser.add_argument("finding_dir", help="the finding directory")
    args = parser.parse_args(argv)
    ok, message = verify_or_explain(Path(args.finding_dir))
    print(("OK: " if ok else "FAILED: ") + message)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
