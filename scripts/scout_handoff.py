"""Verify that a Scout run produced the handoff the pipeline contract requires.

The Scout writes prose reports, which nothing can check mechanically. This module defines the
one machine-readable artifact the contract actually depends on -- ``handoff.json`` in the case
directory -- and verifies it. It is deliberately strict: a run that selected a program but left
no valid handoff is a FAILED run, not a successful one with a note for the operator.

Contract (see PIPELINE.md "Hand off"):
  - the case directory holds ``handoff.json``
  - it names at most ONE program (the contract allows zero)
  - the program is cash-paying and bounty-eligible
  - it carries the idempotency key ``scout:<case>``
  - a ``scope.json`` sits beside it, source-only, with active testing disabled

Zero findings is success: a handoff with ``"selected": null`` and a reason is valid.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

HANDOFF_NAME = "handoff.json"
SCOPE_NAME = "scope.json"


class HandoffError(Exception):
    """The Scout run did not produce a contract-compliant handoff."""


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise HandoffError(message)


def load_handoff(case_dir: Path) -> dict[str, Any]:
    """Read and structurally validate ``handoff.json`` in ``case_dir``."""
    path = Path(case_dir) / HANDOFF_NAME
    _require(path.is_file(), f"no {HANDOFF_NAME} in {case_dir}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise HandoffError(f"{HANDOFF_NAME} is not readable JSON: {exc}") from exc
    _require(isinstance(data, dict), f"{HANDOFF_NAME} must be a JSON object")
    _require("selected" in data, f"{HANDOFF_NAME} must have a 'selected' key")
    return data


def verify_handoff(case_dir: Path, case: str) -> dict[str, Any]:
    """Return the validated handoff, or raise ``HandoffError``.

    ``case`` is the case name; the idempotency key must be exactly ``scout:<case>``.
    """
    case_dir = Path(case_dir)
    data = load_handoff(case_dir)

    _require(data.get("idempotency_key") == f"scout:{case}",
             f"idempotency_key must be 'scout:{case}', got {data.get('idempotency_key')!r}")

    selected = data["selected"]
    if selected is None:
        # Zero findings is a valid outcome, but it must be explained.
        reason = data.get("reason")
        _require(isinstance(reason, str) and reason.strip(),
                 "a run with no selection must record a non-empty 'reason'")
        return data

    _require(isinstance(selected, dict), "'selected' must be null or an object")
    program = selected.get("program")
    _require(isinstance(program, str) and program.strip(), "selected.program must be a name")
    _require(isinstance(selected.get("url"), str) and selected["url"].startswith("https://"),
             "selected.url must be an https URL")
    _require(selected.get("cash_paying") is True,
             "a selected program must be cash-paying; non-paying programs are excluded")
    _require(selected.get("bounty_eligible") is True,
             "a selected program must be bounty-eligible")

    # The contract allows at most one handoff per run.
    candidates = data.get("candidates_considered", [])
    _require(isinstance(candidates, list), "candidates_considered must be a list")

    scope_path = case_dir / SCOPE_NAME
    _require(scope_path.is_file(), f"no {SCOPE_NAME} beside {HANDOFF_NAME}")
    try:
        scope = json.loads(scope_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise HandoffError(f"{SCOPE_NAME} is not readable JSON: {exc}") from exc
    _require(isinstance(scope, dict), f"{SCOPE_NAME} must be a JSON object")
    _require(scope.get("allow_active_testing") is False,
             "a Scout handoff must not authorize active testing")
    _require(scope.get("in_scope") == [],
             "a Scout handoff must leave in_scope empty; the researcher pins assets")
    _require(isinstance(scope.get("verified_at"), str) and scope["verified_at"].strip(),
             f"{SCOPE_NAME} must carry a verified_at timestamp")
    return data


def verify_or_explain(case_dir: Path, case: str) -> tuple[bool, str]:
    """``(ok, message)`` -- never raises. Used by the post-run check."""
    try:
        data = verify_handoff(case_dir, case)
    except HandoffError as exc:
        return False, str(exc)
    selected = data.get("selected")
    if selected is None:
        return True, f"zero findings: {data.get('reason')}"
    return True, f"handoff -> {selected.get('program')} ({selected.get('url')})"


def main(argv=None) -> int:
    """CLI: verify a completed Scout case. Exit 0 = contract met, 1 = failed run."""
    import argparse
    import sys

    parser = argparse.ArgumentParser(description='Verify a Scout run produced a valid handoff.')
    parser.add_argument('case_dir', help='the Scout case directory')
    parser.add_argument('case', help='the case name, e.g. scout-2026-11-14T17')
    args = parser.parse_args(argv)
    ok, message = verify_or_explain(Path(args.case_dir), args.case)
    print(('OK: ' if ok else 'FAILED: ') + message)
    return 0 if ok else 1


if __name__ == '__main__':
    raise SystemExit(main())
