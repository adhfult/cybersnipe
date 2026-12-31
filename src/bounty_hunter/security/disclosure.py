"""Local owner review only. Never contacts a recipient or a provider."""

from dataclasses import asdict
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import tempfile
import uuid

from bounty_hunter.core.config import load_workspace_config
from bounty_hunter.core.models import ApprovalRecord
from bounty_hunter.core.policy import limits
from . import contracts as gate


def require(condition, reason):
    if not condition:
        raise gate.ContractDenied(reason)


def inventory(case, finding):
    """Digest every finding file except the two generated receipts."""
    paths = [case / gate.SCOPE_NAME]
    paths.extend(case / n for n in (*gate.SECOND_OPINION_NAMES, *gate.VERDICT_NAMES)
                 if os.path.lexists(case / n))
    pending = [finding]
    while pending:
        for item in pending.pop().iterdir():
            require(not item.is_symlink(), "linked material")
            if item.is_dir():
                pending.append(item)
            elif item not in (finding / "approval.json", finding / "submission.json"):
                paths.append(item)
    result = {}
    for item in sorted(paths):
        require(item.is_file() and item.resolve() == item and item.stat().st_nlink == 1,
                "material must be private regular files")
        with item.open("rb") as stream:
            result[item.relative_to(case).as_posix()] = file_digest(stream, "sha256").hexdigest()
    return result


def prepare(store, case, finding, now, *, author="bounty", family=None,
            second_opinion_required=True):
    require(isinstance(second_opinion_required, bool), "second_opinion_required must be a bool")
    ws = store.db_path.parent.parent
    require(store.db_path == ws / "state/pipeline.db" and case == ws / "cases" / case.name
            and finding == case / "findings" / finding.name and finding.resolve() == finding,
            "wrong workspace or linked finding")
    policy = limits(load_workspace_config(ws))
    materials = inventory(case, finding)
    scope = gate._load_json(case / gate.SCOPE_NAME)
    review = gate._load_json(finding / "review.json")
    gate.check_cash(scope, now=now, max_age=policy.scope)
    gate.check_pipeline(case, finding, now=now, max_age=policy.scope)
    gate.check_review(review, case.name, author, now=now, max_age=policy.review,
                      researcher_family=family, require_distinct_family=True)
    if second_opinion_required:
        gate.check_second_opinion(case, finding_dir=finding, reviewer_family=review["reviewer_family"])
    row = store.get_case(case.name)
    scope_hash = gate.scope_hash(scope)
    require(row and row.scope_hash == scope_hash, "unregistered or changed case")
    program = store.get_program_row(row.program_key)
    require(program and program["scope_hash"] == scope_hash and program["submission_state"] == "open"
            and all(program[k] == 1 for k in ("cash_paying", "cash_bounty_verified", "offers_bounties")),
            "program is unavailable or changed")
    age = now - gate.parse_time(program["verified_at"], "program verification")
    require(0 <= age.total_seconds() and age <= policy.scope, "program verification expired")
    recipient = tuple(program[k] for k in ("platform", "handle", "program_url"))
    require(all(recipient) and recipient[2] == scope.get("program_url"), "recipient mismatch")
    manifest = dict(version=1, case=case.name, finding=finding.name, files=materials,
                    recipient=recipient, program=row.program_key, scope_hash=scope_hash,
                    hours=policy.hours())
    digest = sha256(json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    require(inventory(case, finding) == materials, "material changed while reviewing")
    return manifest, digest, policy


def export(path, data):
    """Publish a private, atomic receipt. JSON never grants authority."""
    require(path.parent.resolve() == path.parent and not path.is_symlink(), "unsafe receipt path")
    with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
        candidate = Path(tmp) / "receipt"
        candidate.touch(mode=0o600)
        candidate.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        os.replace(candidate, path)


def approve(store, case, finding, accept, now, *, second_opinion_required=True):
    manifest, digest, _ = prepare(
        store, case, finding, now, second_opinion_required=second_opinion_required
    )
    if not accept:
        return {"preview": True, "material_hash": digest, "manifest": manifest}
    require(accept == digest, "reviewed material differs")
    record = ApprovalRecord("appr-" + uuid.uuid4().hex, case.name, finding.name, "owner",
                            "submit-public-report", True, False, manifest["scope_hash"], now)
    receipt = dict(asdict(record), approved_at=now.isoformat(), material_hash=digest)
    store.save_approval(record, material_hash=digest)
    try:
        export(finding / "approval.json", receipt)
    except BaseException:
        store.revoke_approval(record.approval_id)
        raise
    return {"preview": False, "approval": receipt}


def verify(store, case, finding, now, *, consume=False, author="bounty", family=None,
           supplied=None, review=None, recipient=None, second_opinion_required=True):
    require(store is not None, "a bound approval database is required")
    manifest, digest, policy = prepare(
        store, case, finding, now, author=author, family=family,
        second_opinion_required=second_opinion_required,
    )
    receipt = gate._load_json(finding / "approval.json")
    require(supplied is None or supplied == receipt, "different approval export")
    require(review is None or review == gate._load_json(finding / "review.json"), "different review")
    require(recipient is None or recipient == manifest["recipient"][:2], "recipient changed")
    decision = gate.check_submission_approval(receipt, case.name, finding.name, now=now,
        expected_scope_hash=manifest["scope_hash"], max_age=policy.approval)
    require(receipt.get("material_hash") == digest, "material changed since approval")
    require(receipt.get("consumed") is False and set(receipt) == {
        "approval_id", "case_id", "finding_id", "approved", "consumed", "action", "scope_hash",
        "approver", "approved_at", "material_hash"}, "unexpected receipt fields")
    require(store.consume_approval_atomic(decision, case_id=case.name, finding_id=finding.name,
            scope_hash=manifest["scope_hash"], now=now, max_age=policy.approval,
            scope_age=policy.scope, material_hash=digest, recipient=manifest["recipient"],
            approved_at=receipt.get("approved_at"), preview=not consume), "decision is no longer valid")
    return receipt
