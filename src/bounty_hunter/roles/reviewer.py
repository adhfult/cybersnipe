"""ReviewerRole: read-only case sandbox, cross-family independence, and 4-point re-verification."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Optional

from bounty_hunter.core.models import utc_now
from bounty_hunter.llm.router import FamilyExclusionError, LLMRouter
from bounty_hunter.llm.types import ChatMessage
from bounty_hunter.roles._common import parse_json_object, resolve_role_prompt
from bounty_hunter.sandboxes import create_sandbox
from bounty_hunter.sandboxes.base import ExecutionSandbox, SandboxSpec
from bounty_hunter.security import contracts, fix_guard


@dataclass
class ReviewerResult:
    """Outcome of independent ``ReviewerRole`` verification."""

    case_id: str
    finding_id: str
    verdict: str  # pass | fail
    reviewer_family: str
    review_record: dict[str, Any]
    review_json_path: Path
    review_md_path: Path


def _default_sandbox_factory(spec: SandboxSpec) -> ExecutionSandbox:
    return create_sandbox(spec, backend="bwrap")


class ReviewerRole:
    """Independent reviewer in ``reviewer_ro`` sandbox excluding ``researcher.family``."""

    def __init__(
        self,
        router: LLMRouter,
        *,
        sandbox_factory: Optional[Callable[[SandboxSpec], ExecutionSandbox]] = None,
        role_name: str = "reviewer",
        job_name: Optional[str] = None,
        workspace: Optional[Path | str] = None,
        config: Any = None,
        finding_gate_strict: Optional[bool] = None,
    ) -> None:
        self.router = router
        self.sandbox_factory = sandbox_factory or _default_sandbox_factory
        self.role_name = role_name
        self.job_name = job_name
        derived_strict: Any = None
        pipeline = getattr(config, "pipeline", None) if config is not None else None
        if isinstance(pipeline, dict):
            autonomy_cfg = pipeline.get("autonomy")
            if isinstance(autonomy_cfg, dict):
                derived_strict = autonomy_cfg.get("finding_gate_strict")
        if finding_gate_strict is None:
            self.finding_gate_strict = bool(derived_strict) if derived_strict is not None else False
        else:
            self.finding_gate_strict = bool(finding_gate_strict)
        self.system_prompt = resolve_role_prompt(
            role_name,
            router=router,
            job_name=job_name,
            workspace=workspace,
            config=config,
        ).text

    async def run(
        self,
        case_dir: Path,
        finding_dir: Path,
        *,
        case_id: str,
        finding_id: str,
        researcher_family: str,
        author: str = "bounty",
        poc_command: Optional[str] = None,
        repo_dir: Optional[Path] = None,
        now: Optional[datetime] = None,
        task_id: str = "",
    ) -> ReviewerResult:
        """Independently verify PoC, scope, duplicates, evidence, and fix_guard inside ``reviewer_ro``."""
        res_fam = str(researcher_family or "").strip().lower()
        if not res_fam:
            raise contracts.ContractDenied("researcher_family is required for cross-family review independence")
        if author == contracts.ASSIGNEES["reviewer"]:
            raise contracts.ContractDenied("self-review refused: author cannot be bounty-reviewer")

        cdir = Path(case_dir).resolve()
        fdir = Path(finding_dir).resolve()
        review_dir = cdir / "review"
        review_dir.mkdir(parents=True, exist_ok=True)

        # 1. Mechanical scope check
        scope_confirmed = False
        scope_notes: list[str] = []
        try:
            scope = json.loads((cdir / contracts.SCOPE_NAME).read_text(encoding="utf-8"))
            contracts.check_cash(scope, now=now)
            scope_confirmed = True
        except Exception as exc:  # noqa: BLE001
            scope_notes.append(f"scope check failed: {exc}")

        # 2. Mechanical evidence & report file checks
        evidence_confirmed = False
        finding_data: dict[str, Any] = {}
        try:
            finding_data = contracts._load_json(fdir / "finding.json")
            ev_list = finding_data.get("evidence") or []
            if not isinstance(ev_list, list) or not ev_list:
                raise contracts.ContractDenied("finding.evidence is empty")
            for item in ev_list:
                contracts._checked_evidence_file(fdir, item)
            for req_md in ("report.md", "reproduction.md"):
                p = fdir / req_md
                if p.is_symlink() or not p.is_file() or p.stat().st_size == 0:
                    raise contracts.ContractDenied(f"missing or empty {req_md}")
            evidence_confirmed = True
        except Exception as exc:  # noqa: BLE001
            scope_notes.append(f"evidence check failed: {exc}")

        # 2b. Deterministic finding quality gate (advisory unless strict)
        gate_info: Optional[dict[str, Any]] = None
        gate_ok = True
        if finding_data:
            try:
                from bounty_hunter.roles.finding_gate import evaluate_finding, resolve_evidence_paths

                try:
                    ev_paths = resolve_evidence_paths(fdir, finding_data)
                except ValueError:
                    ev_paths = []
                gate = evaluate_finding(
                    finding_data,
                    evidence_paths=ev_paths,
                    finding_dir=fdir,
                    strict=False,
                )
                gate_ok = bool(gate.ok)
                gate_info = {
                    "ok": gate.ok,
                    "errors": list(gate.errors),
                    "warnings": list(gate.warnings),
                    "claimed_severity": gate.claimed_severity,
                    "effective_severity": gate.effective_severity,
                    "severity_cap": gate.severity_cap,
                    "evidence_tier": gate.evidence_tier,
                    "duplicate_ok": gate.duplicate_ok,
                    "score": gate.score,
                }
                if self.finding_gate_strict and not gate.ok:
                    scope_notes.append("finding gate failed: " + "; ".join(gate.errors))
            except Exception as exc:  # noqa: BLE001
                if self.finding_gate_strict:
                    gate_ok = False
                    scope_notes.append(f"finding gate error: {exc}")
                gate_info = {"ok": False, "error": str(exc)}

        # 3. Mechanical duplicate check verification
        duplicate_check_confirmed = False
        dup = finding_data.get("duplicate_check")
        if (
            isinstance(dup, dict)
            and dup.get("status") == "completed"
            and not dup.get("errors")
            and isinstance(dup.get("queries"), list)
            and dup.get("queries")
            and str(dup.get("sources") or "").strip()
            and str(dup.get("results") or "").strip()
        ):
            duplicate_check_confirmed = True
        else:
            scope_notes.append("duplicate_check incomplete in finding.json")

        # 4. Sandbox PoC & fix_guard verification inside reviewer_ro
        independent_reproduction = False
        spec = SandboxSpec(
            task_id=task_id or f"review-{case_id}",
            profile_name="reviewer_ro",
            case_dir=cdir,
            review_dir=review_dir,
        )
        sandbox = self.sandbox_factory(spec)
        poc_output = ""
        try:
            pf = sandbox.preflight()
            if not pf.ok:
                scope_notes.append(f"reviewer_ro preflight failed: {pf.details}")
            else:
                if not poc_command or not poc_command.strip():
                    scope_notes.append("independent reproduction was not run: no command supplied")
                else:
                    poc_cwd = "/workspace/case" if sandbox.is_isolated else str(cdir)
                    res = await sandbox.aexecute(poc_command, cwd=poc_cwd)
                    poc_output = res.output[:2000]
                    independent_reproduction = res.returncode == 0 and not res.timed_out
                    if not independent_reproduction:
                        scope_notes.append(f"PoC command failed (rc={res.returncode}): {poc_output[:300]}")
                if (fdir / fix_guard.PATCH_NAME).exists() or (fdir / fix_guard.FIX_NAME).exists():
                    try:
                        fix_guard.verify_fix(fdir)
                    except fix_guard.FixError as exc:
                        independent_reproduction = False
                        scope_notes.append(f"fix_guard failed: {exc}")
        finally:
            sandbox.cleanup()

        # 5. LLM independent review strictly excluding researcher_family
        messages = [
            ChatMessage(
                role="system",
                content=(
                    f"{self.system_prompt}\n\n"
                    "Return ONLY a JSON object with keys: verdict ('pass' or 'fail') and notes (str)."
                ),
            ),
            ChatMessage(
                role="user",
                content=json.dumps(
                    {
                        "case_id": case_id,
                        "finding_id": finding_id,
                        "mechanical_checks": {
                            "scope_confirmed": scope_confirmed,
                            "evidence_confirmed": evidence_confirmed,
                            "duplicate_check_confirmed": duplicate_check_confirmed,
                            "independent_reproduction": independent_reproduction,
                            "issues": scope_notes,
                        },
                        "finding": finding_data,
                        "poc_output": poc_output[:1000],
                    },
                    indent=2,
                ),
            ),
        ]
        completion = await self.router.complete(
            self.role_name,
            messages,
            case_id=case_id,
            task_id=task_id,
            exclude_families=[res_fam],
            response_format={"type": "json_object"},
        )
        rev_fam = (completion.family or "").strip().lower()
        if not rev_fam or rev_fam == res_fam:
            raise FamilyExclusionError(
                f"Reviewer family {rev_fam!r} is not distinct from researcher family {res_fam!r}"
            )

        llm_parsed = parse_json_object(completion.content)
        llm_verdict = str(llm_parsed.get("verdict") or "").strip().lower()
        llm_notes = str(llm_parsed.get("notes") or completion.content or "").strip()

        all_ok = (
            scope_confirmed
            and evidence_confirmed
            and duplicate_check_confirmed
            and independent_reproduction
            and llm_verdict == "pass"
            and (gate_ok if self.finding_gate_strict else True)
        )
        final_verdict = "pass" if all_ok else "fail"
        notes_combined = llm_notes if not scope_notes else f"{llm_notes} | Mechanical issues: {'; '.join(scope_notes)}"
        if not notes_combined.strip():
            notes_combined = f"Independent review verdict={final_verdict}"

        reviewed_at = (now or utc_now()).isoformat()
        review_record: dict[str, Any] = {
            "case_id": case_id,
            "finding_id": finding_id,
            "reviewer": contracts.ASSIGNEES["reviewer"],
            "reviewer_family": rev_fam,
            "researcher_family": res_fam,
            "verdict": final_verdict,
            "decision": "pass" if final_verdict == "pass" else "reject",
            "independent": True,
            "independent_reproduction": independent_reproduction,
            "scope_confirmed": scope_confirmed,
            "duplicate_check_confirmed": duplicate_check_confirmed,
            "evidence_confirmed": evidence_confirmed,
            "finding_gate": gate_info,
            "finding_gate_strict": self.finding_gate_strict,
            "notes": notes_combined,
            "reviewed_at": reviewed_at,
        }

        if final_verdict == "pass":
            contracts.check_review(
                review_record,
                case_id,
                author,
                now=now,
                researcher_family=res_fam,
                require_distinct_family=True,
            )

        review_md_text = (
            f"# Independent Review — {finding_id}\n\n"
            f"DECISION: {'PASS' if final_verdict == 'pass' else 'REJECT'}\n\n"
            f"- Reviewer: `{review_record['reviewer']}` (family `{rev_fam}`)\n"
            f"- Researcher family excluded: `{res_fam}`\n"
            f"- Scope confirmed: `{scope_confirmed}`\n"
            f"- Evidence confirmed: `{evidence_confirmed}`\n"
            f"- Duplicate check confirmed: `{duplicate_check_confirmed}`\n"
            f"- Independent reproduction: `{independent_reproduction}`\n\n"
            f"## Notes\n{notes_combined}\n"
        )

        # Write to /workspace/review and finding_dir + case_dir (refusing symlinks)
        rev_json_review = review_dir / "review.json"
        rev_md_review = review_dir / "review.md"
        finding_rev_json = fdir / "review.json"
        case_rev_md = cdir / "review.md"
        for target_p in (rev_json_review, rev_md_review, finding_rev_json, case_rev_md):
            if target_p.is_symlink():
                raise contracts.ContractDenied(f"refusing to overwrite symlink: {target_p}")
        review_json = json.dumps(review_record, indent=2) + "\n"
        rev_json_review.write_text(review_json, encoding="utf-8")
        rev_md_review.write_text(review_md_text, encoding="utf-8")
        finding_rev_json.write_text(review_json, encoding="utf-8")
        case_rev_md.write_text(review_md_text, encoding="utf-8")

        return ReviewerResult(
            case_id=case_id,
            finding_id=finding_id,
            verdict=final_verdict,
            reviewer_family=rev_fam,
            review_record=review_record,
            review_json_path=finding_rev_json,
            review_md_path=cdir / "review.md",
        )
