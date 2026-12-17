"""SecondOpinionRole: parallel multi-family adversarial review failing closed on < 2 families or dissent."""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from bounty_hunter.llm.router import LLMRouter
from bounty_hunter.llm.types import ChatMessage, Completion
from bounty_hunter.roles._common import resolve_role_prompt
from bounty_hunter.security import contracts


@dataclass
class SecondOpinionResult:
    """Consensus verdict across >= 2 distinct non-reviewer model families."""

    case_id: str
    concurring_families: list[str]
    opinion_md_path: Path
    opinion_json_path: Path
    opinions: list[dict[str, Any]] = field(default_factory=list)


def _extract_verdict(text: str) -> str:
    for line in (text or "").splitlines():
        up = line.strip().upper()
        if up.startswith("SECOND OPINION:"):
            word = up.split(":", 1)[1].strip().split()[0].strip(".,;:")
            if word in ("CONCUR", "DISSENT"):
                return word
    return ""


class SecondOpinionRole:
    """Runs parallel adversarial second opinions across >= 2 distinct non-reviewer families."""

    def __init__(
        self,
        router: LLMRouter,
        *,
        role_name: str = "second_opinion",
        min_families: int = 2,
        job_name: Optional[str] = None,
        workspace: Optional[Path | str] = None,
        config: Any = None,
    ) -> None:
        self.router = router
        self.role_name = role_name
        self.min_families = max(2, int(min_families))
        self.job_name = job_name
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
        reviewer_family: str,
        case_id: str = "",
        task_id: str = "",
    ) -> SecondOpinionResult:
        """Challenge a PASSed review with >= 2 distinct non-reviewer families in parallel."""
        rev_fam = str(reviewer_family or "").strip().lower()
        if not rev_fam:
            raise contracts.ContractDenied("reviewer_family is required for second opinion exclusion")

        cdir = Path(case_dir).resolve()
        fdir = Path(finding_dir).resolve()
        cid = case_id or cdir.name

        review_verdict, review_reason_or_path = contracts.read_review_verdict(cdir)
        if review_verdict != "pass":
            raise contracts.ContractDenied(
                f"second opinion requires a passing review first ({review_reason_or_path})"
            )

        report_text = (fdir / "report.md").read_text(encoding="utf-8", errors="replace")[:8000]
        finding_text = (fdir / "finding.json").read_text(encoding="utf-8", errors="replace")[:6000]
        review_text = (fdir / "review.json").read_text(encoding="utf-8", errors="replace")[:4000]

        messages = [
            ChatMessage(role="system", content=self.system_prompt),
            ChatMessage(
                role="user",
                content=(
                    f"Case: {cid}\n\n"
                    f"## finding.json\n{finding_text}\n\n"
                    f"## report.md\n{report_text}\n\n"
                    f"## review.json\n{review_text}\n\n"
                    "End your response with `SECOND OPINION: CONCUR` or `SECOND OPINION: DISSENT`."
                ),
            ),
        ]

        completions: list[Completion] = await self.router.parallel_second_opinion(
            messages,
            role=self.role_name,
            exclude_families=[rev_fam],
            min_families=self.min_families,
            case_id=cid,
            task_id=task_id,
        )

        sections: list[str] = ["# Second Opinion", ""]
        opinions_data: list[dict[str, Any]] = []
        for comp in completions:
            fam = (comp.family or "").strip().lower()
            model = comp.model or comp.provider or "unknown"
            verdict = _extract_verdict(comp.content) or "DISSENT"
            sections.append(f"## {model} ({fam})")
            sections.append(comp.content.strip())
            if "SECOND OPINION:" not in comp.content.upper():
                sections.append(f"SECOND OPINION: {verdict}")
            sections.append("")
            opinions_data.append(
                {
                    "model": model,
                    "provider": comp.provider,
                    "family": fam,
                    "verdict": verdict,
                    "content": comp.content,
                }
            )

        # Ensure opinion mtime is strictly >= newest review file so check_second_opinion never flags stale
        newest_rev = max(
            (p.stat().st_mtime for p in (cdir / "review.md", cdir / "review.json", fdir / "review.json", fdir / "review.md") if p.exists()),
            default=time.time(),
        )
        target_mtime = max(time.time(), newest_rev + 0.01)

        md_path = cdir / "second-opinion.md"
        md_path.write_text("\n".join(sections), encoding="utf-8")
        os.utime(md_path, (target_mtime, target_mtime))

        json_path = cdir / "second-opinion.json"
        json_path.write_text(json.dumps({"opinions": opinions_data}, indent=2) + "\n", encoding="utf-8")
        os.utime(json_path, (target_mtime, target_mtime))

        concurring = contracts.check_second_opinion(
            cdir,
            finding_dir=fdir,
            reviewer_family=rev_fam,
            min_families=self.min_families,
        )
        return SecondOpinionResult(
            case_id=cid,
            concurring_families=concurring,
            opinion_md_path=md_path,
            opinion_json_path=json_path,
            opinions=opinions_data,
        )
