"""Structured checklist.json source of truth + deterministic ledger.md renderer."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Optional

from bounty_hunter.core.models import BudgetTier, Hypothesis, StrategyBranch, utc_now

_SETTLED_PREFIXES = (
    "rejected",
    "confirmed",
    "finding",
    "not a vulnerability",
    "falsified",
    "false",
    "no finding",
    "closed",
    "not a bug",
    "not exploitable",
    "unreproducible",
    "real",
    "not submittable",
    "not security",
    "not payable",
    "informational",
    "by design",
    "intended",
    "wontfix",
    "won't fix",
    "duplicate",
)

_ROW_RE = re.compile(r"^\|\s*(?:\*\*)?(?P<id>[A-Z]\d+)(?:\*\*)?(?:\s*:\s*|\s+|\s*\|\s*)(?P<rest>.+)$")
_LEAD_RE = re.compile(r"^\s*\d+\.\s*\*\*(?P<id>[A-Z]\d+)\*\*\s*[—-]+\s*(?P<text>.+)$")


def _clean(text: str) -> str:
    return re.sub(r"\s+", " ", text.replace("**", "").replace("`", "")).strip()


def _map_status(outcome: str) -> str:
    low = outcome.lower().strip()
    if low.startswith(("confirmed", "finding")):
        return "confirmed"
    if low.startswith(("half_finding", "half-finding", "half finding", "chain", "partial")):
        return "half_finding"
    if low.startswith(("note", "clue", "recon note", "informational")):
        return "note"
    if low.startswith(("won't pursue", "wontfix", "not payable", "not submittable")):
        return "won_t_pursue"
    if low.startswith("blocked"):
        return "blocked"
    if low.startswith(_SETTLED_PREFIXES):
        return "falsified"
    return "untested"


class HypothesisChecklist:
    """In-memory and JSON-backed hypothesis & branch state for a research case."""

    def __init__(
        self,
        *,
        case_id: str = "",
        hypotheses: Optional[list[Hypothesis]] = None,
        environment_facts: Optional[list[str]] = None,
        closed_branches: Optional[list[dict[str, Any]]] = None,
    ) -> None:
        self.case_id = case_id
        self.hypotheses: list[Hypothesis] = list(hypotheses or [])
        self.environment_facts: list[str] = list(environment_facts or [])
        self.closed_branches: list[dict[str, Any]] = list(closed_branches or [])

    def add_hypothesis(self, hypothesis: Hypothesis) -> None:
        for idx, existing in enumerate(self.hypotheses):
            if existing.id == hypothesis.id:
                self.hypotheses[idx] = hypothesis
                return
        self.hypotheses.append(hypothesis)

    def get_hypothesis(self, hypothesis_id: str) -> Optional[Hypothesis]:
        for h in self.hypotheses:
            if h.id == hypothesis_id:
                return h
        return None

    def untested_hypotheses(self) -> list[Hypothesis]:
        return [h for h in self.hypotheses if h.status in ("untested", "testing")]

    def notes(self) -> list[Hypothesis]:
        """Return durable recon/learning notes kept for later chaining (never deleted)."""
        return [h for h in self.hypotheses if h.status == "note"]

    def half_findings(self) -> list[Hypothesis]:
        """Return partial weaknesses retained until combined into a complete chain."""
        return [h for h in self.hypotheses if h.status == "half_finding"]

    def settle_hypothesis(
        self,
        hypothesis_id: str,
        *,
        status: str,
        evidence_refs: Optional[list[str]] = None,
        chain_refs: Optional[list[str]] = None,
        summary: str = "",
    ) -> Hypothesis:
        hyp = self.get_hypothesis(hypothesis_id)
        if hyp is None:
            raise KeyError(f"unknown hypothesis {hypothesis_id!r}")
        hyp.status = status
        if evidence_refs:
            for ref in evidence_refs:
                if ref not in hyp.evidence_refs:
                    hyp.evidence_refs.append(ref)
        if chain_refs:
            for ref in chain_refs:
                if ref not in hyp.chain_refs:
                    hyp.chain_refs.append(ref)
        if summary:
            hyp.next_step = summary
        hyp.updated_at = utc_now()
        return hyp

    def pivot_branch(
        self,
        *,
        current_branch: StrategyBranch,
        outcome: str,
        summary_lines: list[str],
        next_hypothesis_id: Optional[str] = None,
    ) -> Optional[StrategyBranch]:
        """Close *current_branch* with a pruned summary and open the next branch if available."""
        compact_lines = [line.strip() for line in summary_lines if line.strip()][:10]
        pruned = "\n".join(compact_lines)
        current_branch.status = outcome
        current_branch.pruned_context = pruned
        current_branch.summary = compact_lines[0] if compact_lines else outcome
        current_branch.closed_at = utc_now()

        if self.get_hypothesis(current_branch.hypothesis_id) is not None:
            self.settle_hypothesis(current_branch.hypothesis_id, status=_map_status(outcome))

        self.closed_branches.append(
            {
                "branch_id": current_branch.branch_id,
                "hypothesis_id": current_branch.hypothesis_id,
                "outcome": outcome,
                "summary": current_branch.summary,
                "pruned_context": pruned,
            }
        )

        target: Optional[Hypothesis] = None
        if next_hypothesis_id is not None:
            target = self.get_hypothesis(next_hypothesis_id)
        else:
            remaining = self.untested_hypotheses()
            target = remaining[0] if remaining else None
        if target is None or target.status not in ("untested", "testing"):
            return None

        target.status = "testing"
        next_branch_id = f"br-{len(self.closed_branches) + 1}-{target.id.lower()}"
        target.branch_id = next_branch_id
        return StrategyBranch(
            branch_id=next_branch_id,
            case_id=current_branch.case_id,
            hypothesis_id=target.id,
            title=target.statement,
            tier=BudgetTier.TIER_0,
            pruned_context=pruned,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "hypotheses": [
                {
                    "id": h.id,
                    "statement": h.statement,
                    "approach": h.approach,
                    "target_asset": h.target_asset,
                    "sink": h.sink,
                    "entry_point": h.entry_point,
                    "status": h.status,
                    "evidence_refs": list(h.evidence_refs),
                    "chain_refs": list(h.chain_refs),
                    "next_step": h.next_step,
                    "branch_id": h.branch_id,
                }
                for h in self.hypotheses
            ],
            "environment_facts": list(self.environment_facts),
            "closed_branches": list(self.closed_branches),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "HypothesisChecklist":
        hyps = [
            Hypothesis(
                id=str(item["id"]),
                statement=str(item.get("statement") or ""),
                approach=str(item.get("approach") or ""),
                target_asset=str(item.get("target_asset") or ""),
                sink=str(item.get("sink") or ""),
                entry_point=str(item.get("entry_point") or ""),
                status=str(item.get("status") or "untested"),
                evidence_refs=list(item.get("evidence_refs") or []),
                chain_refs=list(item.get("chain_refs") or []),
                next_step=str(item.get("next_step") or ""),
                branch_id=item.get("branch_id"),
            )
            for item in (data.get("hypotheses") or [])
        ]
        return cls(
            case_id=str(data.get("case_id") or ""),
            hypotheses=hyps,
            environment_facts=list(data.get("environment_facts") or []),
            closed_branches=list(data.get("closed_branches") or []),
        )

    def render_ledger_md(self) -> str:
        """Render deterministic human-readable ``ledger.md`` from ``checklist.json``."""
        lines = [
            "| hypothesis | approach | outcome | evidence |",
            "|---|---|---|---|",
        ]
        for h in self.hypotheses:
            ev = ", ".join(h.evidence_refs) if h.evidence_refs else "-"
            outcome = f"**{h.status}**" + (f" — {h.next_step}" if h.next_step else "")
            lines.append(f"| {h.id}: {h.statement} | {h.approach or '-'} | {outcome} | {ev} |")
        untested = self.untested_hypotheses()
        if untested:
            lines.append("")
            lines.append("## Best untested leads")
            for idx, h in enumerate(untested, start=1):
                step = h.next_step or h.approach or h.statement
                lines.append(f"{idx}. **{h.id}** — {step}")
        preserved = self.half_findings() + self.notes()
        if preserved:
            lines.append("")
            lines.append("## Preserved notes & half-findings")
            for h in preserved:
                chains = f" (chains with: {', '.join(h.chain_refs)})" if h.chain_refs else ""
                detail = h.next_step or h.approach or h.statement
                lines.append(f"- **{h.id}** [{h.status}]{chains} — {detail}")
        if self.environment_facts:
            lines.append("")
            lines.append("## Environment facts")
            for fact in self.environment_facts:
                lines.append(f"- {fact}")
        lines.append("")
        return "\n".join(lines)

    def save(self, case_dir: Path | str) -> Path:
        root = Path(case_dir)
        root.mkdir(parents=True, exist_ok=True)
        chk_path = root / "checklist.json"
        chk_path.write_text(json.dumps(self.to_dict(), indent=2), encoding="utf-8")
        (root / "ledger.md").write_text(self.render_ledger_md(), encoding="utf-8")
        return chk_path

    @classmethod
    def from_case_dir(cls, case_dir: Path | str) -> "HypothesisChecklist":
        root = Path(case_dir)
        chk_path = root / "checklist.json"
        if chk_path.is_file():
            return cls.from_dict(json.loads(chk_path.read_text(encoding="utf-8")))
        for name in ("ledger.md", "LEDGER.md"):
            legacy = root / name
            if legacy.is_file():
                return cls.import_legacy_ledger(legacy, case_id=root.name)
        return cls(case_id=root.name)

    @classmethod
    def import_legacy_ledger(cls, path: Path | str, *, case_id: str = "") -> "HypothesisChecklist":
        text = Path(path).read_text(encoding="utf-8", errors="replace")
        hyps: list[Hypothesis] = []
        leads: dict[str, str] = {}
        env_facts: list[str] = []
        in_leads = False
        in_env = False
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith("## "):
                low = stripped[3:].lower()
                in_leads = "untested lead" in low
                in_env = "environment" in low
                continue
            if in_leads:
                m_lead = _LEAD_RE.match(line)
                if m_lead:
                    leads[m_lead.group("id")] = _clean(m_lead.group("text"))
                continue
            if in_env and stripped.startswith("- "):
                env_facts.append(_clean(stripped[2:]))
                continue
            m_row = _ROW_RE.match(stripped)
            if not m_row:
                continue
            cells = [_clean(c) for c in m_row.group("rest").split("|")]
            while cells and not cells[-1]:
                cells.pop()
            if not cells:
                continue
            hid = m_row.group("id")
            statement = cells[0]
            approach = cells[1] if len(cells) > 1 else ""
            outcome_raw = cells[2] if len(cells) > 2 else (cells[-1] if cells else "untested")
            evidence = [cells[3]] if len(cells) > 3 and cells[3] not in ("", "-") else []
            hyps.append(
                Hypothesis(
                    id=hid,
                    statement=statement,
                    approach=approach,
                    status=_map_status(outcome_raw),
                    evidence_refs=evidence,
                    next_step=leads.get(hid, ""),
                )
            )
        for h in hyps:
            if not h.next_step and h.id in leads:
                h.next_step = leads[h.id]
        return cls(case_id=case_id, hypotheses=hyps, environment_facts=env_facts)
