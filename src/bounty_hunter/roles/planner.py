"""PlannerRole: SHA-cached async planner turning diffs/leads into checklist.json hypotheses."""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence

from bounty_hunter.core.checklist import HypothesisChecklist
from bounty_hunter.core.models import BudgetTier, Hypothesis, StrategyBranch
from bounty_hunter.discovery.advisory_miner import AdvisoryCandidate
from bounty_hunter.discovery.lead_queue import DiscoveryLead
from bounty_hunter.llm.router import LLMRouter
from bounty_hunter.llm.types import ChatMessage
from bounty_hunter.roles._common import parse_json_object, resolve_role_prompt

_SAFE_SHA_RE = re.compile(r"[^A-Za-z0-9._-]+")
_ACTIVE_HTTP_HINT_RE = re.compile(r"\b(curl|httpx|ffuf|nuclei|send http request|probe https://)\b", re.I)


@dataclass
class PlannerResult:
    """Structured planning output and SHA cache status."""

    case_id: str
    sha: str
    cached: bool
    plan_markdown: str
    plan_path: Path
    checklist: HypothesisChecklist
    branches: list[StrategyBranch] = field(default_factory=list)


def _default_plans_dir() -> Path:
    ws = Path(os.environ.get("BOUNTY_WORKSPACE", str(Path.home() / "bounty-workspace")))
    return ws / "state" / "plans"


def _format_hypothesis_next_step(item: Mapping[str, Any]) -> str:
    parts: list[str] = []
    for label, key in (
        ("IF", "if_cond"),
        ("THEN", "then_impact"),
        ("WHERE", "where"),
        ("TEST", "test"),
        ("FALSE IF", "false_if"),
    ):
        val = str(item.get(key) or "").strip()
        if val:
            parts.append(f"{label}: {val}")
    if parts:
        return " | ".join(parts)
    return str(item.get("next_step") or item.get("approach") or "")


def _render_plan_markdown(
    *,
    sha: str,
    environment_facts: Sequence[str],
    hypotheses: Sequence[Mapping[str, Any]],
) -> str:
    lines = [f"# Plan `{sha}`", ""]
    if environment_facts:
        lines.append("## Environment Facts")
        for fact in environment_facts:
            lines.append(f"- {fact}")
        lines.append("")
    lines.append("## Hypotheses")
    for h in hypotheses:
        hid = str(h.get("id") or "H1")
        stmt = str(h.get("statement") or "")
        lines.append(f"### {hid}: {stmt}")
        lines.append(f"- Target: {h.get('target_asset') or '-'}")
        lines.append(f"- Entry: {h.get('entry_point') or '-'}")
        lines.append(f"- Sink: {h.get('sink') or '-'}")
        lines.append(f"- IF: {h.get('if_cond') or '-'}")
        lines.append(f"- THEN: {h.get('then_impact') or '-'}")
        lines.append(f"- WHERE: {h.get('where') or '-'}")
        lines.append(f"- TEST: {h.get('test') or '-'}")
        lines.append(f"- FALSE IF: {h.get('false_if') or '-'}")
        lines.append("")
    return "\n".join(lines)


class PlannerRole:
    """Async planner backed by ``LLMRouter('planner')`` and ``state/plans/<sha>.md`` caching."""

    def __init__(
        self,
        router: Optional[LLMRouter] = None,
        *,
        role_name: str = "planner",
        cache_dir: Optional[Path | str] = None,
        job_name: Optional[str] = None,
        workspace: Optional[Path | str] = None,
        config: Any = None,
    ) -> None:
        self.router = router
        self.role_name = role_name
        self.cache_dir = Path(cache_dir) if cache_dir is not None else _default_plans_dir()
        self.job_name = job_name
        self.system_prompt = resolve_role_prompt(
            role_name,
            router=router,
            job_name=job_name,
            workspace=workspace,
            config=config,
        ).text

    def compute_cache_sha(
        self,
        *,
        advisory: Optional[AdvisoryCandidate] = None,
        lead: Optional[DiscoveryLead] = None,
        scope_hash: str = "",
        extra_key: str = "",
    ) -> str:
        if advisory is not None and (advisory.full_sha or advisory.sha):
            raw = f"{advisory.repo}:{advisory.full_sha or advisory.sha}:{scope_hash}"
            digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
            clean_sha = _SAFE_SHA_RE.sub("-", advisory.sha or advisory.full_sha)[:20].strip("-")
            return f"{clean_sha}-{digest}" if clean_sha else digest
        payload = {
            "lead_id": lead.lead_id if lead else "",
            "program_key": lead.program_key if lead else "",
            "trigger": lead.trigger_summary if lead else "",
            "target": lead.target_asset if lead else "",
            "scope_hash": scope_hash,
            "extra": extra_key,
        }
        return hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()[:24]

    def _build_checklist_from_payload(
        self,
        case_id: str,
        payload: Mapping[str, Any],
        *,
        allow_active_testing: bool,
        extra_env_facts: Sequence[str],
    ) -> tuple[HypothesisChecklist, list[StrategyBranch]]:
        env_facts = [str(f).strip() for f in (payload.get("environment_facts") or ()) if str(f).strip()]
        for f in extra_env_facts:
            if f.strip() and f.strip() not in env_facts:
                env_facts.append(f.strip())

        raw_hyps = list(payload.get("hypotheses") or ())
        chk = HypothesisChecklist(case_id=case_id, environment_facts=env_facts)
        branches: list[StrategyBranch] = []

        for idx, item in enumerate(raw_hyps, start=1):
            if not isinstance(item, Mapping):
                continue
            hid = str(item.get("id") or f"H{idx}").strip()
            statement = str(item.get("statement") or "").strip()
            if not statement:
                continue
            approach = str(item.get("approach") or "").strip()
            test_text = str(item.get("test") or "").strip()
            if not allow_active_testing and _ACTIVE_HTTP_HINT_RE.search(f"{approach} {test_text}"):
                # Fail closed on source-only cases: never plan active HTTP probing
                continue
            branch_id = f"br-{idx}-{hid.lower()}"
            hyp = Hypothesis(
                id=hid,
                statement=statement,
                approach=approach,
                target_asset=str(item.get("target_asset") or ""),
                sink=str(item.get("sink") or ""),
                entry_point=str(item.get("entry_point") or ""),
                status="testing" if not branches else "untested",
                next_step=_format_hypothesis_next_step(item),
                branch_id=branch_id if not branches else None,
            )
            chk.add_hypothesis(hyp)
            branches.append(
                StrategyBranch(
                    branch_id=branch_id,
                    case_id=case_id,
                    hypothesis_id=hid,
                    title=statement,
                    status="active" if len(branches) == 0 else "queued",
                    tier=BudgetTier.TIER_0,
                )
            )
        return chk, branches

    async def plan(
        self,
        case_dir: Path,
        *,
        case_id: str = "",
        scope: Optional[Mapping[str, Any]] = None,
        lead: Optional[DiscoveryLead] = None,
        advisory: Optional[AdvisoryCandidate] = None,
        lead_brief: str = "",
        environment_facts: Sequence[str] = (),
        task_id: str = "",
    ) -> PlannerResult:
        """Generate or load SHA-cached hypotheses and save ``checklist.json`` + ``ledger.md``."""
        cdir = Path(case_dir)
        cdir.mkdir(parents=True, exist_ok=True)
        cid = case_id or cdir.name

        if scope is None:
            scope_path = cdir / "scope.json"
            if not scope_path.is_file():
                raise ValueError(f"missing scope.json in {cdir}")
            scope = json.loads(scope_path.read_text(encoding="utf-8"))

        allow_active = bool(scope.get("allow_active_testing", False))
        scope_hash = str(scope.get("scope_hash") or hashlib.sha256(json.dumps(scope, sort_keys=True).encode()).hexdigest())
        sha = self.compute_cache_sha(
            advisory=advisory,
            lead=lead,
            scope_hash=scope_hash,
            extra_key=lead_brief[:200],
        )

        self.cache_dir.mkdir(parents=True, exist_ok=True)
        md_cache = self.cache_dir / f"{sha}.md"
        json_cache = self.cache_dir / f"{sha}.json"

        if md_cache.is_file() and json_cache.is_file():
            plan_md = md_cache.read_text(encoding="utf-8")
            payload = json.loads(json_cache.read_text(encoding="utf-8"))
            chk, branches = self._build_checklist_from_payload(
                cid,
                payload,
                allow_active_testing=allow_active,
                extra_env_facts=environment_facts,
            )
            chk.save(cdir)
            return PlannerResult(
                case_id=cid,
                sha=sha,
                cached=True,
                plan_markdown=plan_md,
                plan_path=md_cache,
                checklist=chk,
                branches=branches,
            )

        if self.router is None:
            target = lead.target_asset if lead else (advisory.repo if advisory else str(scope.get("program_name") or ""))
            payload = {
                "environment_facts": list(environment_facts),
                "hypotheses": [
                    {
                        "id": "H1",
                        "statement": (lead.title if lead else (advisory.message if advisory else "Inspect primary entry point")),
                        "approach": lead.trigger_summary if lead else "Trace sink reachability",
                        "target_asset": target,
                        "entry_point": target,
                        "sink": lead.trigger_summary if lead else "",
                        "if_cond": "input reaches sink without validation",
                        "then_impact": "security boundary bypass",
                        "where": target,
                        "test": "offline unit/regression check",
                        "false_if": "guard rejects untrusted input",
                    }
                ],
            }
        else:
            context_blocks: list[str] = [
                f"Case ID: {cid}",
                f"Program: {scope.get('program_key') or scope.get('program_name')}",
                f"allow_active_testing: {allow_active}",
                f"exclusions: {json.dumps(scope.get('exclusions') or [])}",
            ]
            if advisory is not None:
                context_blocks.append(advisory.to_planner_block())
            if lead is not None:
                context_blocks.append(
                    f"Lead {lead.lead_id} ({lead.lane}): {lead.title}\n"
                    f"Trigger: {lead.trigger_summary}\nTarget: {lead.target_asset}"
                )
            if lead_brief:
                context_blocks.append(f"Lead Analyst Brief:\n{lead_brief}")
            if environment_facts:
                context_blocks.append("Environment Facts:\n" + "\n".join(f"- {f}" for f in environment_facts))

            messages = [
                ChatMessage(
                    role="system",
                    content=(
                        f"{self.system_prompt}\n\n"
                        "Return ONLY a JSON object with keys: environment_facts (list of str) and "
                        "hypotheses (ordered list of objects with id, statement, approach, target_asset, "
                        "entry_point, sink, if_cond, then_impact, where, test, false_if)."
                    ),
                ),
                ChatMessage(role="user", content="\n\n".join(context_blocks)),
            ]
            completion = await self.router.complete(
                self.role_name,
                messages,
                case_id=cid,
                task_id=task_id,
                response_format={"type": "json_object"},
            )
            payload = parse_json_object(completion.content)

        plan_md = _render_plan_markdown(
            sha=sha,
            environment_facts=payload.get("environment_facts") or environment_facts,
            hypotheses=payload.get("hypotheses") or (),
        )
        md_cache.write_text(plan_md, encoding="utf-8")
        json_cache.write_text(json.dumps(payload, indent=2), encoding="utf-8")

        chk, branches = self._build_checklist_from_payload(
            cid,
            payload,
            allow_active_testing=allow_active,
            extra_env_facts=environment_facts,
        )
        chk.save(cdir)
        return PlannerResult(
            case_id=cid,
            sha=sha,
            cached=False,
            plan_markdown=plan_md,
            plan_path=md_cache,
            checklist=chk,
            branches=branches,
        )
