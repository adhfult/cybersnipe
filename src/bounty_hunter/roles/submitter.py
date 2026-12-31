"""SubmitterRole: fail-closed owner-approval gate, atomic consumption, and inspect_and_draft staging."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Mapping, Optional

from bounty_hunter.browser.actions import BrowserBlocker
from bounty_hunter.browser.worker import BrowserWorker
from bounty_hunter.core.models import utc_now
from bounty_hunter.core.store import Store
from bounty_hunter.platforms.registry import ProgramRegistry
from bounty_hunter.roles._common import resolve_role_prompt
from bounty_hunter.security import contracts, disclosure


@dataclass
class SubmitterResult:
    """Outcome of ``SubmitterRole`` gating and draft staging."""

    case_id: str
    finding_id: str
    approval_id: str
    status: str  # draft_staged | blocked
    submission_path: Optional[Path] = None
    blocker: Optional[BrowserBlocker] = None
    details: dict[str, Any] = field(default_factory=dict)


class SubmitterRole:
    """Owner-gated draft stager enforcing ``submit_gate`` + atomic approval consumption."""

    def __init__(
        self,
        registry: ProgramRegistry,
        *,
        store: Optional[Store] = None,
        browser_worker: Optional[BrowserWorker] = None,
        job_name: Optional[str] = None,
        workspace: Optional[Path | str] = None,
        config: Any = None,
    ) -> None:
        self.registry = registry
        self.store = store
        self.browser_worker = browser_worker
        self.job_name = job_name
        self.system_prompt = resolve_role_prompt(
            "submitter",
            job_name=job_name,
            workspace=workspace,
            config=config,
        ).text

    def check_gate(
        self,
        case_dir: Path,
        finding_dir: Path,
        *,
        review: Mapping[str, Any],
        approval: Mapping[str, Any],
        case_id: str,
        author: str = "bounty",
        researcher_family: Optional[str] = None,
        second_opinion_required: bool = True,
        now: Optional[datetime] = None,
    ) -> tuple[str, str]:
        """Run full fail-closed ``contracts.submit_gate`` without submitting."""
        disclosure.require(
            isinstance(second_opinion_required, bool),
            "second_opinion_required must be a bool",
        )
        stamp = now or utc_now()
        receipt = disclosure.verify(
            self.store, Path(case_dir), Path(finding_dir), stamp,
            supplied=approval, review=review, author=author, family=researcher_family,
            second_opinion_required=second_opinion_required,
        )
        disclosure.require(case_id == receipt["case_id"], "case mismatch")
        return receipt["finding_id"], receipt["approval_id"]

    def validate_submitted_url(
        self,
        platform_id: str,
        url: str,
        *,
        handle: Optional[str] = None,
    ) -> str:
        """Validate a submitted report URL strictly via ``ProgramRegistry.canonical_report_url``."""
        canonical = self.registry.canonical_report_url(platform_id, url, handle=handle)
        if canonical is None:
            raise contracts.ContractDenied(
                f"invalid or unverified canonical report URL for {platform_id!r}: {url!r}"
            )
        return canonical

    async def run(
        self,
        case_dir: Path,
        finding_dir: Path,
        *,
        case_id: str,
        platform_id: str,
        handle: str = "",
        review: Mapping[str, Any],
        approval: Optional[Mapping[str, Any]] = None,
        approval_path: Optional[Path] = None,
        author: str = "bounty",
        researcher_family: Optional[str] = None,
        second_opinion_required: bool = True,
        mode: str = "inspect_and_draft",
        target_submit_url: str = "",
        proxy_url: Optional[str] = None,
        proxy_socket: Optional[Path] = None,
        now: Optional[datetime] = None,
    ) -> SubmitterResult:
        """Record the result locally. Public disclosure is always manual."""
        cdir, fdir = Path(case_dir), Path(finding_dir)
        disclosure.require(mode == "inspect_and_draft" and not target_submit_url,
                           "only local drafts are supported")
        disclosure.require(isinstance(second_opinion_required, bool),
                           "second_opinion_required must be a bool")
        disclosure.require(case_id == cdir.name and approval is not None
                           and approval_path in (None, fdir / "approval.json"), "invalid decision context")
        stamp = now or utc_now()
        receipt = disclosure.verify(
            self.store, cdir, fdir, stamp, consume=True, supplied=approval,
            review=review, author=author, family=researcher_family,
            recipient=(platform_id, handle),
            second_opinion_required=second_opinion_required,
        )
        finding_id, approval_id = fdir.name, receipt["approval_id"]
        staged = {
            "material_hash": receipt["material_hash"],
            "status": "draft",
            "mode": "inspect_and_draft",
            "platform": platform_id,
            "handle": handle,
            "case_id": case_id,
            "finding_id": finding_id,
            "approval_id": approval_id,
            "scope_hash": receipt["scope_hash"],
            "staged_at": (now or utc_now()).isoformat(),
        }
        submission_path = fdir / "submission.json"
        disclosure.export(submission_path, staged)

        return SubmitterResult(
            case_id=case_id,
            finding_id=finding_id,
            approval_id=approval_id,
            status="draft_staged",
            submission_path=submission_path,
            details=staged,
        )
