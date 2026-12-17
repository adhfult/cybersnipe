"""SubmitterRole: fail-closed owner-approval gate, atomic consumption, and inspect_and_draft staging."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Mapping, Optional
from urllib.parse import urlsplit

from bounty_hunter.browser.actions import BrowserBlocker, BrowserJob, BrowserJobResult, run_browser_job
from bounty_hunter.browser.worker import BrowserWorker
from bounty_hunter.core.models import utc_now
from bounty_hunter.core.store import Store
from bounty_hunter.platforms.registry import ProgramRegistry
from bounty_hunter.roles._common import resolve_role_prompt
from bounty_hunter.security import contracts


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
        return contracts.submit_gate(
            case_dir,
            finding_dir,
            dict(review),
            dict(approval),
            case_id,
            author,
            now=now,
            second_opinion_required=second_opinion_required,
            researcher_family=researcher_family,
            require_distinct_family=True,
        )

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
        """Verify ``submit_gate``, inspect/stage draft, and only then atomically consume approval."""
        if mode not in ("inspect_and_draft",):
            raise contracts.ContractDenied(
                f"autonomous submission is prohibited; only 'inspect_and_draft' mode is permitted (got {mode!r})"
            )
        if approval is None:
            raise contracts.ContractDenied("submission requires a specific owner approval record")

        cdir = Path(case_dir).resolve()
        fdir = Path(finding_dir).resolve()
        approval_copy = dict(approval)
        finding_id, approval_id = self.check_gate(
            cdir,
            fdir,
            review=review,
            approval=approval_copy,
            case_id=case_id,
            author=author,
            researcher_family=researcher_family,
            second_opinion_required=second_opinion_required,
            now=now,
        )

        scope = json.loads((cdir / contracts.SCOPE_NAME).read_text(encoding="utf-8"))
        expected_hash = contracts.scope_hash(scope)

        # Validate target_submit_url and perform read-only draft inspection BEFORE consuming approval
        # so an invalid URL or CAPTCHA/login blocker never burns the single-use owner approval.
        if target_submit_url:
            parsed_url = urlsplit(target_submit_url)
            host = (parsed_url.hostname or "").lower()
            if parsed_url.scheme != "https" or not host or parsed_url.username or parsed_url.password:
                raise contracts.ContractDenied(
                    f"target_submit_url must be a clean https:// URL without credentials: {target_submit_url!r}"
                )
            job = BrowserJob(
                action="stage_submission_draft",
                url=target_submit_url,
                mode="scout",
                scope=scope,
                directory_hosts=(host,),
                proxy_url=proxy_url,
                proxy_socket=proxy_socket,
            )
            if self.browser_worker is not None:
                job_res: BrowserJobResult = await self.browser_worker.run_job(job)
            else:
                job_res = await run_browser_job(job)
            if job_res.blocker is not None:
                return SubmitterResult(
                    case_id=case_id,
                    finding_id=finding_id,
                    approval_id=approval_id,
                    status="blocked",
                    blocker=job_res.blocker,
                    details={"error": job_res.error, "url": target_submit_url},
                )

        if self.store is not None:
            consumed_in_db = self.store.consume_approval_atomic(
                approval_id,
                case_id=case_id,
                finding_id=finding_id,
                scope_hash=expected_hash,
                now=now,
            )
            if not consumed_in_db:
                raise contracts.ContractDenied(
                    f"approval {approval_id!r} could not be atomically consumed (already used, stale, or mismatched)"
                )

        target_approval_path = approval_path or (fdir / "approval.json")
        contracts.consume_approval(
            approval_copy,
            path=target_approval_path if target_approval_path.exists() else None,
            now=now,
        )

        staged = {
            "status": "draft",
            "mode": "inspect_and_draft",
            "platform": platform_id,
            "handle": handle,
            "case_id": case_id,
            "finding_id": finding_id,
            "approval_id": approval_id,
            "scope_hash": expected_hash,
            "staged_at": (now or utc_now()).isoformat(),
        }
        submission_path = fdir / "submission.json"
        submission_path.write_text(json.dumps(staged, indent=2) + "\n", encoding="utf-8")

        return SubmitterResult(
            case_id=case_id,
            finding_id=finding_id,
            approval_id=approval_id,
            status="draft_staged",
            submission_path=submission_path,
            details=staged,
        )
