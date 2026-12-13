"""HackenProof platform adapter (mirror for catalog + Layer-3 observer for live verification)."""

from __future__ import annotations

import re
from typing import Optional

from bounty_hunter.core.models import ProgramDetail, ProgramSummary
from bounty_hunter.platforms.base import (
    DuplicateHit,
    PlatformAdapter,
    PlatformError,
    PlatformSubmissionSchema,
    match_canonical_url,
    unverified_detail,
)
from bounty_hunter.platforms.mirrors import BOUNTY_TARGETS_MIRROR_URLS, MirrorProgram, parse_bounty_targets_mirror

_HP_REPORT_URL_RE = re.compile(r"^https://hackenproof\.com/reports/([A-Za-z0-9-]+)\Z")


class HackenProofAdapter(PlatformAdapter):
    """Fail-closed HackenProof adapter using Layer-2 mirror for catalog and Layer-3 observer for live checks."""

    @property
    def platform_id(self) -> str:
        return "hackenproof"

    @property
    def display_name(self) -> str:
        return "HackenProof"

    def directory_hosts(self) -> tuple[str, ...]:
        return ("hackenproof.com",)

    def _load_mirror(self) -> list[MirrorProgram]:
        try:
            payload = self._fetch_json(BOUNTY_TARGETS_MIRROR_URLS["hackenproof"])
            return parse_bounty_targets_mirror("hackenproof", payload)
        except PlatformError:
            return []

    def sync_catalog(self, *, limit: Optional[int] = None) -> list[ProgramSummary]:
        summaries = [m.summary for m in self._load_mirror()]
        if limit is not None and limit >= 0:
            return summaries[:limit]
        return summaries

    def fetch_program_detail(self, handle: str, *, allow_mirror_fallback: bool = False) -> ProgramDetail:
        clean_handle = str(handle or "").strip()
        if not clean_handle:
            raise ValueError("handle must be non-empty")

        mirror_entry: Optional[MirrorProgram] = None
        for entry in self._load_mirror():
            if entry.summary.handle.lower() == clean_handle.lower():
                mirror_entry = entry
                break

        if mirror_entry is not None and mirror_entry.archived:
            return unverified_detail(
                platform=self.platform_id,
                handle=clean_handle,
                name=mirror_entry.summary.name,
                program_url=mirror_entry.summary.program_url,
                policy_url=mirror_entry.summary.policy_url,
                reason=f"{clean_handle}: program is archived on HackenProof",
                assets=mirror_entry.assets,
                exclusions=mirror_entry.exclusions,
                accepted_payout_currencies=self.accepted_payout_currencies,
            )

        fallback_assets = mirror_entry.assets if mirror_entry is not None else ()
        program_url = mirror_entry.summary.program_url if mirror_entry else f"https://hackenproof.com/programs/{clean_handle}"

        # Mirror alone NEVER authorizes cash-paying research; live verification requires Layer-3 observer.
        if self.page_observer is not None:
            extra_limits = {}
            if mirror_entry is not None:
                extra_limits["triaged_by_hackenproof"] = mirror_entry.triaged_by_platform
            return self._observe_layer3_detail(
                handle=clean_handle,
                url=program_url,
                fallback_assets=fallback_assets,
                program_url=program_url,
                policy_url=program_url,
                extra_rate_limits=extra_limits,
            )

        return unverified_detail(
            platform=self.platform_id,
            handle=clean_handle,
            name=mirror_entry.summary.name if mirror_entry else clean_handle,
            program_url=program_url,
            policy_url=program_url,
            reason="HackenProof mirror-only data cannot authorize cash-paying research without Layer-3 verification",
            assets=fallback_assets if allow_mirror_fallback else (),
            accepted_payout_currencies=self.accepted_payout_currencies,
        )

    def search_duplicates(self, handle: str, terms: str, *, limit: int = 10) -> list[DuplicateHit]:
        return []

    def canonical_report_url(self, url: str) -> Optional[str]:
        return match_canonical_url(_HP_REPORT_URL_RE, url)

    def submission_schema(self) -> PlatformSubmissionSchema:
        return PlatformSubmissionSchema(
            platform_id=self.platform_id,
            severity_taxonomy="hackenproof_tier",
            severity_levels=("low", "medium", "high", "critical"),
            required_fields=("title", "asset", "severity", "summary", "impact", "reproduction_steps"),
            optional_fields=("cwe", "cvss_vector", "patch_attached", "evidence"),
            supports_patch_attachment=True,
            supports_cwe=True,
            supports_cvss=True,
        )
