"""Dedicated ``browser_worker`` LLM worker and Wave 2B Layer-3 ``LightpandaPageObserver``."""

from __future__ import annotations

import asyncio
import concurrent.futures
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable, Mapping, Optional, Sequence
from urllib.parse import urlsplit

from bounty_hunter.browser.actions import BrowserJob, BrowserJobResult, run_browser_job
from bounty_hunter.browser.engine import BrowserEngine, validate_loopback_proxy_url
from bounty_hunter.core.payability import max_payout, verify_policy_quote
from bounty_hunter.llm.router import LLMRouter
from bounty_hunter.llm.types import ChatMessage

try:
    from bounty_hunter.platforms.base import ObservedPage  # type: ignore[import-not-found]
except ImportError:

    @dataclass(frozen=True)
    class ObservedPage:  # type: ignore[no-redef]
        """Fallback matching ``bounty_hunter.platforms.base.ObservedPage`` when platforms is unmerged."""

        url: str
        raw_text: str = ""
        extracted_json: Mapping[str, Any] = field(default_factory=dict)
        policy_evidence: str = ""
        captcha_or_wall: bool = False
        error: str = ""


_JSON_FENCE_RE = re.compile(r"^\s*```(?:json)?\s*|\s*```\s*$", re.IGNORECASE)
_PAYOUT_LINE_RE = re.compile(
    r"[^\n.]*(?:\$[0-9][0-9,]*|monetary bount|cash bount|bounty amounts?|reward)[^\n.]*[.\n]?",
    re.IGNORECASE,
)

JobRunner = Callable[..., Awaitable[BrowserJobResult]]


def _parse_llm_json(raw: str) -> dict[str, Any]:
    cleaned = _JSON_FENCE_RE.sub("", (raw or "").strip()).strip()
    if not cleaned:
        return {}
    try:
        obj = json.loads(cleaned)
        return obj if isinstance(obj, dict) else {}
    except ValueError:
        start = cleaned.find("{")
        end = cleaned.rfind("}")
        if start != -1 and end > start:
            try:
                obj = json.loads(cleaned[start : end + 1])
                return obj if isinstance(obj, dict) else {}
            except ValueError:
                return {}
        return {}


class BrowserWorker:
    """Executes browser jobs and extracts policy/DOM facts via ``LLMRouter('browser_worker')``."""

    def __init__(
        self,
        *,
        router: Optional[LLMRouter] = None,
        engine: Optional[BrowserEngine] = None,
        role: str = "browser_worker",
        job_runner: Optional[JobRunner] = None,
    ) -> None:
        self.router = router
        self.engine = engine
        self.role = role
        self._job_runner: JobRunner = job_runner or run_browser_job

    async def run_job(self, job: BrowserJob) -> BrowserJobResult:
        return await self._job_runner(job, engine=self.engine)

    async def extract_policy_facts(
        self,
        url: str,
        *,
        raw_text: str,
        platform_id: str = "",
        handle: str = "",
        case_id: str = "",
    ) -> tuple[dict[str, Any], str]:
        """Extract structured policy JSON + verbatim ``policy_evidence`` verified against ``raw_text``."""
        extracted: dict[str, Any] = {}
        quote = ""

        if self.router is not None and self.role in self.router.roles and raw_text.strip():
            system_msg = ChatMessage(
                role="system",
                content=(
                    "You extract bug bounty policy metadata from rendered page text. "
                    "Return ONLY a JSON object with keys: name, offers_bounties (bool), "
                    "payout_currency (string), max_payout (int), submission_state (open/closed), "
                    "policy_evidence (EXACT verbatim substring copied from the page text proving payout/rules), "
                    "and assets (list of {asset_type, identifier, bounty_eligible}). "
                    "Never invent or paraphrase policy_evidence."
                ),
            )
            user_msg = ChatMessage(
                role="user",
                content=(
                    f"Platform: {platform_id or 'unknown'}\n"
                    f"Handle: {handle or 'unknown'}\n"
                    f"URL: {url}\n\n"
                    f"Rendered page text:\n{raw_text[:12000]}"
                ),
            )
            completion = await self.router.complete(
                self.role,
                [system_msg, user_msg],
                case_id=case_id,
                stage=self.role,
                response_format={"type": "json_object"},
            )
            extracted = _parse_llm_json(completion.content)
            candidate_quote = str(extracted.get("policy_evidence") or "").strip()
            if candidate_quote and verify_policy_quote(raw_text, candidate_quote):
                quote = candidate_quote
            else:
                extracted.pop("policy_evidence", None)

        if not quote and self.router is None and raw_text.strip():
            match = _PAYOUT_LINE_RE.search(raw_text)
            if match:
                candidate = match.group(0).strip()
                if verify_policy_quote(raw_text, candidate):
                    quote = candidate

        if "max_payout" not in extracted and raw_text:
            amt = max_payout({"policy": raw_text})
            if amt > 0:
                extracted["max_payout"] = amt

        return extracted, quote


class LightpandaPageObserver:
    """Layer-3 website observer adapter matching Wave 2B ``platforms.base.PageObserver``."""

    def __init__(
        self,
        *,
        router: Optional[LLMRouter] = None,
        engine: Optional[BrowserEngine] = None,
        directory_hosts: Sequence[str] = (),
        case_name: str = "scout-observer",
        state_dir: Optional[Path | str] = None,
        proxy_socket: Optional[Path | str] = None,
        proxy_url: Optional[str] = None,
        audit_path: Optional[Path | str] = None,
        allow_loopback_http: bool = False,
        allowed_loopback_ports: Sequence[int] = (),
        job_runner: Optional[JobRunner] = None,
    ) -> None:
        self.worker = BrowserWorker(router=router, engine=engine, job_runner=job_runner)
        self.directory_hosts = tuple(h.strip().lower() for h in directory_hosts if str(h).strip())
        self.case_name = case_name
        self.state_dir = state_dir
        self.proxy_socket = proxy_socket
        self.proxy_url = validate_loopback_proxy_url(proxy_url)
        self.audit_path = audit_path
        self.allow_loopback_http = bool(allow_loopback_http)
        self.allowed_loopback_ports = tuple(int(p) for p in allowed_loopback_ports)
        self._has_custom_runner = job_runner is not None or engine is not None

    async def observe_async(
        self,
        url: str,
        *,
        platform_id: str = "",
        handle: str = "",
    ) -> ObservedPage:
        hosts = self.directory_hosts
        if not hosts:
            host = (urlsplit(url).hostname or "").lower()
            hosts = (host,) if host else ()

        if not self._has_custom_runner and not self.proxy_url and not self.allow_loopback_http:
            return ObservedPage(
                url=url,
                error="scope_denied: LightpandaPageObserver requires a validated loopback proxy_url",
            )

        job = BrowserJob(
            action="extract_policy",
            url=url,
            mode="scout",
            directory_hosts=hosts,
            case_name=self.case_name,
            state_dir=self.state_dir,
            proxy_socket=self.proxy_socket,
            proxy_url=self.proxy_url,
            audit_path=self.audit_path,
            allow_loopback_http=self.allow_loopback_http,
            allowed_loopback_ports=self.allowed_loopback_ports,
        )
        res = await self.worker.run_job(job)
        if res.blocker is not None:
            is_wall = res.blocker.kind == "submission_only_human_action"
            return ObservedPage(
                url=url,
                raw_text=res.raw_text,
                captcha_or_wall=is_wall,
                error=f"{res.blocker.kind}: {res.blocker.reason}",
            )
        if not res.ok:
            return ObservedPage(
                url=url,
                raw_text=res.raw_text,
                error=res.error or "browser observation failed",
            )

        extracted, quote = await self.worker.extract_policy_facts(
            url,
            raw_text=res.raw_text,
            platform_id=platform_id,
            handle=handle,
        )
        return ObservedPage(
            url=res.final_url or url,
            raw_text=res.raw_text,
            extracted_json=extracted,
            policy_evidence=quote,
            captcha_or_wall=False,
            error="",
        )

    def observe(
        self,
        url: str,
        *,
        platform_id: str = "",
        handle: str = "",
    ) -> ObservedPage:
        """Synchronous ``PageObserver.observe`` entrypoint safe inside or outside an event loop."""
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(self.observe_async(url, platform_id=platform_id, handle=handle))

        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            return pool.submit(
                asyncio.run,
                self.observe_async(url, platform_id=platform_id, handle=handle),
            ).result()
