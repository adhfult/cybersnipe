"""Native standalone async tool-calling harness over LLMRouter + ExecutionSandbox + Watchdog."""

from __future__ import annotations

import asyncio
import hashlib
import json
from pathlib import Path
from typing import Any, Awaitable, Callable, Mapping, Optional, Sequence

from bounty_hunter.core.budget_scaler import BudgetError, BudgetScaler
from bounty_hunter.core.checklist import HypothesisChecklist
from bounty_hunter.core.models import BudgetTier, Hypothesis, Role, StrategyBranch, WatchdogAction
from bounty_hunter.core.watchdog import Watchdog
from bounty_hunter.harnesses.base import (
    AgentHarness,
    EventCallback,
    HarnessEvent,
    HarnessTelemetryBridge,
    WorkerOutcome,
    WorkerRequest,
    role_to_default_profile,
    sanitize_http_headers,
)
from bounty_hunter.llm.providers.base import BudgetExceededError, LLMError, PermanentLLMError, TransientLLMError
from bounty_hunter.llm.router import LLMRouter
from bounty_hunter.llm.types import ChatMessage, ToolCall, ToolDef
from bounty_hunter.sandboxes import create_sandbox
from bounty_hunter.sandboxes.base import ExecutionSandbox, SandboxSpec
from bounty_hunter.sandboxes.bwrap import SANDBOX_HELPERS, SandboxPolicyError
from bounty_hunter.security import fix_guard, scope_guard

NATIVE_TOOLS: tuple[ToolDef, ...] = (
    ToolDef(
        name="sandbox_exec",
        description="Run a shell command strictly inside the isolated sandbox.",
        parameters={
            "type": "object",
            "properties": {
                "command": {"type": "string"},
                "cwd": {"type": "string"},
                "timeout": {"type": "integer"},
            },
            "required": ["command"],
        },
    ),
    ToolDef(
        name="read_file",
        description="Read lines from a file inside the sandboxed workspace.",
        parameters={
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "start_line": {"type": "integer"},
                "end_line": {"type": "integer"},
            },
            "required": ["path"],
        },
    ),
    ToolDef(
        name="search_files",
        description="Search for a regex/text pattern inside the sandboxed workspace.",
        parameters={
            "type": "object",
            "properties": {
                "pattern": {"type": "string"},
                "path": {"type": "string"},
            },
            "required": ["pattern"],
        },
    ),
    ToolDef(
        name="scope_fetch",
        description="Fetch an in-scope HTTPS URL through scope_guard and the sandbox scope proxy.",
        parameters={
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "method": {"type": "string"},
                "headers": {"type": "object"},
            },
            "required": ["url"],
        },
    ),
    ToolDef(
        name="checklist_update",
        description="Update checklist.json hypothesis status and optionally unlock the next BudgetTier with mechanical proof.",
        parameters={
            "type": "object",
            "properties": {
                "hypothesis_id": {"type": "string"},
                "status": {"type": "string"},
                "statement": {"type": "string"},
                "approach": {"type": "string"},
                "sink": {"type": "string"},
                "entry_point": {"type": "string"},
                "evidence_refs": {"type": "array", "items": {"type": "string"}},
                "summary": {"type": "string"},
                "unlock_tier": {"type": "string"},
                "reachable_sink": {"type": "boolean"},
                "has_hypothesis": {"type": "boolean"},
                "poc_confirmed": {"type": "boolean"},
                "reliable_poc": {"type": "boolean"},
                "non_duplicate": {"type": "boolean"},
                "cash_eligible": {"type": "boolean"},
            },
            "required": ["hypothesis_id", "status"],
        },
    ),
    ToolDef(
        name="finding_draft",
        description=(
            "Create or update a durable finding packet under findings/<finding_id>/finding.json "
            "and copy referenced evidence into the finding's evidence/ directory."
        ),
        parameters={
            "type": "object",
            "properties": {
                "finding_id": {"type": "string"},
                "title": {"type": "string"},
                "asset": {"type": "string"},
                "scope_entry": {"type": "string"},
                "severity": {"type": "string"},
                "summary": {"type": "string"},
                "confirmed_impact": {"type": "string"},
                "reproduction_steps": {"type": "array", "items": {"type": "string"}},
                "evidence": {"type": "array", "items": {"type": "string"}},
                "evidence_refs": {"type": "array", "items": {"type": "string"}},
                "bounty_eligible": {"type": "boolean"},
                "poc_command": {"type": "string"},
                "cwe": {"type": "string"},
                "duplicate_check": {"type": "object"},
                "fix_attached": {"type": "boolean"},
            },
            "required": ["finding_id"],
        },
    ),
    ToolDef(
        name="verify_fix",
        description="Verify a finding's fix packet (fix.json, fix.patch, fix-test/) with fix_guard.",
        parameters={
            "type": "object",
            "properties": {"finding_id": {"type": "string"}},
            "required": ["finding_id"],
        },
    ),
)


def _default_sandbox_factory(spec: SandboxSpec) -> ExecutionSandbox:
    return create_sandbox(spec, backend="bwrap")


class NativeHarness(AgentHarness):
    """Default standalone async Python tool-calling harness over :class:`LLMRouter`."""

    def __init__(
        self,
        *,
        router: Optional[LLMRouter] = None,
        sandbox_factory: Optional[Callable[[SandboxSpec], ExecutionSandbox]] = None,
        watchdog: Optional[Watchdog] = None,
        budget_scaler: Optional[BudgetScaler] = None,
        context_pruning_on_pivot: bool = True,
        max_turns_per_branch: Optional[int] = None,
        sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
        clock: Callable[[], float] = __import__("time").monotonic,
    ) -> None:
        self._router = router
        self._sandbox_factory = sandbox_factory or _default_sandbox_factory
        self._watchdog = watchdog
        self._budget_scaler = budget_scaler
        self.context_pruning_on_pivot = bool(context_pruning_on_pivot)
        self.max_turns_per_branch = max_turns_per_branch
        self._sleep_fn = sleep_fn
        self._clock = clock

    @property
    def name(self) -> str:
        return "native"

    @staticmethod
    def _resolve_contained(case_dir: Path, rel_path: str) -> Path:
        if not isinstance(rel_path, str) or not rel_path.strip() or "\x00" in rel_path:
            raise SandboxPolicyError(f"invalid relative path: {rel_path!r}")
        p = Path(rel_path)
        if p.is_absolute() or ".." in p.parts:
            raise SandboxPolicyError(f"path escapes case_dir: {rel_path!r}")
        cursor = case_dir
        for part in p.parts:
            if part in ("", "."):
                continue
            cursor = cursor / part
            if cursor.is_symlink():
                raise SandboxPolicyError(f"symlink rejected: {cursor}")
        resolved = (case_dir / p).resolve(strict=False)
        resolved.relative_to(case_dir.resolve(strict=True))
        return resolved

    @staticmethod
    def _load_scope(case_dir: Path) -> dict[str, Any]:
        for fname in ("scope.json", "researcher-scope.json"):
            cand = case_dir / fname
            if cand.is_file() and not cand.is_symlink():
                data = json.loads(cand.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    return data
        raise ValueError(f"missing scope.json in {case_dir}")

    async def _run_tool(
        self,
        tc: ToolCall,
        *,
        sandbox: ExecutionSandbox,
        case_dir: Path,
        bridge: HarnessTelemetryBridge,
        seen_reads: set[tuple[str, int]],
        seen_outputs: set[str],
    ) -> tuple[str, bool, Optional[int]]:
        """Execute a single tool inside sandbox/containment. Returns ``(output, has_progress, err_status)``."""
        args = dict(tc.arguments or {})
        name = tc.name

        if name == "sandbox_exec":
            cmd = str(args.get("command") or "")
            if not cmd.strip():
                return "error: command must be non-empty", False, None
            res = await sandbox.aexecute(
                cmd,
                cwd=str(args["cwd"]) if isinstance(args.get("cwd"), str) else None,
                timeout=int(args["timeout"]) if isinstance(args.get("timeout"), int) else None,
            )
            payload = {"returncode": res.returncode, "output": res.output[:16384], "timed_out": res.timed_out}
            output = res.output[:16384]
            digest = hashlib.sha256(f"{res.returncode}\x1f{output}".encode("utf-8", "replace")).hexdigest()
            progress = (
                res.returncode == 0
                and not res.timed_out
                and bool(output.strip())
                and digest not in seen_outputs
            )
            if output.strip():
                seen_outputs.add(digest)
            return json.dumps(payload), progress, None

        if name == "read_file":
            path = str(args.get("path") or "")
            start_line = max(1, int(args.get("start_line") or 1))
            end_line = int(args.get("end_line") or (start_line + 199))
            req_json = json.dumps({"path": path, "start": start_line, "end": end_line})
            py = (
                "python3 -c 'import json, sys; from pathlib import Path; "
                "req = json.load(sys.stdin); "
                "lines = Path(req[\"path\"]).read_text(encoding=\"utf-8\", errors=\"replace\").splitlines(); "
                "s = max(1, int(req[\"start\"])) - 1; e = max(s + 1, int(req[\"end\"])); "
                "print(\"\\n\".join(f\"{i+1}: {l}\" for i, l in enumerate(lines[s:e], start=s)))'"
            )
            res = await sandbox.aexecute(py, stdin_data=req_json)
            key = (path, start_line)
            progress = res.returncode == 0 and key not in seen_reads
            if res.returncode == 0:
                seen_reads.add(key)
            return res.output[:16384], progress, None

        if name == "search_files":
            pattern = str(args.get("pattern") or "")
            target = str(args.get("path") or ".")
            req_json = json.dumps({"pattern": pattern, "path": target})
            py = (
                "python3 -c 'import json, re, sys; from pathlib import Path; "
                "req = json.load(sys.stdin); rx = re.compile(req[\"pattern\"]); "
                "root = Path(req[\"path\"]); files = [root] if root.is_file() else sorted(root.rglob(\"*\")); "
                "hits = []\n"
                "for f in files:\n"
                " if not f.is_file() or f.is_symlink(): continue\n"
                " try:\n"
                "  for idx, ln in enumerate(f.read_text(\"utf-8\", \"replace\").splitlines(), 1):\n"
                "   if rx.search(ln): hits.append(f\"{f}:{idx}: {ln[:200]}\")\n"
                "   if len(hits) >= 100: break\n"
                " except OSError: pass\n"
                " if len(hits) >= 100: break\n"
                "print(\"\\n\".join(hits) if hits else \"NO_MATCHES\")'"
            )
            res = await sandbox.aexecute(py, stdin_data=req_json)
            output = res.output[:16384]
            stripped = output.strip()
            digest = hashlib.sha256(stripped.encode("utf-8", "replace")).hexdigest()
            progress = (
                res.returncode == 0
                and bool(stripped)
                and stripped != "NO_MATCHES"
                and digest not in seen_outputs
            )
            if stripped:
                seen_outputs.add(digest)
            return output, progress, None

        if name == "scope_fetch":
            url = str(args.get("url") or "")
            method = str(args.get("method") or "GET").strip().upper()
            try:
                clean_headers = sanitize_http_headers(args.get("headers"))
            except ValueError as exc:
                return f"scope_fetch denied: {exc}", False, None
            try:
                scope = self._load_scope(case_dir)
                scope_guard.authorize(scope, url, method=method)
            except (ValueError, TypeError) as exc:
                return f"scope_fetch denied: {exc}", False, 403
            req_json = json.dumps({"url": url, "method": method, "headers": clean_headers})
            py = (
                f"python3 -c 'import json, sys; sys.path.insert(0, {SANDBOX_HELPERS!r}); "
                "import scope_client; req = json.load(sys.stdin); "
                "st, _, body = scope_client.fetch(req[\"url\"], method=req[\"method\"], headers=req[\"headers\"]); "
                "print(json.dumps({\"status\": st, \"body\": body.decode(\"utf-8\", \"replace\")[:16384]}))'"
            )
            res = await sandbox.aexecute(py, stdin_data=req_json)
            if res.returncode != 0:
                return f"scope_fetch error: {res.output[:500]}", False, (403 if "DENIED" in res.output else None)
            return res.output[:16384], True, None

        if name == "checklist_update":
            hid = str(args.get("hypothesis_id") or "").strip()
            status = str(args.get("status") or "testing").strip()
            if not hid:
                return "error: hypothesis_id is required", False, None
            refs = [str(r) for r in (args.get("evidence_refs") or ()) if str(r).strip()]
            for ref in refs:
                try:
                    p = self._resolve_contained(case_dir, ref)
                except (SandboxPolicyError, ValueError) as exc:
                    return f"error: invalid evidence_ref {ref!r}: {exc}", False, None
                if not p.is_file() or p.stat().st_size == 0:
                    return f"error: evidence_ref missing or empty: {ref!r}", False, None

            chk = HypothesisChecklist.from_case_dir(case_dir)
            hyp = chk.get_hypothesis(hid)
            if hyp is None:
                chk.add_hypothesis(
                    Hypothesis(
                        id=hid,
                        statement=str(args.get("statement") or hid),
                        approach=str(args.get("approach") or ""),
                        sink=str(args.get("sink") or ""),
                        entry_point=str(args.get("entry_point") or ""),
                        status=status,
                        evidence_refs=refs,
                        next_step=str(args.get("summary") or ""),
                        branch_id=bridge.branch_id,
                    )
                )
            else:
                chk.settle_hypothesis(hid, status=status, evidence_refs=refs, summary=str(args.get("summary") or ""))
            chk.save(case_dir)

            unlock_raw = args.get("unlock_tier")
            tier_msg = ""
            if unlock_raw:
                try:
                    target = BudgetTier(str(unlock_raw))
                    state = await bridge.unlock_tier(
                        target,
                        reachable_sink=bool(args.get("reachable_sink", False)),
                        has_hypothesis=bool(args.get("has_hypothesis", False)),
                        poc_confirmed=bool(args.get("poc_confirmed", False)),
                        evidence_refs=refs or (chk.get_hypothesis(hid).evidence_refs if chk.get_hypothesis(hid) else ()),
                        reliable_poc=bool(args.get("reliable_poc", False)),
                        non_duplicate=bool(args.get("non_duplicate", False)),
                        cash_eligible=bool(args.get("cash_eligible", False)),
                    )
                    tier_msg = f" unlocked={state.tier.value}"
                except (ValueError, BudgetError) as exc:
                    return f"error: tier unlock denied: {exc}", True, None
            return f"checklist updated: {hid}={status}{tier_msg}", True, None

        if name == "finding_draft":
            fid = str(args.get("finding_id") or "").strip()
            if not fid or "/" in fid or "\\" in fid or ".." in fid:
                return f"error: invalid finding_id {fid!r}", False, None

            def _list_arg(key: str) -> list[str]:
                raw = args.get(key)
                if raw is None:
                    return []
                if isinstance(raw, str):
                    return [raw] if raw.strip() else []
                if isinstance(raw, (list, tuple)):
                    return [str(item) for item in raw if str(item).strip()]
                raise ValueError(f"{key} must be an array of strings")

            try:
                from bounty_hunter.roles import finding_packet

                record = finding_packet.synthesize_finding(
                    case_dir,
                    fid,
                    case_id=str(args.get("case_id") or case_dir.name),
                    title=str(args.get("title") or ""),
                    asset=str(args.get("asset") or ""),
                    scope_entry=str(args.get("scope_entry") or ""),
                    severity=str(args.get("severity") or ""),
                    summary=str(args.get("summary") or ""),
                    confirmed_impact=str(args.get("confirmed_impact") or ""),
                    reproduction_steps=_list_arg("reproduction_steps"),
                    evidence=_list_arg("evidence"),
                    evidence_refs=_list_arg("evidence_refs"),
                    bounty_eligible=(
                        args["bounty_eligible"] if isinstance(args.get("bounty_eligible"), bool) else None
                    ),
                    poc_command=str(args.get("poc_command") or ""),
                    cwe=str(args.get("cwe") or ""),
                    duplicate_check=(
                        args.get("duplicate_check")
                        if isinstance(args.get("duplicate_check"), Mapping)
                        else None
                    ),
                    fix_attached=bool(args.get("fix_attached", False)),
                )
            except Exception as exc:  # noqa: BLE001 — tool errors must never crash the harness
                return f"finding_draft failed: {exc}", False, None
            return (
                json.dumps(
                    {
                        "finding_id": record.finding_id,
                        "path": f"findings/{record.finding_id}/finding.json",
                        "evidence": list(record.evidence),
                        "bounty_eligible": bool(record.bounty_eligible),
                    }
                ),
                True,
                None,
            )

        if name == "verify_fix":
            fid = str(args.get("finding_id") or "").strip()
            if not fid or "/" in fid or "\\" in fid or ".." in fid:
                return f"error: invalid finding_id {fid!r}", False, None
            try:
                fdir = self._resolve_contained(case_dir, f"findings/{fid}")
                fix = fix_guard.verify_fix(fdir)
            except (SandboxPolicyError, ValueError, fix_guard.FixError) as exc:
                return f"verify_fix failed: {exc}", False, None
            return json.dumps({"verified": True, "finding_id": fix["finding_id"], "pinned_ref": fix["pinned_ref"]}), True, None

        return f"error: unknown tool {name!r}", False, None

    async def execute(
        self,
        req: WorkerRequest,
        on_event: Optional[EventCallback] = None,
    ) -> WorkerOutcome:
        if self._router is None:
            return WorkerOutcome(
                status="error",
                summary="NativeHarness requires an LLMRouter instance",
                error="missing router",
            )

        case_dir = Path(req.case_dir).resolve()
        profile_name = req.profile_name or role_to_default_profile(req.role)
        spec = SandboxSpec(
            task_id=req.task_id,
            profile_name=profile_name,
            workspace=req.workspace_dir or (case_dir if profile_name not in ("reviewer_ro", "submitter_ro") else None),
            case_dir=case_dir if profile_name in ("reviewer_ro", "submitter_ro") else None,
            review_dir=(req.review_dir or case_dir / "review") if profile_name in ("reviewer_ro", "submitter_ro") else None,
        )

        bridge = HarnessTelemetryBridge(
            task_id=req.task_id,
            branch_id=req.branch_id,
            watchdog=self._watchdog or Watchdog(),
            budget_scaler=self._budget_scaler or BudgetScaler(),
            on_event=on_event,
            clock=self._clock,
        )

        role_name = req.role.value if isinstance(req.role, Role) else str(req.role)
        sys_msg = ChatMessage(
            role="system",
            content=req.system_prompt
            or (
                "You are an autonomous security researcher inside a sandboxed environment. "
                "Fail closed on missing or out-of-scope targets. Track hypotheses in checklist.json."
            ),
        )
        messages: list[ChatMessage] = [sys_msg, ChatMessage(role="user", content=req.prompt)]
        current_branch = StrategyBranch(
            branch_id=req.branch_id,
            case_id=req.case_id,
            hypothesis_id=req.hypothesis_id,
            title=req.hypothesis_id,
        )

        total_turns = 0
        branch_turns = 0
        branches_explored = 1
        seen_reads: set[tuple[str, int]] = set()
        seen_outputs: set[str] = set()
        warned_keys: dict[tuple[str, str, str], str] = {}
        highest_tier = bridge.budget.tier
        tier_order = (BudgetTier.TIER_0, BudgetTier.TIER_1, BudgetTier.TIER_2, BudgetTier.TIER_3)

        sandbox = self._sandbox_factory(spec)
        try:
            pf = sandbox.preflight()
            if not pf.ok:
                return WorkerOutcome(
                    status="error",
                    summary=f"Sandbox preflight failed: {pf.details}",
                    error=pf.details,
                )

            while True:
                if tier_order.index(bridge.budget.tier) > tier_order.index(highest_tier):
                    highest_tier = bridge.budget.tier

                turn_limit = req.max_turns or self.max_turns_per_branch or bridge.budget.max_turns
                if branch_turns >= turn_limit:
                    chk = HypothesisChecklist.from_case_dir(case_dir)
                    next_br = chk.pivot_branch(
                        current_branch=current_branch,
                        outcome="falsified",
                        summary_lines=[f"Branch {current_branch.branch_id} reached max_turns={turn_limit}"],
                    )
                    chk.save(case_dir)
                    if next_br is None:
                        return WorkerOutcome(
                            status="no_finding",
                            summary=f"Exhausted turn budget across {branches_explored} branch(es)",
                            final_tier=highest_tier,
                            turns_used=total_turns,
                            branches_explored=branches_explored,
                            watchdog_events=list(bridge.watchdog_events),
                            cost_usd=self._router.cost_tracker.get_case_spend(req.case_id) if req.case_id else 0.0,
                            total_tokens=self._router.cost_tracker.get_case_tokens(req.case_id) if req.case_id else 0,
                        )
                    branches_explored += 1
                    current_branch = next_br
                    branch_turns = 0
                    seen_reads.clear()
                    seen_outputs.clear()
                    warned_keys.clear()
                    bridge.reset_for_branch(current_branch.branch_id)
                    if self.context_pruning_on_pivot:
                        messages = [
                            sys_msg,
                            ChatMessage(
                                role="user",
                                content=(
                                    f"Previous branch closed.\nPruned summary:\n{current_branch.pruned_context}\n\n"
                                    f"Now investigate hypothesis {current_branch.hypothesis_id}: {current_branch.title}"
                                ),
                            ),
                        ]
                    continue

                total_turns += 1
                branch_turns += 1
                await bridge.emit(
                    HarnessEvent(
                        kind="turn_start",
                        task_id=req.task_id,
                        branch_id=current_branch.branch_id,
                        turn=total_turns,
                        budget_tier=bridge.budget.tier,
                    )
                )

                try:
                    completion = await self._router.complete(
                        role_name,
                        messages,
                        NATIVE_TOOLS,
                        case_id=req.case_id,
                        task_id=req.task_id,
                        exclude_families=req.exclude_families,
                    )
                except BudgetExceededError as exc:
                    return WorkerOutcome(
                        status="budget_exceeded",
                        summary=str(exc),
                        final_tier=highest_tier,
                        turns_used=total_turns,
                        branches_explored=branches_explored,
                        watchdog_events=list(bridge.watchdog_events),
                        cost_usd=self._router.cost_tracker.get_case_spend(req.case_id) if req.case_id else 0.0,
                        total_tokens=self._router.cost_tracker.get_case_tokens(req.case_id) if req.case_id else 0,
                        error=str(exc),
                    )
                except TransientLLMError as exc:
                    wd_ev = await bridge.observe_error(
                        status_code=exc.status_code,
                        message=str(exc),
                        turn=total_turns,
                    )
                    if wd_ev.action == WatchdogAction.BACKOFF:
                        await self._sleep_fn(0.05)
                        continue
                    return WorkerOutcome(
                        status="killed_by_watchdog",
                        summary=wd_ev.reason,
                        final_tier=highest_tier,
                        turns_used=total_turns,
                        branches_explored=branches_explored,
                        watchdog_events=list(bridge.watchdog_events),
                        cost_usd=self._router.cost_tracker.get_case_spend(req.case_id) if req.case_id else 0.0,
                        total_tokens=self._router.cost_tracker.get_case_tokens(req.case_id) if req.case_id else 0,
                        error=wd_ev.reason,
                    )
                except (PermanentLLMError, LLMError) as exc:
                    return WorkerOutcome(
                        status="error",
                        summary=str(exc),
                        final_tier=highest_tier,
                        turns_used=total_turns,
                        branches_explored=branches_explored,
                        watchdog_events=list(bridge.watchdog_events),
                        error=str(exc),
                    )

                if not completion.tool_calls:
                    await bridge.emit(
                        HarnessEvent(
                            kind="complete",
                            task_id=req.task_id,
                            branch_id=current_branch.branch_id,
                            turn=total_turns,
                            budget_tier=highest_tier,
                            message=completion.content,
                        )
                    )
                    return WorkerOutcome(
                        status="completed",
                        summary=completion.content,
                        final_tier=highest_tier,
                        turns_used=total_turns,
                        branches_explored=branches_explored,
                        watchdog_events=list(bridge.watchdog_events),
                        cost_usd=self._router.cost_tracker.get_case_spend(req.case_id) if req.case_id else 0.0,
                        total_tokens=self._router.cost_tracker.get_case_tokens(req.case_id) if req.case_id else 0,
                    )

                messages.append(
                    ChatMessage(role="assistant", content=completion.content, tool_calls=completion.tool_calls)
                )

                branch_killed = False
                kill_reason = ""
                turn_progress = False
                for tc in completion.tool_calls:
                    canonical_key = (
                        current_branch.branch_id,
                        tc.name,
                        json.dumps(dict(tc.arguments or {}), sort_keys=True, separators=(",", ":"), default=str),
                    )
                    if canonical_key in warned_keys:
                        wd_ev = await bridge.observe_action(
                            tc.name,
                            dict(tc.arguments or {}),
                            warned_keys[canonical_key],
                            has_progress=False,
                            turn=total_turns,
                            advance_idle=False,
                        )
                        if wd_ev.action == WatchdogAction.KILL_BRANCH:
                            branch_killed = True
                            kill_reason = wd_ev.reason
                            break

                    out_text, has_progress, err_status = await self._run_tool(
                        tc,
                        sandbox=sandbox,
                        case_dir=case_dir,
                        bridge=bridge,
                        seen_reads=seen_reads,
                        seen_outputs=seen_outputs,
                    )
                    if tier_order.index(bridge.budget.tier) > tier_order.index(highest_tier):
                        highest_tier = bridge.budget.tier
                    if has_progress:
                        turn_progress = True

                    if err_status is not None:
                        wd_ev = await bridge.observe_error(
                            status_code=err_status,
                            message=out_text,
                            turn=total_turns,
                        )
                    else:
                        wd_ev = await bridge.observe_action(
                            tc.name,
                            dict(tc.arguments or {}),
                            out_text[:160],
                            has_progress=has_progress,
                            turn=total_turns,
                            advance_idle=False,
                        )

                    if wd_ev.action == WatchdogAction.WARN:
                        warned_keys[canonical_key] = out_text[:160]
                        out_text = f"[WATCHDOG WARNING: {wd_ev.reason}. Change approach!]\n{out_text}"
                    elif wd_ev.action == WatchdogAction.KILL_BRANCH:
                        branch_killed = True
                        kill_reason = wd_ev.reason
                        break
                    else:
                        for k in [k for k in warned_keys if k != canonical_key]:
                            warned_keys.pop(k, None)

                    messages.append(
                        ChatMessage(role="tool", name=tc.name, tool_call_id=tc.id, content=out_text)
                    )

                if not branch_killed:
                    wd_turn = await bridge.observe_turn(
                        has_progress=turn_progress,
                        turn=total_turns,
                    )
                    if wd_turn.action == WatchdogAction.KILL_BRANCH:
                        branch_killed = True
                        kill_reason = wd_turn.reason

                if branch_killed:
                    chk = HypothesisChecklist.from_case_dir(case_dir)
                    next_br = chk.pivot_branch(
                        current_branch=current_branch,
                        outcome="falsified",
                        summary_lines=[f"Watchdog terminated {current_branch.branch_id}: {kill_reason}"],
                    )
                    chk.save(case_dir)
                    if next_br is None:
                        return WorkerOutcome(
                            status="killed_by_watchdog",
                            summary=kill_reason,
                            final_tier=highest_tier,
                            turns_used=total_turns,
                            branches_explored=branches_explored,
                            watchdog_events=list(bridge.watchdog_events),
                            cost_usd=self._router.cost_tracker.get_case_spend(req.case_id) if req.case_id else 0.0,
                            total_tokens=self._router.cost_tracker.get_case_tokens(req.case_id) if req.case_id else 0,
                            error=kill_reason,
                        )

                    branches_explored += 1
                    current_branch = next_br
                    branch_turns = 0
                    seen_reads.clear()
                    seen_outputs.clear()
                    warned_keys.clear()
                    bridge.reset_for_branch(current_branch.branch_id)
                    await bridge.emit(
                        HarnessEvent(
                            kind="pivot",
                            task_id=req.task_id,
                            branch_id=current_branch.branch_id,
                            turn=total_turns,
                            budget_tier=bridge.budget.tier,
                            message=f"Pivoted to {current_branch.hypothesis_id}: {kill_reason}",
                        )
                    )
                    if self.context_pruning_on_pivot:
                        messages = [
                            sys_msg,
                            ChatMessage(
                                role="user",
                                content=(
                                    f"Prior branch terminated ({kill_reason}).\n"
                                    f"Pruned summary:\n{current_branch.pruned_context}\n\n"
                                    f"Investigate hypothesis {current_branch.hypothesis_id}: {current_branch.title}"
                                ),
                            ),
                        ]
        finally:
            sandbox.cleanup()
