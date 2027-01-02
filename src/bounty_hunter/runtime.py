"""Shared runtime builders for the CLI and autonomous campaign.

These helpers assemble the platform registry, notification dispatcher, task
runner, and locked store.  They live outside ``cli`` so the campaign engine can
reuse them without creating a static import cycle.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from contextlib import ExitStack, closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Optional

from bounty_hunter.core.budget_scaler import BudgetScaler
from bounty_hunter.core.config import LoadedConfig, second_opinion_is_assigned
from bounty_hunter.core.locking import LockContentionError, WorkspaceLock
from bounty_hunter.core.models import (
    CaseRecord,
    ProgramDetail,
    ProgramSummary,
    Role,
    ScopeAsset,
    TaskRecord,
    TaskStatus,
    utc_now,
)
from bounty_hunter.core.notifications import NotificationDispatcher, NotificationOutbox
from bounty_hunter.core.orchestrator import TaskRunner
from bounty_hunter.core.state_machine import StateMachine
from bounty_hunter.core.store import Store
from bounty_hunter.core.watchdog import Watchdog
from bounty_hunter.llm.router import LLMRouter
from bounty_hunter.platforms import (
    BugcrowdAdapter,
    DirectVendorAdapter,
    HackenProofAdapter,
    HackerOneAdapter,
    HuntrAdapter,
    ImmunefiAdapter,
    IntigritiAdapter,
    ProgramRegistry,
    YesWeHackAdapter,
)
from bounty_hunter.roles import PipelineRunner
from bounty_hunter.roles.researcher import ResearcherRole
from bounty_hunter.roles.scout import ScoutRole
from bounty_hunter.security import contracts, fix_guard, proxy_manager, remediation_queue


def _db_path(ws: Path) -> Path:
    return ws / "state" / "pipeline.db"


def _parse_dt_safe(raw: Any) -> Optional[datetime]:
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip()
    try:
        parsed = datetime.fromisoformat(text[:-1] + "+00:00" if text.endswith("Z") else text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=timezone.utc)


def _sanitize_task_error(value: Any, limit: int = 500) -> str:
    """Return a single-line task reason with common secret shapes redacted."""
    text = str(value if value is not None else "")
    text = text.replace("\r", " ").replace("\n", " ").replace("\x00", " ")
    text = re.sub(r"\s+", " ", text).strip()
    # Redact URL userinfo credentials and auth headers before generic key/value redaction.
    text = re.sub(r"(?i)\b(https?://)[^/\s:@]+:[^/\s@]+@", r"\1<redacted>@", text)
    text = re.sub(
        r"(?i)\b(authorization|proxy-authorization)\b\s*[:=]\s*"
        r"(?:bearer|basic|token|digest)?\s*[^\s,;]+",
        r"\1=<redacted>",
        text,
    )
    text = re.sub(r"(?i)\bbearer\s+[A-Za-z0-9._~+/-]{8,}=*", "Bearer <redacted>", text)
    text = re.sub(
        r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b",
        "<redacted>",
        text,
    )
    text = re.sub(r"\bsk-[A-Za-z0-9_-]{8,}\b", "<redacted>", text)
    text = re.sub(
        r"(?i)\b(api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|"
        r"token|secret|client[_-]?secret|password|passwd|private[_-]?key|"
        r"cookie|session[_-]?id)\b\s*[:=]\s*(?:\"[^\"]*\"|'[^']*'|\S+)",
        r"\1=<redacted>",
        text,
    )
    return text[: max(0, int(limit))]


def _load_program_details_from_store(store: Store) -> dict[str, ProgramDetail]:
    details: dict[str, ProgramDetail] = {}
    try:
        rows = store.conn.execute("SELECT * FROM programs").fetchall()
    except Exception:
        return details
    for row in rows:
        try:
            payload = json.loads(row["detail_json"] or "{}")
            if not isinstance(payload, dict):
                payload = {}
            asset_rows = store.conn.execute(
                "SELECT asset_json FROM scope_assets WHERE program_key = ?",
                (row["program_key"],),
            ).fetchall()
            assets: list[ScopeAsset] = []
            for asset_row in asset_rows:
                data = json.loads(asset_row["asset_json"] or "{}")
                if not isinstance(data, dict):
                    continue
                assets.append(
                    ScopeAsset(
                        platform=str(data.get("platform") or row["platform"]),
                        program_handle=str(data.get("program_handle") or row["handle"]),
                        asset_type=str(data.get("asset_type") or "other"),
                        identifier=str(data.get("identifier") or ""),
                        origin=str(data.get("origin") or ""),
                        paths=tuple(data.get("paths") or ()),
                        excluded_paths=tuple(data.get("excluded_paths") or ()),
                        ref=str(data.get("ref") or ""),
                        bounty_eligible=bool(data.get("bounty_eligible", False)),
                        max_severity=str(data.get("max_severity") or ""),
                        instruction=str(data.get("instruction") or ""),
                    )
                )
            summary = ProgramSummary(
                platform=str(row["platform"]),
                handle=str(row["handle"]),
                name=str(row["name"] or row["handle"]),
                program_url=str(row["program_url"] or ""),
                policy_url=str(row["policy_url"] or ""),
                submission_state=str(row["submission_state"] or "open"),
                offers_bounties=bool(row["offers_bounties"]),
                resolved_report_count=int(row["resolved_report_count"] or 0),
                max_payout=int(row["max_payout"] or 0),
                payout_currency=str(row["payout_currency"] or "USD"),
                has_live_surface=any(a.asset_type == "http" and a.bounty_eligible for a in assets),
                has_source=any(a.asset_type in ("source", "contract") and a.bounty_eligible for a in assets),
            )
            details[str(row["program_key"])] = ProgramDetail(
                summary=summary,
                policy_text=str(payload.get("policy_text") or ""),
                policy_evidence=str(row["policy_evidence"] or ""),
                cash_paying=bool(row["cash_paying"]),
                cash_bounty_verified=bool(row["cash_bounty_verified"]),
                allow_active_testing=bool(row["allow_active_testing"]),
                accepted_payout_currencies=tuple(
                    str(c) for c in (payload.get("accepted_payout_currencies") or ("USD",))
                ),
                rate_limits=dict(payload.get("rate_limits") or {}),
                required_headers=dict(payload.get("required_headers") or {}),
                exclusions=tuple(payload.get("exclusions") or ()),
                assets=tuple(assets),
                verified_at=_parse_dt_safe(row["verified_at"]),
                scope_hash=str(row["scope_hash"] or ""),
            )
        except Exception:
            continue
    return details


def _build_registry(
    *,
    fixtures_dir: Optional[Path] = None,
    config: Optional[LoadedConfig] = None,
) -> ProgramRegistry:
    reg = ProgramRegistry()
    if fixtures_dir is not None:
        fdir = Path(fixtures_dir)
        if (fdir / "huntr_catalog.json").is_file():
            huntr_data = (fdir / "huntr_catalog.json").read_text(encoding="utf-8")
            reg.register(
                HuntrAdapter(fetcher=lambda url, **kw: (200, huntr_data) if "huntr.com" in url else (404, "{}")),
                enabled=True,
            )
        if (fdir / "intigriti_programs.json").is_file():
            ig_data = (fdir / "intigriti_programs.json").read_text(encoding="utf-8")
            reg.register(
                IntigritiAdapter(fetcher=lambda url, **kw: (200, ig_data) if "intigriti" in url else (404, "{}")),
                enabled=True,
            )
        if (fdir / "yeswehack_programs.json").is_file():
            ywh_data = (fdir / "yeswehack_programs.json").read_text(encoding="utf-8")
            reg.register(
                YesWeHackAdapter(fetcher=lambda url, **kw: (200, ywh_data) if "yeswehack" in url else (404, "{}")),
                enabled=True,
            )
        if (fdir / "bugcrowd_engagements.json").is_file():
            bc_data = (fdir / "bugcrowd_engagements.json").read_text(encoding="utf-8")
            reg.register(
                BugcrowdAdapter(fetcher=lambda url, **kw: (200, bc_data) if "bugcrowd" in url else (404, "{}")),
                enabled=True,
            )
        return reg

    plats_cfg = (config.platforms.get("platforms") if config else None) or {}

    def _is_enabled(pid: str) -> bool:
        entry = plats_cfg.get(pid)
        if isinstance(entry, Mapping):
            return bool(entry.get("enabled", True))
        return True

    direct_dir: Optional[Path] = None
    dv_cfg = plats_cfg.get("direct_vendor")
    if isinstance(dv_cfg, Mapping) and dv_cfg.get("programs_dir"):
        raw_dir = Path(str(dv_cfg["programs_dir"]))
        if not raw_dir.is_absolute() and config is not None:
            cand = config.workspace / raw_dir
            direct_dir = cand if cand.is_dir() else (config.config_dir.parent / raw_dir)
        else:
            direct_dir = raw_dir

    adapters = (
        ("hackerone", HackerOneAdapter()),
        ("bugcrowd", BugcrowdAdapter()),
        ("intigriti", IntigritiAdapter()),
        ("yeswehack", YesWeHackAdapter()),
        ("huntr", HuntrAdapter()),
        ("immunefi", ImmunefiAdapter()),
        ("hackenproof", HackenProofAdapter()),
        ("direct_vendor", DirectVendorAdapter(programs_dir=direct_dir) if direct_dir is not None else DirectVendorAdapter()),
    )
    for pid, adapter in adapters:
        reg.register(adapter, enabled=_is_enabled(pid))
    return reg


def _build_dispatcher(ws: Path, store: Store, config: LoadedConfig) -> NotificationDispatcher:
    ncfg = config.pipeline.get("notifications") or {}
    rel_log = str(ncfg.get("alerts_log") or "state/alerts.jsonl").strip()
    alerts_path = Path(rel_log)
    if not alerts_path.is_absolute():
        alerts_path = ws / alerts_path
    wh_url_env = str(ncfg.get("webhook_url_env") or "BOUNTY_ALERT_WEBHOOK_URL").strip()
    wh_tok_env = str(ncfg.get("webhook_token_env") or "BOUNTY_ALERT_WEBHOOK_TOKEN").strip()
    webhook_url = os.environ.get(wh_url_env, "").strip() or None if wh_url_env else None
    webhook_token = os.environ.get(wh_tok_env, "").strip() if wh_tok_env else ""
    outbox = NotificationOutbox(store)
    return NotificationDispatcher(
        outbox,
        alerts_log=alerts_path,
        webhook_url=webhook_url,
        webhook_token=webhook_token,
    )


def _build_task_runner(
    ws: Path,
    store: Store,
    fsm: StateMachine,
    config: LoadedConfig,
    *,
    job_name: Optional[str] = None,
    router: Optional[LLMRouter] = None,
    registry: Optional[ProgramRegistry] = None,
    proxy_mod: Any = None,
) -> TaskRunner:
    """Build a live fail-closed async TaskRunner wired to config, router, proxy manager, and roles."""
    from bounty_hunter.roles import finding_packet

    resolved_router = router or LLMRouter.from_dict(config.routing, store=store)
    resolved_registry = registry or _build_registry(config=config)
    pm = proxy_mod or proxy_manager
    proxy_state_dir = ws / "state" / "researcher-proxies"

    wd_cfg = config.pipeline.get("watchdog") or {}
    watchdog = Watchdog(
        warn_repeats=int(wd_cfg.get("action_loop_warn_repeats", 2)),
        kill_repeats=int(wd_cfg.get("action_loop_kill_repeats", 3)),
        max_idle_turns=int(wd_cfg.get("max_idle_turns", 12)),
        transient_max_retries=int(wd_cfg.get("transient_max_retries", 3)),
        permanent_max_retries=int(wd_cfg.get("permanent_max_retries", 0)),
        backoff_base_seconds=float(wd_cfg.get("transient_backoff_base_seconds", 2.0)),
    )
    budget_scaler = BudgetScaler(**config.budget_scaler_kwargs())
    researcher_role = ResearcherRole(
        router=resolved_router,
        watchdog=watchdog,
        budget_scaler=budget_scaler,
        store=store,
        fsm=fsm,
        job_name=job_name,
        workspace=ws,
        config=config,
    )
    pipeline = PipelineRunner(
        registry=resolved_registry,
        router=resolved_router,
        store=store,
        researcher=researcher_role,
        job_name=job_name,
        workspace=ws,
        config=config,
    )
    second_opinion_required = second_opinion_is_assigned(config)

    def _find_role_task(case_id: str, role: Role) -> Optional[TaskRecord]:
        try:
            for candidate in store.list_tasks(case_id=case_id):
                if candidate.role == role:
                    return candidate
        except Exception:
            return None
        return None

    def _queue_task(
        case_id: str,
        case_dir: Path,
        role: Role,
        *,
        parent_id: Optional[str],
        priority: int = 0,
        ev_score: float = 0.0,
    ) -> Optional[TaskRecord]:
        try:
            task_id = f"task-{case_id}-{role.value}"
            key = f"{role.value}:{case_id}"
            created = fsm.create_task(
                task_id=task_id,
                case_id=case_id,
                role=role,
                workspace_path=str(case_dir),
                parent_id=parent_id,
                priority=int(priority or 0),
                ev_score=float(ev_score or 0.0),
                idempotency_key=key,
            )
            if created.status == TaskStatus.PENDING:
                created = fsm.transition(created.task_id, TaskStatus.QUEUED)
            return created
        except Exception:
            return None

    def _first_finding_dir(case_dir: Path) -> Optional[Path]:
        findings_dir = case_dir / "findings"
        try:
            if findings_dir.is_symlink() or not findings_dir.is_dir():
                return None
            dirs = sorted(
                [p for p in findings_dir.iterdir() if p.is_dir() and not p.is_symlink()],
                key=lambda p: p.name,
            )
        except OSError:
            return None
        if not dirs:
            return None
        for candidate in dirs:
            fjson = candidate / "finding.json"
            if fjson.is_file() and not fjson.is_symlink():
                return candidate
        return dirs[0]

    def _read_finding_json(finding_dir: Path) -> dict[str, Any]:
        path = finding_dir / "finding.json"
        if path.is_symlink() or not path.is_file():
            return {}
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    def _record_task_note(
        task_id: str,
        message: str,
        *,
        event_kind: str = "note",
        overwrite_error: bool = True,
    ) -> str:
        """Persist a visible sanitized note on a task without changing its status."""
        clean = _sanitize_task_error(message)
        if overwrite_error:
            try:
                with store.write_txn():
                    store.conn.execute(
                        "UPDATE tasks SET last_error = ?, updated_at = ? WHERE task_id = ?",
                        (clean, utc_now().isoformat(), task_id),
                    )
            except Exception:
                pass
        try:
            store.record_task_event(task_id, event_kind, {"message": clean})
        except Exception:
            pass
        return clean

    def _process_remediation_after_stage(
        task_id: str,
        case_id: str,
        case_dir: Path,
        finding_dir: Path,
        *,
        finding_id: str,
        overwrite_error: bool = True,
        continuation: str = "continuing",
    ) -> None:
        """Run the fail-closed remediation queue and record a note/event.

        A missing grant or fix packet only creates/updates a pending request;
        blocked or failed remediation is recorded and never interrupts the hunt
        loop or the report writer handoff.
        """
        try:
            queue = remediation_queue.RemediationQueue(case_dir, workspace=ws)
            result = queue.process_finding(
                finding_dir,
                finding_id=finding_id,
                case_id=case_id,
                apply=remediation_queue.apply_opt_in_from_config(config),
            )
        except Exception as exc:
            _record_task_note(
                task_id,
                f"remediation queue error: {type(exc).__name__}; {continuation}",
                event_kind="remediation_error",
                overwrite_error=overwrite_error,
            )
            return
        status = str(getattr(result, "status", "") or "pending")
        if status == "processed":
            outcome = dict(getattr(result, "outcome", {}) or {})
            mode = "dry-run" if outcome.get("dry_run", True) else "applied"
            detail = f"remediation processed ({mode})"
            commit = str(outcome.get("commit_sha") or "")
            if commit:
                detail += f": commit {commit[:12]}"
            if outcome.get("pushed"):
                detail += "; pushed"
            if outcome.get("pr_url"):
                detail += f"; pr {outcome.get('pr_url')}"
            _record_task_note(
                task_id,
                f"{detail}; {continuation}",
                event_kind="remediation_processed",
                overwrite_error=overwrite_error,
            )
        elif status == "blocked":
            reason = str(
                getattr(result, "blocker", "")
                or getattr(result, "reason", "")
                or "blocked"
            )
            _record_task_note(
                task_id,
                f"remediation blocked: {reason}; {continuation}",
                event_kind="remediation_blocked",
                overwrite_error=overwrite_error,
            )
        else:
            reason = str(
                getattr(result, "reason", "")
                or getattr(result, "blocker", "")
                or "awaiting grant or fix packet"
            )
            _record_task_note(
                task_id,
                f"remediation pending: {reason}; {continuation}",
                event_kind="remediation_pending",
                overwrite_error=overwrite_error,
            )

    def _settle_task_with_reason(task_id: str, status: TaskStatus, message: str) -> TaskStatus:
        """Persist a terminal non-success outcome with a visible sanitized reason."""
        clean = _sanitize_task_error(message)
        try:
            current = store.get_task(task_id)
            if current is None:
                return status
            if current.status != status:
                try:
                    fsm.transition(task_id, status, last_error=clean)
                    return status
                except Exception:
                    pass
            # Fallback for direct runner invocations whose task is not RUNNING yet,
            # or for tasks already in the terminal state: keep the reason visible.
            with store.write_txn():
                store.conn.execute(
                    "UPDATE tasks SET last_error = ?, updated_at = ? WHERE task_id = ?",
                    (clean, utc_now().isoformat(), task_id),
                )
        except Exception:
            pass
        return status

    def _close_idle_case(task_id: str, case_id: str, case_dir: Path) -> None:
        """Close an active case only when it has no finding and no other open work."""
        try:
            if _first_finding_dir(case_dir) is not None:
                return
            open_statuses = {
                TaskStatus.PENDING,
                TaskStatus.QUEUED,
                TaskStatus.PROVISIONING,
                TaskStatus.READY,
                TaskStatus.RUNNING,
                TaskStatus.VALIDATING,
                TaskStatus.TRIAGE,
                TaskStatus.NEEDS_PIVOT,
            }
            for other in store.list_tasks(case_id=case_id):
                if other.task_id == task_id:
                    continue
                if other.status in open_statuses:
                    return
            case = store.get_case(case_id)
            if case is None or case.status != "active":
                return
            store.upsert_case(
                CaseRecord(
                    case_id=case.case_id,
                    program_key=case.program_key,
                    workspace_path=case.workspace_path,
                    scope_hash=case.scope_hash,
                    status="closed",
                    synthetic=case.synthetic,
                    created_at=case.created_at,
                    updated_at=utc_now(),
                    metadata=dict(case.metadata or {}),
                )
            )
        except Exception:
            return

    def _case_target_asset(
        metadata: Mapping[str, Any],
        finding: Any = None,
    ) -> str:
        for candidate in (metadata.get("target_asset"), getattr(finding, "asset", "") if finding else ""):
            if isinstance(candidate, str) and candidate.strip():
                return candidate.strip()
        return ""

    def _resolve_pinned_ref(
        case_dir: Path,
        metadata: Mapping[str, Any],
        target_asset: str = "",
        finding: Any = None,
    ) -> str:
        direct = str(metadata.get("pinned_ref") or "").strip()
        if direct:
            return direct
        candidates = [target_asset]
        if finding is not None:
            asset = getattr(finding, "asset", "")
            if isinstance(asset, str) and asset.strip():
                candidates.append(asset.strip())
        pins = metadata.get("pinned_refs")
        if isinstance(pins, Mapping):
            for candidate in candidates:
                if candidate and str(pins.get(candidate) or "").strip():
                    return str(pins.get(candidate)).strip()
            lowered = {str(k).strip().lower(): str(v).strip() for k, v in pins.items() if str(v).strip()}
            for candidate in candidates:
                if candidate and candidate.lower() in lowered:
                    return lowered[candidate.lower()]
        scope_path = case_dir / "scope.json"
        if scope_path.is_file() and not scope_path.is_symlink():
            try:
                scope = json.loads(scope_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                scope = {}
            if isinstance(scope, Mapping):
                source_assets = [a for a in (scope.get("source_assets") or ()) if isinstance(a, Mapping)]
                for asset in source_assets:
                    url = str(asset.get("url") or asset.get("identifier") or "").strip()
                    ref = str(asset.get("ref") or "").strip()
                    if not ref or not url:
                        continue
                    if not candidates or any(c and c == url for c in candidates):
                        return ref
                if len(source_assets) == 1:
                    ref = str(source_assets[0].get("ref") or "").strip()
                    if ref:
                        return ref
        return ""

    def _repo_cache_root() -> Path:
        pipeline_cfg = config.pipeline if isinstance(getattr(config, "pipeline", None), Mapping) else {}
        storage = pipeline_cfg.get("storage") if isinstance(pipeline_cfg, Mapping) else {}
        raw = str(storage.get("repo_cache_dir") or "state/repo-cache").strip() if isinstance(storage, Mapping) else "state/repo-cache"
        path = Path(raw or "state/repo-cache").expanduser()
        if not path.is_absolute():
            path = ws / path
        return path

    def _concrete_repo_slug(
        metadata: Mapping[str, Any],
        target_asset: str = "",
        finding: Any = None,
    ) -> str:
        from bounty_hunter.discovery.source_pins import concrete_repo_slug

        evidence = metadata.get("evidence")
        evidence_map = evidence if isinstance(evidence, Mapping) else {}
        candidates = [
            metadata.get("repo"),
            evidence_map.get("repo"),
            target_asset,
            getattr(finding, "asset", "") if finding is not None else "",
        ]
        for candidate in candidates:
            slug = concrete_repo_slug(str(candidate or ""))
            if slug:
                return slug
        return ""

    def _resolve_repo_dir(
        ws_root: Path,
        case_dir: Path,
        metadata: Mapping[str, Any],
        target_asset: str = "",
        finding: Any = None,
    ) -> Optional[Path]:
        # Prefer the case-scoped checkout mounted into the researcher sandbox.
        case_repo = case_dir / "repo"
        try:
            if case_repo.is_dir() and not case_repo.is_symlink():
                return case_repo.resolve()
        except OSError:
            pass
        raw_dir = metadata.get("repo_dir")
        if isinstance(raw_dir, str) and raw_dir.strip():
            cand = Path(raw_dir.strip()).expanduser()
            if not cand.is_absolute():
                cand = case_dir / cand
            try:
                if cand.is_dir() and not cand.is_symlink():
                    return cand.resolve()
            except OSError:
                pass
        slug = _concrete_repo_slug(metadata, target_asset, finding)
        if not slug:
            return None
        try:
            from bounty_hunter.discovery.ast_sweep import RepoCacheManager

            cand = RepoCacheManager(_repo_cache_root()).repo_dir(slug)
        except Exception:
            return None
        try:
            if cand.is_dir() and not cand.is_symlink():
                return cand.resolve()
        except OSError:
            pass
        return None

    @staticmethod
    def _valid_git_ref(ref: str) -> bool:
        if not ref or ref in ("HEAD",):
            return True
        if ref.startswith("-") or ".." in ref or ":" in ref or " " in ref:
            return False
        return bool(re.fullmatch(r"[A-Za-z0-9._/@{}^~-]{1,200}", ref))

    def _extract_git_archive(source_dir: Path, ref: str, dest: Path) -> bool:
        ref = str(ref or "HEAD").strip() or "HEAD"
        if not _valid_git_ref(ref):
            return False

        def _clear_dest() -> None:
            try:
                for child in dest.iterdir():
                    if child.is_dir() and not child.is_symlink():
                        shutil.rmtree(child, ignore_errors=True)
                    else:
                        child.unlink(missing_ok=True)
            except OSError:
                pass

        def _try_archive(ref_arg: str) -> bool:
            cmd = [
                "git",
                "-c",
                "protocol.ext.allow=never",
                "-C",
                str(source_dir),
                "archive",
                "--format=tar",
                ref_arg,
            ]
            try:
                proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            except OSError:
                return False
            extracted = False
            total = 0
            count = 0
            try:
                with tarfile.open(fileobj=proc.stdout, mode="r|") as tf:
                    for member in tf:
                        if not member.name:
                            continue
                        rel = Path(member.name)
                        if rel.is_absolute() or ".." in rel.parts or str(rel) in ("", "."):
                            continue
                        target = dest / rel
                        if member.isdir():
                            target.mkdir(parents=True, exist_ok=True)
                            continue
                        if not member.isfile():
                            continue
                        count += 1
                        total += max(0, int(member.size))
                        if count > 50000 or total > 512 * 1024 * 1024:
                            raise ValueError("repository snapshot exceeds safety cap")
                        target.parent.mkdir(parents=True, exist_ok=True)
                        src = tf.extractfile(member)
                        if src is None:
                            continue
                        with open(target, "wb") as out:
                            while True:
                                chunk = src.read(65536)
                                if not chunk:
                                    break
                                out.write(chunk)
                        try:
                            os.chmod(target, 0o755 if (member.mode & 0o111) else 0o644)
                        except OSError:
                            pass
                        extracted = True
                try:
                    rc = proc.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    return False
                return rc == 0 and extracted
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
                return False
            finally:
                try:
                    if proc.stdout is not None:
                        proc.stdout.close()
                except Exception:
                    pass

        if _try_archive(ref):
            return True
        if ref != "HEAD":
            try:
                fetch = subprocess.run(
                    [
                        "git",
                        "-c",
                        "protocol.ext.allow=never",
                        "-C",
                        str(source_dir),
                        "fetch",
                        "--depth",
                        "1",
                        "origin",
                        ref,
                    ],
                    capture_output=True,
                    text=True,
                    timeout=120,
                    check=False,
                )
            except (OSError, subprocess.SubprocessError):
                return False
            if fetch.returncode == 0:
                _clear_dest()
                if _try_archive(ref):
                    return True
        _clear_dest()
        return False

    def _copy_repo_snapshot(source_dir: Path, dest: Path) -> bool:
        total = 0
        count = 0
        try:
            for base, dirs, files in os.walk(source_dir, followlinks=False):
                base_path = Path(base)
                try:
                    rel_base = base_path.relative_to(source_dir)
                except ValueError:
                    return False
                if rel_base == Path("."):
                    dirs[:] = [d for d in dirs if d != ".git"]
                dirs[:] = [d for d in dirs if not (base_path / d).is_symlink()]
                (dest / rel_base).mkdir(parents=True, exist_ok=True)
                for fname in files:
                    src_file = base_path / fname
                    try:
                        if src_file.is_symlink() or not src_file.is_file():
                            continue
                        size = src_file.stat().st_size
                    except OSError:
                        continue
                    count += 1
                    total += size
                    if count > 50000 or total > 512 * 1024 * 1024:
                        return False
                    target = dest / rel_base / fname
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(src_file, target)
        except OSError:
            return False
        return True

    def _prepare_case_repo(
        ws_root: Path,
        case_dir: Path,
        metadata: Mapping[str, Any],
        target_asset: str = "",
        finding: Any = None,
        *,
        allow_fetch: bool = False,
    ) -> Optional[Path]:
        """Return a case-scoped ``repo/`` snapshot, materializing it from cache when needed."""
        case_repo = case_dir / "repo"
        try:
            if case_repo.is_dir() and not case_repo.is_symlink():
                return case_repo.resolve()
        except OSError:
            pass

        source_dir: Optional[Path] = None
        raw_dir = metadata.get("repo_dir")
        if isinstance(raw_dir, str) and raw_dir.strip():
            cand = Path(raw_dir.strip()).expanduser()
            if not cand.is_absolute():
                cand = case_dir / cand
            try:
                if cand.is_dir() and not cand.is_symlink():
                    resolved = cand.resolve()
                    if resolved == case_dir.resolve() or resolved.is_relative_to(case_dir.resolve()):
                        return resolved
                    source_dir = resolved
            except OSError:
                pass

        slug = _concrete_repo_slug(metadata, target_asset, finding)
        if source_dir is None and slug:
            try:
                from bounty_hunter.discovery.ast_sweep import RepoCacheManager
                from bounty_hunter.discovery.source_pins import normalized_source_url

                cache_root = _repo_cache_root()
                manager = RepoCacheManager(cache_root)
                cand = manager.repo_dir(slug)
                try:
                    cache_ok = cand.is_dir() and not cand.is_symlink()
                except OSError:
                    cache_ok = False
                if not cache_ok and allow_fetch:
                    clone_url = (
                        normalized_source_url(target_asset)
                        or normalized_source_url(str(metadata.get("repo") or ""))
                        or normalized_source_url(f"https://github.com/{slug}")
                        or None
                    )
                    try:
                        fetched = manager.ensure_repo(slug, clone_url=clone_url)
                    except Exception:
                        fetched = None
                    if fetched is not None:
                        cand = Path(fetched)
                        try:
                            cache_ok = cand.is_dir() and not cand.is_symlink()
                        except OSError:
                            cache_ok = False
                if cache_ok:
                    resolved_cache = cand.resolve()
                    base_resolved = cache_root.resolve()
                    if resolved_cache == base_resolved or not resolved_cache.is_relative_to(base_resolved):
                        cache_ok = False
                if cache_ok:
                    source_dir = cand.resolve()
            except Exception:
                source_dir = source_dir

        if source_dir is None:
            return None

        try:
            tmp_dir = Path(tempfile.mkdtemp(prefix=".repo-", dir=str(case_dir)))
        except OSError:
            return None
        try:
            pinned_ref = _resolve_pinned_ref(case_dir, metadata, target_asset, finding)
            ok = False
            if (source_dir / ".git").exists():
                ok = _extract_git_archive(source_dir, pinned_ref or "HEAD", tmp_dir)
            else:
                ok = _copy_repo_snapshot(source_dir, tmp_dir)
            if not ok:
                shutil.rmtree(tmp_dir, ignore_errors=True)
                return None
            try:
                os.replace(tmp_dir, case_repo)
            except OSError:
                if case_repo.is_dir() and not case_repo.is_symlink():
                    shutil.rmtree(tmp_dir, ignore_errors=True)
                    return case_repo.resolve()
                shutil.rmtree(tmp_dir, ignore_errors=True)
                return None
            return case_repo.resolve()
        except Exception:
            shutil.rmtree(tmp_dir, ignore_errors=True)
            return None

    @staticmethod
    def _safe_repo_read(repo_dir: Path, rel_path: str, *, max_chars: int = 4000) -> str:
        if not rel_path or "\x00" in rel_path:
            return ""
        rel = Path(rel_path)
        if rel.is_absolute() or ".." in rel.parts:
            return ""
        cursor = repo_dir
        for part in rel.parts:
            cursor = cursor / part
            try:
                if cursor.is_symlink():
                    return ""
            except OSError:
                return ""
        try:
            if not cursor.is_file():
                return ""
            return cursor.read_text(encoding="utf-8", errors="replace")[:max_chars]
        except OSError:
            return ""

    def _build_lead_context(
        repo_dir: Optional[Path],
        metadata: Mapping[str, Any],
    ) -> tuple[str, str]:
        evidence = metadata.get("evidence")
        evidence_map = evidence if isinstance(evidence, Mapping) else {}
        code_parts: list[str] = []

        diff = str(evidence_map.get("unified_diff") or "").strip()
        if diff:
            code_parts.append("Unified diff from security fix commit:\n" + diff[:6000])

        changed_files = [str(f) for f in (evidence_map.get("changed_files") or ()) if str(f).strip()]
        changed_symbols = [str(s) for s in (evidence_map.get("changed_symbols") or ()) if str(s).strip()]
        if changed_files:
            code_parts.append("Changed files: " + ", ".join(changed_files[:30]))
        if changed_symbols:
            code_parts.append("Changed symbols: " + ", ".join(changed_symbols[:30]))
        snippet = str(evidence_map.get("snippet") or "").strip()
        if snippet:
            code_parts.append("Scanner snippet:\n" + snippet[:2000])

        if repo_dir is not None:
            # File/line context for AST hits.
            hit_file = str(evidence_map.get("file") or "").strip()
            if not hit_file and changed_files:
                hit_file = changed_files[0]
            if hit_file:
                line_raw = evidence_map.get("line")
                try:
                    line_no = max(1, int(line_raw)) if line_raw is not None else 0
                except (TypeError, ValueError):
                    line_no = 0
                file_text = _safe_repo_read(
                    repo_dir,
                    hit_file,
                    max_chars=400_000 if line_no else 3500,
                )
                if file_text:
                    if line_no:
                        lines = file_text.splitlines()
                        lo = max(0, line_no - 30)
                        hi = min(len(lines), line_no + 35)
                        excerpt = "\n".join(
                            f"{i + 1}: {lines[i][:500]}" for i in range(lo, hi)
                        )
                        code_parts.append(
                            f"Code around {hit_file}:{line_no}:\n{excerpt[:8000]}"
                        )
                    else:
                        code_parts.append(f"File {hit_file}:\n{file_text}")
            for rel in changed_files[:2]:
                if rel == hit_file:
                    continue
                file_text = _safe_repo_read(repo_dir, rel, max_chars=2500)
                if file_text:
                    code_parts.append(f"Changed file {rel}:\n{file_text}")

            # Repository brief (tree + README) for pinned-source recon and fallback context.
            tree: list[str] = []
            try:
                for entry in sorted(repo_dir.iterdir(), key=lambda p: p.name):
                    if entry.name == ".git" or entry.is_symlink():
                        continue
                    tree.append(entry.name + ("/" if entry.is_dir() else ""))
                    if len(tree) >= 80:
                        break
            except OSError:
                tree = []
            brief_lines: list[str] = []
            if tree:
                brief_lines.append("Repository top-level (mounted at case_dir/repo): " + ", ".join(tree))
            for readme_name in ("README.md", "README", "readme.md", "README.rst"):
                readme = _safe_repo_read(repo_dir, readme_name, max_chars=2500)
                if readme:
                    brief_lines.append(f"{readme_name} excerpt:\n{readme}")
                    break
            if brief_lines:
                code_parts.append("\n".join(brief_lines))

        caller_lines: list[str] = []
        callers = evidence_map.get("sibling_callers")
        if isinstance(callers, list):
            for caller in callers[:15]:
                if not isinstance(caller, Mapping):
                    continue
                sym = str(caller.get("symbol") or "").strip()
                file_name = str(caller.get("file") or "").strip()
                line = caller.get("line")
                snippet_text = str(caller.get("snippet") or "").strip()
                prefix = f"- {sym}: " if sym else "- "
                caller_lines.append(f"{prefix}{file_name}:{line}: {snippet_text[:300]}")
        caller_context = "\n".join(caller_lines)
        return "\n\n".join(code_parts), caller_context

    def _read_lead_analysis(case_dir: Path) -> dict[str, Any]:
        path = case_dir / "lead_analysis.json"
        try:
            if path.is_symlink() or not path.is_file():
                return {}
            data = json.loads(path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def _write_lead_analysis(case_dir: Path, payload: Mapping[str, Any]) -> None:
        path = case_dir / "lead_analysis.json"
        try:
            path.write_text(json.dumps(dict(payload), indent=2) + "\n", encoding="utf-8")
        except OSError:
            pass

    def _lead_from_case(case: Any, metadata: Mapping[str, Any]) -> Any:
        from bounty_hunter.discovery.lead_queue import DiscoveryLead

        def _num(key: str, default: float) -> float:
            raw = metadata.get(key, default)
            if isinstance(raw, bool):
                return default
            try:
                return float(raw)
            except (TypeError, ValueError, OverflowError):
                return default

        def _int(key: str, default: int) -> int:
            raw = metadata.get(key, default)
            if isinstance(raw, bool):
                return default
            try:
                return int(raw)
            except (TypeError, ValueError, OverflowError):
                return default

        lead_id = str(metadata.get("lead_id") or "").strip()
        if not lead_id:
            lead_id = case.case_id[5:] if str(case.case_id).startswith("case-") else str(case.case_id)
        title = str(metadata.get("title") or "").strip() or f"Lead {lead_id}"
        trigger = str(metadata.get("trigger_summary") or "").strip() or title
        created_at = utc_now()
        raw_created = metadata.get("created_at")
        if isinstance(raw_created, str) and raw_created.strip():
            try:
                parsed = datetime.fromisoformat(raw_created.strip().replace("Z", "+00:00"))
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=timezone.utc)
                created_at = parsed
            except ValueError:
                pass
        evidence = metadata.get("evidence")
        return DiscoveryLead(
            lead_id=lead_id,
            program_key=str(metadata.get("program_key") or case.program_key or ""),
            lane=str(metadata.get("lane") or "scope_recon"),
            title=title,
            trigger_summary=trigger,
            target_asset=str(metadata.get("target_asset") or ""),
            asset_type=str(metadata.get("asset_type") or "source"),
            ev_score=_num("ev_score", 0.0),
            freshness_score=_num("freshness_score", 0.0),
            fixability_score=_num("fixability_score", 1.0),
            priority=_int("priority", 50),
            evidence=dict(evidence) if isinstance(evidence, Mapping) else {},
            metadata={},
            created_at=created_at,
        )

    async def _run_task(task: TaskRecord) -> TaskStatus:
        try:
            case = store.get_case(task.case_id)
            if case is None:
                return _settle_task_with_reason(
                    task.task_id, TaskStatus.FAILED, f"case not found: {task.case_id}"
                )
            case_dir = Path(case.workspace_path).resolve()
            case_dir.mkdir(parents=True, exist_ok=True)
            metadata = dict(case.metadata or {})
            outbox = NotificationOutbox(store)

            if task.role == Role.SCOUT:
                run_kwargs: dict[str, Any] = {}
                program_key = str(metadata.get("program_key") or "").strip()
                target_asset = str(metadata.get("target_asset") or "").strip()
                pins: dict[str, str] = {}
                raw_pins = metadata.get("pinned_refs")
                if isinstance(raw_pins, Mapping):
                    pins = {
                        str(k): str(v)
                        for k, v in raw_pins.items()
                        if str(k).strip() and str(v).strip()
                    }
                pinned_ref = str(metadata.get("pinned_ref") or "").strip()
                if pinned_ref and target_asset:
                    pins.setdefault(target_asset, pinned_ref)
                if program_key:
                    run_kwargs["program_key"] = program_key
                if target_asset:
                    run_kwargs["target_asset"] = target_asset
                if pins:
                    run_kwargs["pinned_refs"] = pins
                if run_kwargs:
                    res = await pipeline.scout.run(task.case_id, case_dir, **run_kwargs)
                else:
                    res = await pipeline.scout.run(task.case_id, case_dir)
                if res.selected is not None:
                    has_lead_metadata = bool(str(metadata.get("lead_id") or "").strip())
                    next_role = Role.LEAD_ANALYST if has_lead_metadata else Role.PLANNER
                    queued = _queue_task(
                        task.case_id,
                        case_dir,
                        next_role,
                        parent_id=task.task_id,
                        priority=task.priority,
                        ev_score=task.ev_score,
                    )
                    return TaskStatus.DONE if queued is not None else _settle_task_with_reason(
                        task.task_id,
                        TaskStatus.FAILED,
                        f"failed to queue next {next_role.value} task for scout selection",
                    )
                if res.handoff_path is None:
                    return _settle_task_with_reason(
                        task.task_id,
                        TaskStatus.FAILED,
                        "scout produced no selection without a handoff.json path",
                    )
                try:
                    handoff = contracts.verify_scout_handoff(case_dir, task.case_id)
                except Exception as exc:
                    return _settle_task_with_reason(
                        task.task_id,
                        TaskStatus.FAILED,
                        f"invalid scout handoff: {exc}",
                    )
                if handoff.get("selected") is not None:
                    return _settle_task_with_reason(
                        task.task_id,
                        TaskStatus.FAILED,
                        "scout returned no selection but handoff.json selected a program",
                    )
                handoff_reason = str(handoff.get("reason") or "").strip()
                res_reason = str(getattr(res, "reason", "") or "").strip()
                reason = handoff_reason or res_reason or "no qualifying program selected"
                status = _settle_task_with_reason(
                    task.task_id,
                    TaskStatus.BLOCKED,
                    f"scout no selection: {reason}",
                )
                _close_idle_case(task.task_id, task.case_id, case_dir)
                return status

            if task.role == Role.LEAD_ANALYST:
                details = _load_program_details_from_store(store)
                program_key = str(metadata.get("program_key") or case.program_key or "")
                detail = details.get(program_key)
                if detail is None:
                    return _settle_task_with_reason(
                        task.task_id,
                        TaskStatus.FAILED,
                        f"lead analyst missing program detail for {program_key!r}",
                    )
                target_asset = _case_target_asset(metadata)
                asset_type = str(metadata.get("asset_type") or "").strip().lower()
                repo_dir = _prepare_case_repo(
                    ws,
                    case_dir,
                    metadata,
                    target_asset,
                    allow_fetch=asset_type in ("source", "contract"),
                )
                code_context, caller_context = _build_lead_context(repo_dir, metadata)
                lead = _lead_from_case(case, metadata)
                analysis = await pipeline.lead_analyst.analyze_lead(
                    lead,
                    program=detail,
                    code_context=code_context,
                    caller_context=caller_context,
                    case_id=task.case_id,
                    task_id=task.task_id,
                )
                accepted = bool(getattr(analysis, "accepted", False))
                disqualified = str(
                    getattr(analysis, "disqualified_reason", "") or ""
                ).strip()
                _write_lead_analysis(
                    case_dir,
                    {
                        "accepted": accepted,
                        "lead_id": lead.lead_id,
                        "lane": lead.lane,
                        "reachable": bool(getattr(analysis, "reachable", False)),
                        "confidence": getattr(analysis, "confidence", 0.0),
                        "severity": getattr(analysis, "severity", ""),
                        "adjusted_ev": getattr(analysis, "adjusted_ev", 0.0),
                        "entry_point": getattr(analysis, "entry_point", ""),
                        "sink": getattr(analysis, "sink", ""),
                        "caller_chain": list(getattr(analysis, "caller_chain", ()) or ()),
                        "brief": getattr(analysis, "brief", ""),
                        "disqualified_reason": disqualified,
                        "has_repo_checkout": repo_dir is not None,
                    },
                )
                if not accepted:
                    reason = disqualified or "lead was rejected by the lead analyst"
                    return _settle_task_with_reason(
                        task.task_id,
                        TaskStatus.FAILED,
                        f"lead analyst rejected lead: {reason}",
                    )
                queued = _queue_task(
                    task.case_id,
                    case_dir,
                    Role.PLANNER,
                    parent_id=task.task_id,
                    priority=task.priority,
                    ev_score=task.ev_score,
                )
                return TaskStatus.DONE if queued is not None else _settle_task_with_reason(
                    task.task_id,
                    TaskStatus.FAILED,
                    "failed to queue planner task after lead analyst acceptance",
                )

            if task.role == Role.PLANNER:
                asset_type = str(metadata.get("asset_type") or "").strip().lower()
                is_source_case = asset_type in ("source", "contract")
                target_asset = _case_target_asset(metadata)
                repo_dir = None
                if is_source_case:
                    repo_dir = _prepare_case_repo(
                        ws,
                        case_dir,
                        metadata,
                        target_asset,
                        allow_fetch=True,
                    )
                    if repo_dir is None:
                        return _settle_task_with_reason(
                            task.task_id,
                            TaskStatus.BLOCKED,
                            "planner blocked: pinned source repository checkout unavailable "
                            f"for {target_asset or metadata.get('repo') or 'source asset'}",
                        )
                pipeline.planner.cache_dir = ws / "state" / "plans"
                lead_analysis = _read_lead_analysis(case_dir)
                lead_brief = str(lead_analysis.get("brief") or "").strip()
                env_facts: list[str] = []
                pinned_ref = _resolve_pinned_ref(case_dir, metadata, target_asset)
                if pinned_ref:
                    env_facts.append(f"pinned_ref: {pinned_ref}")
                if repo_dir is not None:
                    env_facts.append("Pinned source checkout is mounted in the sandbox at repo/")
                lead = _lead_from_case(case, metadata)
                await pipeline.planner.plan(
                    case_dir,
                    case_id=task.case_id,
                    lead=lead,
                    lead_brief=lead_brief,
                    environment_facts=env_facts,
                    task_id=task.task_id,
                )
                scout_task = _find_role_task(task.case_id, Role.SCOUT)
                if scout_task is None:
                    return _settle_task_with_reason(
                        task.task_id,
                        TaskStatus.FAILED,
                        "planner missing scout task for researcher lineage",
                    )
                queued = _queue_task(
                    task.case_id,
                    case_dir,
                    Role.RESEARCHER,
                    parent_id=scout_task.task_id,
                    priority=task.priority,
                    ev_score=task.ev_score,
                )
                return TaskStatus.DONE if queued is not None else _settle_task_with_reason(
                    task.task_id,
                    TaskStatus.FAILED,
                    "failed to queue researcher task after planning",
                )

            if task.role == Role.RESEARCHER:
                asset_type = str(metadata.get("asset_type") or "").strip().lower()
                if asset_type in ("source", "contract"):
                    target_asset = _case_target_asset(metadata)
                    repo_dir = _prepare_case_repo(
                        ws,
                        case_dir,
                        metadata,
                        target_asset,
                        allow_fetch=True,
                    )
                    if repo_dir is None:
                        return _settle_task_with_reason(
                            task.task_id,
                            TaskStatus.BLOCKED,
                            "researcher blocked: pinned source repository checkout unavailable "
                            f"for {target_asset or metadata.get('repo') or 'source asset'}",
                        )
                proxy_started = False
                relay = None
                researcher_metadata: dict[str, Any] = {}
                try:
                    scope_cand = case_dir / "researcher-scope.json"
                    if not scope_cand.is_file():
                        scope_cand = case_dir / "scope.json"
                    if scope_cand.is_file():
                        ok_proxy, _msg = pm.ensure_proxy(
                            case_dir, scope_path=scope_cand, state_dir=proxy_state_dir
                        )
                        if not ok_proxy:
                            return _settle_task_with_reason(
                                task.task_id,
                                TaskStatus.BLOCKED,
                                f"researcher blocked: proxy unavailable ({_msg})",
                            )
                        proxy_started = True
                        # Expose the per-case scope proxy to host-side SafeTypedTools
                        # over a loopback-only TCP relay. Every forwarded request is
                        # still authorized by the Unix-socket scope proxy.
                        try:
                            socket_for = getattr(pm, "socket_for", None)
                            sock_path = (
                                socket_for(case_dir.name, proxy_state_dir)
                                if callable(socket_for)
                                else None
                            )
                            if sock_path is not None:
                                from bounty_hunter.security.scope_client import LoopbackRelay

                                relay = LoopbackRelay(proxy_socket=sock_path).start()
                                host, port = relay.address
                                researcher_metadata["active_proxy_url"] = (
                                    f"http://{host}:{port}"
                                )
                                researcher_metadata["active_proxy_socket"] = str(sock_path)
                        except Exception:
                            relay = None
                            researcher_metadata.pop("active_proxy_url", None)
                            researcher_metadata.pop("active_proxy_socket", None)
                    res = await pipeline.researcher.run(
                        task.case_id,
                        case_dir,
                        task_id=task.task_id,
                        metadata=researcher_metadata,
                    )
                    if res.finding_confirmed:
                        fdir = finding_packet.finding_dir_for(case_dir, "F-001")
                        if not (fdir / "finding.json").is_file():
                            finding_packet.synthesize_finding(
                                case_dir,
                                "F-001",
                                case_id=task.case_id,
                                evidence_refs=list(res.evidence_refs or ()),
                            )
                        _process_remediation_after_stage(
                            task.task_id,
                            task.case_id,
                            case_dir,
                            fdir,
                            finding_id=fdir.name,
                        )
                        queued = _queue_task(
                            task.case_id,
                            case_dir,
                            Role.FIXER,
                            parent_id=task.task_id,
                            priority=task.priority,
                            ev_score=task.ev_score,
                        )
                        if queued is None:
                            return _settle_task_with_reason(
                                task.task_id,
                                TaskStatus.FAILED,
                                "failed to queue fixer task after confirmed finding",
                            )
                        return TaskStatus.TRIAGE
                    if res.status == "blocked":
                        detail_reason = str(getattr(res, "error", "") or "research blocked").strip()
                        return _settle_task_with_reason(
                            task.task_id,
                            TaskStatus.BLOCKED,
                            f"researcher blocked: {detail_reason}",
                        )
                    if res.status == "needs_pivot":
                        return TaskStatus.NEEDS_PIVOT
                    detail_reason = str(
                        getattr(res, "error", "") or getattr(res, "summary", "") or res.status or "no finding confirmed"
                    ).strip()
                    return _settle_task_with_reason(
                        task.task_id,
                        TaskStatus.FAILED,
                        f"researcher failed: {detail_reason}",
                    )
                finally:
                    if relay is not None:
                        try:
                            relay.close()
                        except Exception:
                            pass
                    if proxy_started:
                        pm.stop_proxy(case_dir, state_dir=proxy_state_dir)

            if task.role == Role.FIXER:
                fdir = _first_finding_dir(case_dir)
                if fdir is None:
                    return _settle_task_with_reason(
                        task.task_id,
                        TaskStatus.FAILED,
                        "fixer missing finding packet directory",
                    )
                finding = finding_packet.load_finding(case_dir, fdir.name)
                if finding is None:
                    return _settle_task_with_reason(
                        task.task_id,
                        TaskStatus.FAILED,
                        f"fixer could not load valid finding.json in {fdir.name}",
                    )
                target_asset = _case_target_asset(metadata, finding)
                pinned_ref = _resolve_pinned_ref(case_dir, metadata, target_asset, finding)
                repo_dir = _resolve_repo_dir(ws, case_dir, metadata, target_asset, finding)
                skip_reasons: list[str] = []
                if repo_dir is None:
                    skip_reasons.append("repo_dir unavailable")
                if not pinned_ref:
                    skip_reasons.append("pinned_ref unavailable")
                fixer_skipped = bool(skip_reasons)
                if skip_reasons:
                    _record_task_note(
                        task.task_id,
                        f"fixer skipped: {', '.join(skip_reasons)}; continuing to report writer",
                        event_kind="fixer_skipped",
                    )
                else:
                    fix_result = await pipeline.fixer.run(
                        fdir,
                        repo_dir=repo_dir,
                        finding_id=fdir.name,
                        pinned_ref=pinned_ref,
                        vulnerability_summary=finding.summary or finding.title,
                        case_id=task.case_id,
                        task_id=task.task_id,
                    )
                    skipped_reason = str(
                        getattr(fix_result, "skipped_reason", "") or ""
                    ).strip()
                    if skipped_reason:
                        fixer_skipped = True
                        _record_task_note(
                            task.task_id,
                            f"fixer skipped: {skipped_reason}; continuing to report writer",
                            event_kind="fixer_skipped",
                        )
                _process_remediation_after_stage(
                    task.task_id,
                    task.case_id,
                    case_dir,
                    fdir,
                    finding_id=fdir.name,
                    overwrite_error=not fixer_skipped,
                    continuation="continuing to report writer",
                )
                queued = _queue_task(
                    task.case_id,
                    case_dir,
                    Role.REPORT_WRITER,
                    parent_id=task.task_id,
                    priority=task.priority,
                    ev_score=task.ev_score,
                )
                return TaskStatus.DONE if queued is not None else _settle_task_with_reason(
                    task.task_id,
                    TaskStatus.FAILED,
                    "failed to queue report writer task after fixer stage",
                )

            if task.role == Role.REPORT_WRITER:
                fdir = _first_finding_dir(case_dir)
                if fdir is None:
                    return _settle_task_with_reason(
                        task.task_id,
                        TaskStatus.FAILED,
                        "report writer missing finding packet directory",
                    )
                finding = finding_packet.load_finding(case_dir, fdir.name)
                if finding is None:
                    return _settle_task_with_reason(
                        task.task_id,
                        TaskStatus.FAILED,
                        f"report writer could not load valid finding.json in {fdir.name}",
                    )
                details = _load_program_details_from_store(store)
                detail = details.get(case.program_key)
                if detail is None:
                    return _settle_task_with_reason(
                        task.task_id,
                        TaskStatus.FAILED,
                        f"report writer missing program detail for {case.program_key!r}",
                    )
                raw_finding = _read_finding_json(fdir)
                fix_record = None
                if (fdir / fix_guard.FIX_NAME).exists():
                    fix_record = fix_guard.verify_fix(fdir)
                await pipeline.report_writer.run(
                    case_dir,
                    fdir,
                    detail=detail,
                    finding=finding,
                    fix_record=fix_record,
                    cwe=str(raw_finding.get("cwe") or ""),
                    task_id=task.task_id,
                )
                researcher_task = _find_role_task(task.case_id, Role.RESEARCHER)
                if researcher_task is None:
                    return _settle_task_with_reason(
                        task.task_id,
                        TaskStatus.FAILED,
                        "report writer missing researcher task for reviewer lineage",
                    )
                queued = _queue_task(
                    task.case_id,
                    case_dir,
                    Role.REVIEWER,
                    parent_id=researcher_task.task_id,
                    priority=task.priority,
                    ev_score=task.ev_score,
                )
                return TaskStatus.DONE if queued is not None else _settle_task_with_reason(
                    task.task_id,
                    TaskStatus.FAILED,
                    "failed to queue reviewer task after report writer stage",
                )

            if task.role == Role.REVIEWER:
                fdir = _first_finding_dir(case_dir)
                if fdir is None:
                    return _settle_task_with_reason(
                        task.task_id,
                        TaskStatus.BLOCKED,
                        "reviewer blocked: no finding packet found",
                    )
                raw_finding = _read_finding_json(fdir)
                researcher_family = str(metadata.get("researcher_family") or "").strip()
                if not researcher_family:
                    roles_map = getattr(resolved_router, "roles", None)
                    route = roles_map.get("researcher") if isinstance(roles_map, Mapping) else None
                    if route is not None:
                        researcher_family = str(getattr(route, "family", "") or "").strip()
                        if not researcher_family:
                            providers_map = getattr(resolved_router, "providers", {})
                            provider = (
                                providers_map.get(getattr(route, "provider", ""))
                                if isinstance(providers_map, Mapping)
                                else None
                            )
                            researcher_family = str(getattr(provider, "family", "") or "").strip()
                if not researcher_family:
                    researcher_family = "unknown"
                poc_command = str(raw_finding.get("poc_command") or metadata.get("poc_command") or "").strip() or None
                finding = finding_packet.load_finding(case_dir, fdir.name)
                target_asset = _case_target_asset(metadata, finding)
                repo_dir = _resolve_repo_dir(ws, case_dir, metadata, target_asset, finding)
                rev = await pipeline.reviewer.run(
                    case_dir,
                    fdir,
                    case_id=task.case_id,
                    finding_id=fdir.name,
                    researcher_family=researcher_family,
                    poc_command=poc_command,
                    repo_dir=repo_dir,
                    task_id=task.task_id,
                )
                if rev.verdict == "pass":
                    _process_remediation_after_stage(
                        task.task_id,
                        task.case_id,
                        case_dir,
                        fdir,
                        finding_id=fdir.name,
                    )
                    outbox.enqueue(
                        "review_passed",
                        f"review_passed:{task.case_id}:{fdir.name}",
                        {"case_id": task.case_id, "finding_id": fdir.name, "verdict": "pass"},
                    )
                    next_role = Role.SECOND_OPINION if second_opinion_required else Role.SUBMITTER
                    queued = _queue_task(
                        task.case_id,
                        case_dir,
                        next_role,
                        parent_id=task.task_id,
                        priority=task.priority,
                        ev_score=task.ev_score,
                    )
                    return TaskStatus.DONE if queued is not None else _settle_task_with_reason(
                        task.task_id,
                        TaskStatus.FAILED,
                        "failed to queue post-review task after review pass",
                    )
                verdict = str(getattr(rev, "verdict", "") or "unknown").strip().lower()
                review_record = getattr(rev, "review_record", None)
                notes = ""
                decision = ""
                if isinstance(review_record, Mapping):
                    notes = str(
                        review_record.get("notes")
                        or review_record.get("reason")
                        or ""
                    ).strip()
                    decision = str(review_record.get("decision") or "").strip()
                elif review_record is not None:
                    notes = str(
                        getattr(review_record, "notes", "")
                        or getattr(review_record, "reason", "")
                        or ""
                    ).strip()
                    decision = str(getattr(review_record, "decision", "") or "").strip()
                if not notes and not decision:
                    notes = str(
                        getattr(rev, "notes", "") or getattr(rev, "reason", "") or ""
                    ).strip()
                detail = notes or "no review notes recorded"
                parts = [f"reviewer blocked: verdict={verdict}"]
                if decision:
                    parts.append(f"decision={decision}")
                parts.append(detail)
                return _settle_task_with_reason(
                    task.task_id,
                    TaskStatus.BLOCKED,
                    "; ".join(parts[:2]) + ": " + parts[2],
                )

            if task.role == Role.SECOND_OPINION:
                if not second_opinion_required:
                    # Legacy pending second-opinion task while the role is unassigned:
                    # skip straight to the owner-gated submitter stage.
                    reviewer_task = _find_role_task(task.case_id, Role.REVIEWER)
                    parent_id = reviewer_task.task_id if reviewer_task is not None else task.parent_id
                    if parent_id is None:
                        return _settle_task_with_reason(
                            task.task_id,
                            TaskStatus.BLOCKED,
                            "second opinion skipped: missing reviewer parent task for submitter",
                        )
                    queued = _queue_task(
                        task.case_id,
                        case_dir,
                        Role.SUBMITTER,
                        parent_id=parent_id,
                        priority=task.priority,
                        ev_score=task.ev_score,
                    )
                    return TaskStatus.DONE if queued is not None else _settle_task_with_reason(
                        task.task_id,
                        TaskStatus.FAILED,
                        "failed to queue submitter after legacy second-opinion skip",
                    )
                fdir = _first_finding_dir(case_dir)
                if fdir is None:
                    return _settle_task_with_reason(
                        task.task_id,
                        TaskStatus.BLOCKED,
                        "second opinion blocked: no finding packet found",
                    )
                reviewer_family = ""
                review_path = fdir / "review.json"
                if review_path.is_file() and not review_path.is_symlink():
                    try:
                        review_data = json.loads(review_path.read_text(encoding="utf-8"))
                    except (OSError, ValueError):
                        review_data = {}
                    if isinstance(review_data, Mapping):
                        reviewer_family = str(review_data.get("reviewer_family") or "").strip()
                if not reviewer_family:
                    return _settle_task_with_reason(
                        task.task_id,
                        TaskStatus.BLOCKED,
                        "second opinion blocked: missing reviewer_family (reviewer family) in review.json",
                    )
                try:
                    sec = await pipeline.second_opinion.run(
                        case_dir,
                        fdir,
                        reviewer_family=reviewer_family,
                        case_id=task.case_id,
                        task_id=task.task_id,
                    )
                except Exception as exc:
                    return _settle_task_with_reason(
                        task.task_id,
                        TaskStatus.BLOCKED,
                        f"second opinion blocked: {type(exc).__name__}: {exc}",
                    )
                if not getattr(sec, "concurring_families", None):
                    opinions = getattr(sec, "opinions", None) or ()
                    dissent_parts: list[str] = []
                    if isinstance(opinions, (list, tuple)):
                        for opinion in opinions:
                            if not isinstance(opinion, Mapping):
                                continue
                            verdict = str(opinion.get("verdict") or "").strip()
                            family = str(
                                opinion.get("family") or opinion.get("model") or ""
                            ).strip()
                            if verdict and verdict.upper() != "CONCUR":
                                detail = str(
                                    opinion.get("reason")
                                    or opinion.get("notes")
                                    or ""
                                ).strip()
                                part = f"{family or 'model'}={verdict}"
                                if detail:
                                    part += f" ({detail})"
                                dissent_parts.append(part)
                    message = "second opinion blocked: non-concurrence (no concurring families)"
                    if dissent_parts:
                        message += f"; dissent: {', '.join(dissent_parts)}"
                    else:
                        reason = str(getattr(sec, "reason", "") or "").strip()
                        if reason:
                            message += f"; reason: {reason}"
                    return _settle_task_with_reason(
                        task.task_id,
                        TaskStatus.BLOCKED,
                        message,
                    )
                reviewer_task = _find_role_task(task.case_id, Role.REVIEWER)
                if reviewer_task is None:
                    return _settle_task_with_reason(
                        task.task_id,
                        TaskStatus.BLOCKED,
                        "second opinion blocked: missing reviewer task for submitter lineage",
                    )
                queued = _queue_task(
                    task.case_id,
                    case_dir,
                    Role.SUBMITTER,
                    parent_id=reviewer_task.task_id,
                    priority=task.priority,
                    ev_score=task.ev_score,
                )
                return TaskStatus.DONE if queued is not None else _settle_task_with_reason(
                    task.task_id,
                    TaskStatus.FAILED,
                    "failed to queue submitter task after second opinion concurred",
                )

            if task.role == Role.SUBMITTER:
                # Never infer a recipient or choose the first finding for the owner.
                outbox.enqueue(
                    "submission_blocker",
                    f"owner_approval:{task.case_id}:{task.task_id}",
                    {
                        "code": "owner_approval",
                        "case_id": task.case_id,
                        "message": "Manual review required. Verify the exact finding locally.",
                    },
                )
                return TaskStatus.BLOCKED

            return _settle_task_with_reason(
                task.task_id,
                TaskStatus.FAILED,
                f"unhandled role outcome for {task.role.value}",
            )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            return _settle_task_with_reason(
                task.task_id,
                TaskStatus.FAILED,
                f"unexpected runtime error: {type(exc).__name__}: {exc}",
            )

    return _run_task


@contextmanager
def _locked_store(ws: Path, name: str):
    with ExitStack() as stack:
        try:
            stack.enter_context(WorkspaceLock(ws, name))
        except LockContentionError as exc:
            print(f"SKIP: {exc}", file=sys.stderr)
            yield None
            return
        with closing(Store(_db_path(ws))) as store:
            yield store
