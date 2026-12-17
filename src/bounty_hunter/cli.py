"""Unified fail-closed CLI entry point for bounty-hunter."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import urllib.error
import urllib.request
import uuid
from urllib.parse import urlsplit
from datetime import timedelta
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence

from bounty_hunter.browser.engine import find_lightpanda_binary
from bounty_hunter.core.budget_scaler import BudgetScaler
from bounty_hunter.core.config import LoadedConfig, load_workspace_config, validate_configs
from bounty_hunter.core.locking import LockContentionError, WorkspaceLock
from bounty_hunter.core.models import ApprovalRecord, Role, TaskRecord, TaskStatus, utc_now
from bounty_hunter.core.notifications import NotificationDispatcher, NotificationOutbox
from bounty_hunter.core.orchestrator import Orchestrator, TaskRunner, read_available_ram_mb
from bounty_hunter.core.prompts import PromptComposer
from bounty_hunter.core.state_machine import StateMachine, recover_dead_workers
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
from bounty_hunter.sandboxes.bwrap import USR_MERGE_LINKS, SandboxPolicyError
from bounty_hunter.sandboxes.workspace import validate_case_id
from bounty_hunter.security import contracts, fix_guard, proxy_manager


def _default_workspace(workspace_arg: Optional[str] = None) -> Path:
    if workspace_arg:
        return Path(workspace_arg).expanduser().resolve()
    env_ws = os.environ.get("BOUNTY_WORKSPACE", "").strip()
    if env_ws:
        return Path(env_ws).expanduser().resolve()
    return (Path.home() / "bounty-workspace").resolve()


def _db_path(ws: Path) -> Path:
    return ws / "state" / "pipeline.db"


def _dispatch_enabled(ws: Path) -> bool:
    flag = ws / "state" / "scout_dispatch.enabled"
    if not flag.is_file() or flag.is_symlink():
        return False
    try:
        return flag.read_text(encoding="utf-8").strip().lower() == "enabled"
    except OSError:
        return False


def _run_version_probe(cmd: Sequence[str], *, timeout: int = 5) -> tuple[bool, str]:
    try:
        proc = subprocess.run(list(cmd), capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError) as exc:
        return False, str(exc)
    out = (proc.stdout or proc.stderr or "").strip().splitlines()
    first = out[0] if out else f"exit={proc.returncode}"
    return proc.returncode == 0, first


def _bwrap_netns_smoke(bwrap_bin: str) -> tuple[bool, str]:
    argv = [bwrap_bin, "--unshare-all", "--unshare-net", "--ro-bind", "/usr", "/usr"]
    for link in USR_MERGE_LINKS:
        if os.path.islink(link):
            argv += ["--symlink", os.readlink(link), link]
        elif os.path.isdir(link):
            argv += ["--ro-bind", link, link]
    argv += ["--", "/usr/bin/true"]
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError) as exc:
        return False, str(exc)
    if proc.returncode == 0:
        return True, f"{bwrap_bin} (--unshare-all --unshare-net smoke ok)"
    err = (proc.stderr or proc.stdout or f"rc={proc.returncode}").strip()
    return False, f"{bwrap_bin} smoke failed: {err}"


def _probe_llama_health(url: str, *, timeout: float = 3.0) -> tuple[bool, str]:
    parsed = urlsplit(url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme not in ("https", "http") or not host:
        return False, f"invalid health URL scheme/host: {url!r}"
    if parsed.scheme == "http" and host not in ("127.0.0.1", "localhost", "::1"):
        return False, f"refusing cleartext http:// for non-loopback host: {url!r}"
    try:
        req = urllib.request.Request(url, method="GET")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")[:200]
            return 200 <= resp.status < 300, f"HTTP {resp.status} ({body})"
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return False, str(exc)


def _discover_llama_health_url(
    explicit_url: Optional[str],
    *,
    workspace: Optional[Path] = None,
) -> Optional[str]:
    if explicit_url:
        return explicit_url.strip()
    env_url = os.environ.get("LLAMA_SERVER_URL", "").strip()
    if env_url:
        return env_url.rstrip("/") + ("/health" if not env_url.endswith("/health") else "")
    try:
        cfg = load_workspace_config(workspace or _default_workspace(), allow_example_fallback=False)
        for pcfg in (cfg.routing.get("providers") or {}).values():
            if isinstance(pcfg, Mapping) and pcfg.get("local") and pcfg.get("health_url"):
                return str(pcfg["health_url"])
    except Exception:  # noqa: BLE001
        pass
    return None


def _run_doctor(args: argparse.Namespace) -> int:
    ws = _default_workspace(args.workspace)
    checks: list[dict[str, str]] = []

    py_ok = sys.version_info >= (3, 11)
    checks.append(
        {
            "name": "python",
            "status": "ok" if py_ok else "fail",
            "detail": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        }
    )

    bwrap_bin = shutil.which("bwrap")
    if bwrap_bin:
        ok, msg = _bwrap_netns_smoke(bwrap_bin)
        checks.append({"name": "bwrap", "status": "ok" if ok else "warn", "detail": msg})
    else:
        checks.append({"name": "bwrap", "status": "warn", "detail": "bwrap binary not found"})

    lp_bin = find_lightpanda_binary()
    if lp_bin:
        ok, ver = _run_version_probe([lp_bin, "version"])
        checks.append({"name": "lightpanda", "status": "ok" if ok else "warn", "detail": f"{lp_bin}: {ver}"})
    else:
        checks.append({"name": "lightpanda", "status": "warn", "detail": "lightpanda binary not found"})

    ast_bin = shutil.which("ast-grep")
    sg_bin = shutil.which("sg")
    if ast_bin:
        ok, ver = _run_version_probe([ast_bin, "--version"])
        if ok and "ast-grep" in ver.lower():
            checks.append({"name": "ast-grep", "status": "ok", "detail": f"{ast_bin}: {ver}"})
        else:
            checks.append({"name": "ast-grep", "status": "warn", "detail": f"{ast_bin} unexpected version: {ver}"})
    elif sg_bin:
        checks.append(
            {
                "name": "ast-grep",
                "status": "warn",
                "detail": f"ast-grep not found; warning: {sg_bin} on Linux is shadow newgrp, NOT ast-grep (using Python fallback)",
            }
        )
    else:
        checks.append({"name": "ast-grep", "status": "warn", "detail": "ast-grep not found (using Python fallback)"})

    for name, bins, vflag in (
        ("rg", ("rg",), "--version"),
        ("gitleaks", ("gitleaks",), "version"),
        ("semgrep", ("semgrep",), "--version"),
        ("foundry", ("forge",), "--version"),
    ):
        found = next((shutil.which(b) for b in bins if shutil.which(b)), None)
        if found:
            ok, ver = _run_version_probe([found, vflag])
            checks.append({"name": name, "status": "ok" if ok else "warn", "detail": f"{found}: {ver}"})
        else:
            checks.append({"name": name, "status": "warn", "detail": f"{name} binary not found (optional)"})

    avail_ram = read_available_ram_mb()
    if avail_ram is not None:
        checks.append(
            {
                "name": "ram_budget",
                "status": "ok" if avail_ram >= 768 else "warn",
                "detail": f"{avail_ram} MiB available (768 MiB per worker floor)",
            }
        )
    else:
        checks.append({"name": "ram_budget", "status": "warn", "detail": "/proc/meminfo unreadable"})

    proxy_dir = ws / "state" / "researcher-proxies"
    ws_exists = ws.is_dir()
    perm_note = f"workspace={ws} ({'exists' if ws_exists else 'not initialized'})"
    perm_status = "ok"
    if proxy_dir.is_dir():
        mode = stat.S_IMODE(os.lstat(proxy_dir).st_mode)
        if mode & 0o077:
            perm_status = "warn"
            perm_note += f"; proxy dir {proxy_dir} mode {oct(mode)} should be 0o700"
        else:
            perm_note += f"; proxy dir mode {oct(mode)} ok"
    checks.append({"name": "workspace_and_proxy", "status": perm_status, "detail": perm_note})

    llama_url = _discover_llama_health_url(args.llama_url, workspace=ws)
    if llama_url:
        ok, msg = _probe_llama_health(llama_url)
        checks.append({"name": "llama_cpp", "status": "ok" if ok else "warn", "detail": f"{llama_url}: {msg}"})

    # Config & prompt validation
    for diag in validate_configs(ws):
        checks.append({"name": f"config:{diag.file}", "status": diag.level, "detail": diag.message})

    cli_bin = shutil.which("bounty-hunter") or (
        str(Path.home() / ".local" / "bin" / "bounty-hunter")
        if (Path.home() / ".local" / "bin" / "bounty-hunter").is_file()
        else None
    )
    if cli_bin:
        checks.append({"name": "cli_entrypoint", "status": "ok", "detail": cli_bin})
    else:
        checks.append(
            {
                "name": "cli_entrypoint",
                "status": "warn",
                "detail": "bounty-hunter not installed on PATH or ~/.local/bin (run `pip install -e .` before enabling systemd)",
            }
        )

    composer = PromptComposer(workspace=ws)
    sample = composer.compose("researcher", family="deepseek", job_name=os.environ.get("BOUNTY_JOB_NAME") or "fix_bypass_miner")
    checks.append(
        {
            "name": "prompt_overlays",
            "status": "ok",
            "detail": f"{len(sample.layers)} layer(s) resolved for researcher/deepseek",
        }
    )

    has_fail = any(c["status"] == "fail" for c in checks)
    payload = {"ok": not has_fail, "workspace": str(ws), "checks": checks}
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        for c in checks:
            print(f"[{c['status'].upper():4s}] {c['name']}: {c['detail']}")
    return 1 if has_fail else 0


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
    resolved_router = router or LLMRouter.from_dict(config.routing, store=store)
    resolved_registry = registry or _build_registry(config=config)
    pm = proxy_mod or proxy_manager
    proxy_state_dir = ws / "state" / "researcher-proxies"

    wd_cfg = config.pipeline.get("watchdog") or {}
    watchdog = Watchdog(
        warn_repeats=int(wd_cfg.get("action_loop_warn_repeats", 2)),
        kill_repeats=int(wd_cfg.get("action_loop_kill_repeats", 3)),
        max_idle_turns=int(wd_cfg.get("max_idle_turns", 6)),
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

    async def _run_task(task: TaskRecord) -> TaskStatus:
        case = store.get_case(task.case_id)
        if case is None:
            return TaskStatus.FAILED
        case_dir = Path(case.workspace_path).resolve()
        case_dir.mkdir(parents=True, exist_ok=True)
        outbox = NotificationOutbox(store)

        if task.role == Role.SCOUT:
            res = await pipeline.scout.run(task.case_id, case_dir)
            return TaskStatus.DONE if res.selected is not None or res.handoff_path is not None else TaskStatus.FAILED

        if task.role == Role.RESEARCHER:
            proxy_started = False
            try:
                scope_cand = case_dir / "researcher-scope.json"
                if not scope_cand.is_file():
                    scope_cand = case_dir / "scope.json"
                if scope_cand.is_file():
                    ok_proxy, _msg = pm.ensure_proxy(case_dir, scope_path=scope_cand, state_dir=proxy_state_dir)
                    if not ok_proxy:
                        return TaskStatus.BLOCKED
                    proxy_started = True
                res = await pipeline.researcher.run(task.case_id, case_dir, task_id=task.task_id)
                if res.status == "finding":
                    return TaskStatus.TRIAGE
                if res.status == "blocked":
                    return TaskStatus.BLOCKED
                if res.status == "needs_pivot":
                    return TaskStatus.NEEDS_PIVOT
                return TaskStatus.DONE
            finally:
                if proxy_started:
                    pm.stop_proxy(case_dir, state_dir=proxy_state_dir)

        if task.role == Role.REVIEWER:
            findings_dir = case_dir / "findings"
            fdirs = sorted([p for p in findings_dir.iterdir() if p.is_dir()]) if findings_dir.is_dir() else []
            if not fdirs:
                return TaskStatus.BLOCKED
            finding_dir = fdirs[0]
            researcher_family = (
                resolved_router.roles["researcher"].family
                if "researcher" in resolved_router.roles
                else "unknown"
            )
            rev = await pipeline.reviewer.run(
                case_dir,
                finding_dir,
                case_id=task.case_id,
                finding_id=finding_dir.name,
                researcher_family=researcher_family,
                task_id=task.task_id,
            )
            if rev.verdict == "pass":
                outbox.enqueue(
                    "review_passed",
                    f"review_passed:{task.case_id}:{finding_dir.name}",
                    {"case_id": task.case_id, "finding_id": finding_dir.name, "verdict": "pass"},
                )
                return TaskStatus.DONE
            return TaskStatus.BLOCKED

        if task.role == Role.SUBMITTER:
            findings_dir = case_dir / "findings"
            fdirs = sorted([p for p in findings_dir.iterdir() if p.is_dir()]) if findings_dir.is_dir() else []
            if not fdirs:
                return TaskStatus.BLOCKED
            finding_dir = fdirs[0]
            rev_path = finding_dir / "review.json"
            appr_path = finding_dir / "approval.json"
            if not rev_path.is_file() or not appr_path.is_file():
                outbox.enqueue(
                    "submission_blocker",
                    f"owner_approval:{task.case_id}:{finding_dir.name}",
                    {
                        "code": "owner_approval",
                        "case_id": task.case_id,
                        "finding_id": finding_dir.name,
                        "message": "Run bounty-hunter approve before staging submission.",
                    },
                )
                return TaskStatus.BLOCKED
            review_obj = json.loads(rev_path.read_text(encoding="utf-8"))
            approval_obj = json.loads(appr_path.read_text(encoding="utf-8"))
            sub = await pipeline.submitter.run(
                case_dir,
                finding_dir,
                review=review_obj,
                approval=approval_obj,
                case_id=task.case_id,
            )
            if sub.status == "blocked":
                outbox.enqueue(
                    "submission_blocker",
                    f"submit_blocked:{task.case_id}:{finding_dir.name}",
                    {
                        "code": sub.blocker.code if sub.blocker else "submission_blocked",
                        "case_id": task.case_id,
                        "finding_id": finding_dir.name,
                        "message": sub.blocker.message if sub.blocker else "Submission blocked",
                    },
                )
                return TaskStatus.BLOCKED
            return TaskStatus.DONE

        if task.role == Role.PLANNER:
            await pipeline.planner.plan(case_dir, case_id=task.case_id, task_id=task.task_id)
            return TaskStatus.DONE

        return TaskStatus.FAILED

    return _run_task


def _run_sync(args: argparse.Namespace) -> int:
    ws = _default_workspace(args.workspace)
    cfg = load_workspace_config(ws)
    fdir = Path(args.fixtures_dir).resolve() if args.fixtures_dir else None
    try:
        lock = WorkspaceLock(ws, "sync")
        lock_ctx = lock.__enter__()
    except LockContentionError as exc:
        print(f"SKIP: {exc}", file=sys.stderr)
        return 0
    store = Store(_db_path(ws))
    try:
        reg = _build_registry(fixtures_dir=fdir, config=cfg)
        scout = ScoutRole(reg, store=store, job_name=getattr(args, "job", None), workspace=ws, config=cfg)
        snap_path = ws / "state" / "catalog_snapshot.json"
        summaries, diffs = asyncio.run(scout.sync_and_diff(snapshot_path=snap_path, limit=args.limit))

        # Persist verified or summary catalog rows & diffs into Store
        db_diff_keys: set[str] = set()
        for pid, adapter in reg.enabled_adapters().items():
            for summary in [s for s in summaries if s.platform == pid]:
                detail = adapter.fetch_program_detail(summary.handle, allow_mirror_fallback=False)
                up_diff = store.upsert_program(detail)
                if up_diff.added or up_diff.removed or up_diff.changed:
                    db_diff_keys.add(up_diff.program_key)

        if diffs:
            from bounty_hunter.core.store import _asset_to_dict, _iso

            with store.write_txn():
                for diff in diffs:
                    if diff.program_key in db_diff_keys:
                        continue
                    if store.get_program_row(diff.program_key) is None:
                        continue
                    store.conn.execute(
                        """
                        INSERT INTO scope_diffs (program_key, added_json, removed_json, changed_json, recorded_at)
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (
                            diff.program_key,
                            json.dumps([_asset_to_dict(a) for a in diff.added]),
                            json.dumps([_asset_to_dict(a) for a in diff.removed]),
                            json.dumps([_asset_to_dict(a) for a in diff.changed]),
                            _iso(diff.recorded_at) or "",
                        ),
                    )

        payload = {
            "programs_synced": len(summaries),
            "diffs_detected": len(diffs),
            "snapshot": str(snap_path),
            "platforms": sorted(reg.enabled_adapters().keys()),
        }
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print(f"Synced {len(summaries)} program(s) across {len(payload['platforms'])} platform(s); {len(diffs)} diff(s).")
        return 0
    finally:
        store.close()
        lock_ctx.release()


def _run_diff(args: argparse.Namespace) -> int:
    ws = _default_workspace(args.workspace)
    store = Store(_db_path(ws))
    try:
        cutoff = (utc_now() - timedelta(hours=max(1, int(args.hours)))).isoformat()
        rows = store.conn.execute(
            "SELECT program_key, added_json, removed_json, changed_json, recorded_at "
            "FROM scope_diffs WHERE recorded_at >= ? ORDER BY id DESC",
            (cutoff,),
        ).fetchall()
        diffs = [
            {
                "program_key": r["program_key"],
                "added": json.loads(r["added_json"]),
                "removed": json.loads(r["removed_json"]),
                "changed": json.loads(r["changed_json"]),
                "recorded_at": r["recorded_at"],
            }
            for r in rows
        ]
        if args.json:
            print(json.dumps({"diffs": diffs, "count": len(diffs)}, indent=2))
        else:
            if not diffs:
                print("No scope diffs recorded in window.")
            for d in diffs:
                print(f"{d['recorded_at']} {d['program_key']}: +{len(d['added'])} ~{len(d['changed'])} -{len(d['removed'])}")
        return 0
    finally:
        store.close()


def _run_tick(args: argparse.Namespace) -> int:
    ws = _default_workspace(args.workspace)
    cfg = load_workspace_config(ws)
    dispatch_on = _dispatch_enabled(ws)
    dry_run = bool(args.dry_run or not dispatch_on)
    try:
        lock = WorkspaceLock(ws, "tick")
        lock_ctx = lock.__enter__()
    except LockContentionError as exc:
        print(f"SKIP: {exc}", file=sys.stderr)
        return 0
    store = Store(_db_path(ws))
    try:
        fsm = StateMachine(store)
        recovered = recover_dead_workers(store)
        queued = store.list_tasks(status=TaskStatus.QUEUED)
        dispatchable: list[str] = []
        blocked: list[dict[str, str]] = []
        for task in queued:
            try:
                fsm.pre_dispatch_barrier(task.task_id)
                dispatchable.append(task.task_id)
            except Exception as exc:  # noqa: BLE001
                blocked.append({"task_id": task.task_id, "reason": str(exc)})

        delivery = _build_dispatcher(ws, store, cfg).flush()
        payload = {
            "dispatch_enabled": dispatch_on,
            "dry_run": dry_run,
            "job": getattr(args, "job", None) or os.environ.get("BOUNTY_JOB_NAME", "") or None,
            "recovered_dead_workers": recovered,
            "queued_total": len(queued),
            "dispatchable": dispatchable,
            "blocked": blocked,
            "alerts_delivered": delivery.delivered,
            "alerts_failed": delivery.failed,
        }
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            mode = "DRY-RUN" if dry_run else "LIVE"
            print(f"[{mode}] queued={len(queued)} dispatchable={len(dispatchable)} recovered={len(recovered)}")
        return 0
    finally:
        store.close()
        lock_ctx.release()


def _run_orchestrator(args: argparse.Namespace) -> int:
    ws = _default_workspace(args.workspace)
    cfg = load_workspace_config(ws)
    dispatch_on = _dispatch_enabled(ws)
    dry_run = bool(args.dry_run or not dispatch_on)
    job_name = getattr(args, "job", None) or os.environ.get("BOUNTY_JOB_NAME", "").strip() or None
    max_workers = args.max_workers if args.max_workers is not None else cfg.max_concurrent_workers
    poll_interval = (
        float(args.poll_interval)
        if getattr(args, "poll_interval", None) is not None
        else cfg.poll_interval_seconds
    )

    try:
        lock = WorkspaceLock(ws, "orchestrator")
        lock_ctx = lock.__enter__()
    except LockContentionError as exc:
        print(f"SKIP: {exc}", file=sys.stderr)
        return 0

    store = Store(_db_path(ws))
    try:
        fsm = StateMachine(store)
        recovered = recover_dead_workers(store)
        if dry_run:
            orch = Orchestrator(
                store,
                fsm,
                max_workers=max_workers,
                min_free_ram_mb_per_worker=cfg.min_free_ram_mb_per_worker,
            )
            queued = store.list_tasks(status=TaskStatus.QUEUED)
            payload = {
                "dispatch_enabled": dispatch_on,
                "dry_run": True,
                "job": job_name,
                "recovered_dead_workers": recovered,
                "effective_concurrency": orch.effective_concurrency(),
                "queued_tasks": [t.task_id for t in queued],
            }
            if args.json:
                print(json.dumps(payload, indent=2))
            else:
                print(f"[DRY-RUN] dispatch_enabled={dispatch_on} concurrency={payload['effective_concurrency']} queued={len(queued)}")
            return 0

        dispatcher = _build_dispatcher(ws, store, cfg)
        runner = _build_task_runner(ws, store, fsm, cfg, job_name=job_name)
        orch = Orchestrator(
            store,
            fsm,
            runner=runner,
            max_workers=max_workers,
            min_free_ram_mb_per_worker=cfg.min_free_ram_mb_per_worker,
        )

        async def _execute_live() -> None:
            if args.once:
                try:
                    await orch.run_until_empty()
                finally:
                    dispatcher.flush()
                    proxy_manager.reap_stale_proxies(set(), workspace=ws)
                return

            stop_event = asyncio.Event()
            loop = asyncio.get_running_loop()
            installed_sigs: list[int] = []
            for sig in (signal.SIGINT, signal.SIGTERM):
                try:
                    loop.add_signal_handler(sig, stop_event.set)
                    installed_sigs.append(sig)
                except (NotImplementedError, RuntimeError):
                    pass
            try:
                await orch.run_forever(
                    poll_interval_seconds=poll_interval,
                    stop_event=stop_event,
                    on_cycle=dispatcher.flush,
                    on_shutdown=lambda: proxy_manager.reap_stale_proxies(set(), workspace=ws),
                )
            finally:
                for sig in installed_sigs:
                    try:
                        loop.remove_signal_handler(sig)
                    except (NotImplementedError, RuntimeError):
                        pass

        asyncio.run(_execute_live())
        payload = {
            "dispatch_enabled": dispatch_on,
            "dry_run": False,
            "once": bool(args.once),
            "job": job_name,
            "recovered_dead_workers": recovered,
            "status": "drained" if args.once else "stopped",
        }
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print("Orchestrator drained queued tasks." if args.once else "Orchestrator stopped cleanly.")
        return 0
    finally:
        store.close()
        lock_ctx.release()


def _run_status(args: argparse.Namespace) -> int:
    ws = _default_workspace(args.workspace)
    store = Store(_db_path(ws))
    try:
        tasks = store.list_tasks()
        by_status: dict[str, int] = {}
        for t in tasks:
            by_status[t.status.value] = by_status.get(t.status.value, 0) + 1
        prog_count = int(store.conn.execute("SELECT COUNT(*) FROM programs").fetchone()[0])
        cash_count = int(store.conn.execute("SELECT COUNT(*) FROM programs WHERE cash_paying = 1").fetchone()[0])
        daily_spend = store.get_daily_spend()
        payload = {
            "workspace": str(ws),
            "dispatch_enabled": _dispatch_enabled(ws),
            "tasks_total": len(tasks),
            "tasks_by_status": by_status,
            "programs_total": prog_count,
            "programs_cash_paying": cash_count,
            "daily_spend_usd": round(daily_spend, 4),
        }
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print(
                f"Workspace: {ws} | Dispatch: {'ON' if payload['dispatch_enabled'] else 'OFF'}\n"
                f"Tasks: {len(tasks)} {by_status}\n"
                f"Programs: {prog_count} ({cash_count} cash-paying) | Daily LLM spend: ${daily_spend:.4f}"
            )
        return 0
    finally:
        store.close()


def _run_board(args: argparse.Namespace) -> int:
    ws = _default_workspace(args.workspace)
    store = Store(_db_path(ws))
    try:
        status_filter = TaskStatus(args.status) if args.status else None
        tasks = store.list_tasks(case_id=args.case_id, status=status_filter)
        if args.role:
            tasks = [t for t in tasks if t.role.value == args.role.strip().lower()]
        if args.platform:
            plat = args.platform.strip().lower()
            filtered = []
            for t in tasks:
                case = store.get_case(t.case_id)
                if case and case.program_key.startswith(f"{plat}:"):
                    filtered.append(t)
            tasks = filtered
        edges = store.list_edges(args.case_id)
        rows = [
            {
                "task_id": t.task_id,
                "case_id": t.case_id,
                "role": t.role.value,
                "status": t.status.value,
                "assignee": t.assignee,
                "priority": t.priority,
                "ev_score": t.ev_score,
                "budget_tier": t.budget_tier.value,
                "idempotency_key": t.idempotency_key,
            }
            for t in tasks
        ]
        if args.json:
            print(json.dumps({"tasks": rows, "edges": edges}, indent=2))
        else:
            if not rows:
                print("Board has no matching tasks.")
            for r in rows:
                print(f"{r['task_id']} [{r['status']}] {r['role']} case={r['case_id']} prio={r['priority']} ev={r['ev_score']}")
        return 0
    finally:
        store.close()


def _run_approve(args: argparse.Namespace) -> int:
    ws = _default_workspace(args.workspace)
    try:
        case_id = validate_case_id(args.case_id.strip())
        finding_id = validate_case_id(args.finding_id.strip())
    except SandboxPolicyError as exc:
        print(f"DENIED: {exc}", file=sys.stderr)
        return 1

    cases_root = (ws / "cases").resolve()
    case_dir = (cases_root / case_id).resolve()
    try:
        case_dir.relative_to(cases_root)
    except ValueError:
        print(f"DENIED: case_id escapes cases directory: {case_id!r}", file=sys.stderr)
        return 1

    scope_path = case_dir / contracts.SCOPE_NAME
    if scope_path.is_symlink() or not scope_path.is_file():
        print(f"DENIED: missing {scope_path}", file=sys.stderr)
        return 1

    scope = json.loads(scope_path.read_text(encoding="utf-8"))
    try:
        contracts.check_cash(scope)
    except contracts.ContractDenied as exc:
        print(f"DENIED: scope failed cash eligibility: {exc}", file=sys.stderr)
        return 1

    scope_hash = contracts.scope_hash(scope)
    now = utc_now()
    approval_id = f"appr-{uuid.uuid4().hex[:16]}"
    record = ApprovalRecord(
        approval_id=approval_id,
        case_id=case_id,
        finding_id=finding_id,
        approver="owner",
        action="submit-public-report",
        approved=True,
        consumed=False,
        scope_hash=scope_hash,
        approved_at=now,
    )

    store = Store(_db_path(ws))
    try:
        if store.get_case(case_id) is None:
            from bounty_hunter.security.scope_guard import program_key as derive_pkey

            pkey = str(scope.get("program_key") or derive_pkey(scope))
            if store.get_program_row(pkey) is None:
                print(f"DENIED: program {pkey!r} not in store", file=sys.stderr)
                return 1
            from bounty_hunter.core.models import CaseRecord

            store.upsert_case(
                CaseRecord(
                    case_id=case_id,
                    program_key=pkey,
                    workspace_path=str(case_dir),
                    scope_hash=scope_hash,
                )
            )
        store.save_approval(record)
    finally:
        store.close()

    approval_payload = {
        "approval_id": approval_id,
        "case_id": case_id,
        "finding_id": finding_id,
        "approver": "owner",
        "action": "submit-public-report",
        "approved": True,
        "consumed": False,
        "scope_hash": scope_hash,
        "approved_at": now.isoformat(),
    }
    if args.out:
        out_path = Path(args.out).resolve()
    else:
        findings_root = (case_dir / "findings").resolve()
        out_path = (findings_root / finding_id / "approval.json").resolve()
        try:
            out_path.relative_to(findings_root)
        except ValueError:
            print(f"DENIED: finding_id escapes findings directory: {finding_id!r}", file=sys.stderr)
            return 1
    if out_path.is_symlink():
        print(f"DENIED: refusing symlink approval path: {out_path}", file=sys.stderr)
        return 1
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(approval_payload, indent=2) + "\n", encoding="utf-8")

    if args.json:
        print(json.dumps({"approval": approval_payload, "path": str(out_path)}, indent=2))
    else:
        print(f"Approved {case_id}/{finding_id}: {approval_id} (scope_hash={scope_hash[:12]}...) -> {out_path}")
    return 0


def _run_verify(args: argparse.Namespace) -> int:
    kind = args.kind
    case_dir = Path(args.case_dir).resolve() if args.case_dir else None
    finding_dir = Path(args.finding_dir).resolve() if args.finding_dir else None

    ok = False
    message = ""
    try:
        if kind == "scout":
            if case_dir is None:
                raise contracts.ContractDenied("--case-dir is required for scout verification")
            cid = args.case_id or case_dir.name
            ok, message = contracts.verify_handoff_or_explain(case_dir, cid)
        elif kind == "fix":
            if finding_dir is None:
                raise contracts.ContractDenied("--finding-dir is required for fix verification")
            ok, message = fix_guard.verify_or_explain(finding_dir)
        elif kind == "pipeline":
            if case_dir is None or finding_dir is None:
                raise contracts.ContractDenied("--case-dir and --finding-dir are required for pipeline verification")
            fid = contracts.check_pipeline(case_dir, finding_dir)
            ok, message = True, f"pipeline packet valid: {fid}"
        elif kind == "submit":
            if case_dir is None or finding_dir is None:
                raise contracts.ContractDenied("--case-dir and --finding-dir are required for submit verification")
            cid = args.case_id or case_dir.name
            review = json.loads((finding_dir / "review.json").read_text(encoding="utf-8"))
            approval = json.loads((finding_dir / "approval.json").read_text(encoding="utf-8"))
            fid, aid = contracts.submit_gate(
                case_dir,
                finding_dir,
                review,
                approval,
                cid,
                args.author,
                researcher_family=args.researcher_family,
            )
            ok, message = True, f"submit_gate ok: finding={fid} approval={aid}"
    except Exception as exc:  # noqa: BLE001
        ok = False
        message = str(exc)

    if args.json:
        print(json.dumps({"ok": ok, "kind": kind, "message": message}, indent=2))
    else:
        print(("OK: " if ok else "DENIED: ") + message)
    return 0 if ok else 1


def _run_prompt(args: argparse.Namespace) -> int:
    ws = _default_workspace(args.workspace)
    cfg = load_workspace_config(ws)
    family = args.family
    model = args.model
    if (not family or not model) and cfg.routing:
        rcfg = (cfg.routing.get("roles") or {}).get(args.role)
        providers = cfg.routing.get("providers") or {}
        if isinstance(rcfg, Mapping):
            prov_name = str(rcfg.get("provider") or "")
            if not model and rcfg.get("model"):
                model = str(rcfg["model"])
            if not family:
                family = str(rcfg.get("family") or (providers.get(prov_name) or {}).get("family") or "") or None
    composer = PromptComposer(workspace=ws, config=cfg)
    composed = composer.compose(
        args.role,
        family=family,
        model=model,
        job_name=args.job,
        extra_files=tuple(args.extra_file or ()),
        inline_append=args.append or "",
    )
    if args.json:
        print(
            json.dumps(
                {
                    "role": args.role,
                    "family": family,
                    "model": model,
                    "job": args.job,
                    "layers": [{"kind": ly.kind, "source": ly.source} for ly in composed.layers],
                    "text": composed.text,
                },
                indent=2,
            )
        )
    else:
        print(f"Layers ({len(composed.layers)}):")
        for ly in composed.layers:
            print(f"  - [{ly.kind}] {ly.source}")
        print("\n" + composed.text)
    return 0


def _run_notify(args: argparse.Namespace) -> int:
    ws = _default_workspace(args.workspace)
    cfg = load_workspace_config(ws)
    store = Store(_db_path(ws))
    try:
        summary = _build_dispatcher(ws, store, cfg).flush()
        payload = {
            "delivered": summary.delivered,
            "failed": summary.failed,
            "requeued": summary.requeued,
            "alerts_log": summary.alerts_log,
        }
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print(
                f"Notifications flushed: delivered={summary.delivered} "
                f"failed={summary.failed} requeued={summary.requeued}"
            )
        return 0
    finally:
        store.close()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bounty-hunter",
        description="Fail-closed, multi-platform bug-bounty research pipeline",
    )
    parser.add_argument("--version", action="version", version="bounty-hunter 0.3.0")
    sub = parser.add_subparsers(dest="command")

    p_doc = sub.add_parser("doctor", help="Check sandbox, toolchains, RAM budget, and optional llama.cpp health")
    p_doc.add_argument("--workspace", help="Workspace root override")
    p_doc.add_argument("--llama-url", help="Optional local llama.cpp /health URL")
    p_doc.add_argument("--json", action="store_true")

    p_sync = sub.add_parser("sync", help="Sync multi-platform program catalogs and compute diffs")
    p_sync.add_argument("--workspace", help="Workspace root override")
    p_sync.add_argument("--fixtures-dir", help="Offline fixtures directory")
    p_sync.add_argument("--job", help="Optional job name for standing prompt overlay")
    p_sync.add_argument("--limit", type=int, default=50)
    p_sync.add_argument("--json", action="store_true")

    p_diff = sub.add_parser("diff", help="Show Day-0 newly added/changed scopes")
    p_diff.add_argument("--workspace", help="Workspace root override")
    p_diff.add_argument("--hours", type=int, default=24)
    p_diff.add_argument("--json", action="store_true")

    p_tick = sub.add_parser("tick", help="Run one atomic orchestrator dispatch/reconciliation tick")
    p_tick.add_argument("--workspace", help="Workspace root override")
    p_tick.add_argument("--job", help="Optional job name for standing prompt overlay")
    p_tick.add_argument("--dry-run", action="store_true")
    p_tick.add_argument("--json", action="store_true")

    p_run = sub.add_parser("run", help="Run the async event-driven orchestrator loop")
    p_run.add_argument("--workspace", help="Workspace root override")
    p_run.add_argument("--job", help="Optional job name for standing prompt overlay")
    p_run.add_argument("--once", action="store_true")
    p_run.add_argument("--dry-run", action="store_true")
    p_run.add_argument("--max-workers", type=int, default=None)
    p_run.add_argument("--poll-interval", type=float, default=None)
    p_run.add_argument("--json", action="store_true")

    p_status = sub.add_parser("status", help="Show board, worker, cost ledger, and catalog summary")
    p_status.add_argument("--workspace", help="Workspace root override")
    p_status.add_argument("--json", action="store_true")

    p_board = sub.add_parser("board", help="List tasks and edges with filters")
    p_board.add_argument("--workspace", help="Workspace root override")
    p_board.add_argument("--status")
    p_board.add_argument("--role")
    p_board.add_argument("--platform")
    p_board.add_argument("--case-id")
    p_board.add_argument("--json", action="store_true")

    p_app = sub.add_parser("approve", help="Mint a fresh scope_hash-bound owner approval for one finding")
    p_app.add_argument("--workspace", help="Workspace root override")
    p_app.add_argument("--case-id", required=True)
    p_app.add_argument("--finding-id", required=True)
    p_app.add_argument("--out", help="Output approval JSON path override")
    p_app.add_argument("--json", action="store_true")

    p_ver = sub.add_parser("verify", help="Verify scout handoff, fix packet, pipeline packet, or submit_gate")
    p_ver.add_argument("--kind", choices=("scout", "fix", "pipeline", "submit"), required=True)
    p_ver.add_argument("--case-dir")
    p_ver.add_argument("--case-id")
    p_ver.add_argument("--finding-dir")
    p_ver.add_argument("--author", default="bounty")
    p_ver.add_argument("--researcher-family")
    p_ver.add_argument("--json", action="store_true")

    p_prompt = sub.add_parser("prompt", help="Inspect composed per-role, per-model, and per-job prompts")
    p_prompt_sub = p_prompt.add_subparsers(dest="prompt_command")
    p_pshow = p_prompt_sub.add_parser("show", help="Preview the exact composed prompt for a role/model/job")
    p_pshow.add_argument("--role", required=True)
    p_pshow.add_argument("--family")
    p_pshow.add_argument("--model")
    p_pshow.add_argument("--job")
    p_pshow.add_argument("--extra-file", action="append", default=[])
    p_pshow.add_argument("--append", default="")
    p_pshow.add_argument("--workspace", help="Workspace root override")
    p_pshow.add_argument("--json", action="store_true")

    p_notify = sub.add_parser("notify", help="Deliver pending alerts from the receipt-acked outbox")
    p_notify_sub = p_notify.add_subparsers(dest="notify_command")
    p_nflush = p_notify_sub.add_parser("flush", help="Flush pending notifications to alerts.jsonl and optional webhook")
    p_nflush.add_argument("--workspace", help="Workspace root override")
    p_nflush.add_argument("--json", action="store_true")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    cmd = args.command
    if cmd is None:
        parser.print_help()
        return 0
    if cmd == "doctor":
        return _run_doctor(args)
    if cmd == "sync":
        return _run_sync(args)
    if cmd == "diff":
        return _run_diff(args)
    if cmd == "tick":
        return _run_tick(args)
    if cmd == "run":
        return _run_orchestrator(args)
    if cmd == "status":
        return _run_status(args)
    if cmd == "board":
        return _run_board(args)
    if cmd == "approve":
        return _run_approve(args)
    if cmd == "verify":
        return _run_verify(args)
    if cmd == "prompt":
        if getattr(args, "prompt_command", None) == "show":
            return _run_prompt(args)
        parser.parse_args(["prompt", "--help"])
        return 0
    if cmd == "notify":
        if getattr(args, "notify_command", None) == "flush":
            return _run_notify(args)
        parser.parse_args(["notify", "--help"])
        return 0
    parser.error(f"unknown command: {cmd}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
