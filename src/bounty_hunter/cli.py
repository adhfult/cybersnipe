"""Unified fail-closed CLI entry point for bounty-hunter."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import shutil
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
from bounty_hunter.core.models import ApprovalRecord, Role, TaskStatus, utc_now
from bounty_hunter.core.orchestrator import Orchestrator, read_available_ram_mb
from bounty_hunter.core.state_machine import StateMachine, recover_dead_workers
from bounty_hunter.core.store import Store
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
from bounty_hunter.roles.scout import ScoutRole
from bounty_hunter.sandboxes.bwrap import USR_MERGE_LINKS, SandboxPolicyError
from bounty_hunter.sandboxes.workspace import validate_case_id
from bounty_hunter.security import contracts, fix_guard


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


def _discover_llama_health_url(explicit_url: Optional[str]) -> Optional[str]:
    if explicit_url:
        return explicit_url.strip()
    env_url = os.environ.get("LLAMA_SERVER_URL", "").strip()
    if env_url:
        return env_url.rstrip("/") + ("/health" if not env_url.endswith("/health") else "")
    for cfg_name in ("config/routing.yaml",):
        cfg_path = Path(cfg_name)
        if cfg_path.is_file():
            try:
                import yaml

                data = yaml.safe_load(cfg_path.read_text(encoding="utf-8")) or {}
                for pcfg in (data.get("providers") or {}).values():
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

    llama_url = _discover_llama_health_url(args.llama_url)
    if llama_url:
        ok, msg = _probe_llama_health(llama_url)
        checks.append({"name": "llama_cpp", "status": "ok" if ok else "warn", "detail": f"{llama_url}: {msg}"})

    has_fail = any(c["status"] == "fail" for c in checks)
    payload = {"ok": not has_fail, "workspace": str(ws), "checks": checks}
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        for c in checks:
            print(f"[{c['status'].upper():4s}] {c['name']}: {c['detail']}")
    return 1 if has_fail else 0


def _build_registry(*, fixtures_dir: Optional[Path] = None) -> ProgramRegistry:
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

    for adapter in (
        HackerOneAdapter(),
        BugcrowdAdapter(),
        IntigritiAdapter(),
        YesWeHackAdapter(),
        HuntrAdapter(),
        ImmunefiAdapter(),
        HackenProofAdapter(),
        DirectVendorAdapter(),
    ):
        reg.register(adapter, enabled=True)
    return reg


def _run_sync(args: argparse.Namespace) -> int:
    ws = _default_workspace(args.workspace)
    fdir = Path(args.fixtures_dir).resolve() if args.fixtures_dir else None
    reg = _build_registry(fixtures_dir=fdir)
    store = Store(_db_path(ws))
    try:
        scout = ScoutRole(reg, store=store)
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
    dispatch_on = _dispatch_enabled(ws)
    dry_run = bool(args.dry_run or not dispatch_on)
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

        payload = {
            "dispatch_enabled": dispatch_on,
            "dry_run": dry_run,
            "recovered_dead_workers": recovered,
            "queued_total": len(queued),
            "dispatchable": dispatchable,
            "blocked": blocked,
        }
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            mode = "DRY-RUN" if dry_run else "LIVE"
            print(f"[{mode}] queued={len(queued)} dispatchable={len(dispatchable)} recovered={len(recovered)}")
        return 0
    finally:
        store.close()


def _run_orchestrator(args: argparse.Namespace) -> int:
    ws = _default_workspace(args.workspace)
    dispatch_on = _dispatch_enabled(ws)
    dry_run = bool(args.dry_run or not dispatch_on)
    store = Store(_db_path(ws))
    try:
        fsm = StateMachine(store)
        recovered = recover_dead_workers(store)
        orch = Orchestrator(store, fsm, max_workers=args.max_workers)
        if dry_run:
            queued = store.list_tasks(status=TaskStatus.QUEUED)
            payload = {
                "dispatch_enabled": dispatch_on,
                "dry_run": True,
                "recovered_dead_workers": recovered,
                "effective_concurrency": orch.effective_concurrency(),
                "queued_tasks": [t.task_id for t in queued],
            }
            if args.json:
                print(json.dumps(payload, indent=2))
            else:
                print(f"[DRY-RUN] dispatch_enabled={dispatch_on} concurrency={payload['effective_concurrency']} queued={len(queued)}")
            return 0

        asyncio.run(orch.run_until_empty())
        payload = {
            "dispatch_enabled": dispatch_on,
            "dry_run": False,
            "recovered_dead_workers": recovered,
            "status": "drained",
        }
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print("Orchestrator drained queued tasks.")
        return 0
    finally:
        store.close()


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
    p_sync.add_argument("--limit", type=int, default=50)
    p_sync.add_argument("--json", action="store_true")

    p_diff = sub.add_parser("diff", help="Show Day-0 newly added/changed scopes")
    p_diff.add_argument("--workspace", help="Workspace root override")
    p_diff.add_argument("--hours", type=int, default=24)
    p_diff.add_argument("--json", action="store_true")

    p_tick = sub.add_parser("tick", help="Run one atomic orchestrator dispatch/reconciliation tick")
    p_tick.add_argument("--workspace", help="Workspace root override")
    p_tick.add_argument("--dry-run", action="store_true")
    p_tick.add_argument("--json", action="store_true")

    p_run = sub.add_parser("run", help="Run the async event-driven orchestrator loop")
    p_run.add_argument("--workspace", help="Workspace root override")
    p_run.add_argument("--once", action="store_true")
    p_run.add_argument("--dry-run", action="store_true")
    p_run.add_argument("--max-workers", type=int, default=4)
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
    parser.error(f"unknown command: {cmd}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
