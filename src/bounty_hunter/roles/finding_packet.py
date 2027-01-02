"""Fail-closed finding packet synthesis, evidence normalization, and loading helpers.

The researcher harness (via the ``finding_draft`` tool) and the task runner both
need to turn confirmed checklist evidence into a durable finding packet under
``<case_dir>/findings/<finding_id>/``.  Evidence files are copied into the
finding's own ``evidence/`` directory so report writing and independent review
can verify them with ``contracts._checked_evidence_file`` without trusting
paths outside the case.
"""

from __future__ import annotations

import json
import os
import stat
from datetime import datetime
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence

from bounty_hunter.core.checklist import HypothesisChecklist
from bounty_hunter.core.models import FindingRecord, utc_now
from bounty_hunter.sandboxes.workspace import validate_case_id


def finding_dir_for(case_dir: Path | str, finding_id: str = "F-001") -> Path:
    """Return the validated finding directory under ``case_dir/findings``."""
    fid = validate_case_id(str(finding_id or "").strip())
    return Path(case_dir) / "findings" / fid


def _lstat(path: Path) -> Optional[os.stat_result]:
    try:
        return os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ValueError(f"unable to inspect path: {path.name}") from exc


def _ensure_safe_dir(root: Path, parts: Sequence[str]) -> Path:
    cursor = root
    for part in parts:
        cursor = cursor / part
        info = _lstat(cursor)
        if info is None:
            cursor.mkdir(mode=0o700)
        elif stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise ValueError(f"refusing unsafe directory component: {cursor}")
    return cursor


def _resolve_contained_file(case_dir: Path, rel_ref: str) -> Path:
    if not isinstance(rel_ref, str) or not rel_ref.strip() or "\x00" in rel_ref:
        raise ValueError(f"invalid evidence ref: {rel_ref!r}")
    rel = Path(rel_ref.strip())
    if rel.is_absolute() or ".." in rel.parts:
        raise ValueError(f"evidence ref escapes case directory: {rel_ref!r}")
    root = case_dir.resolve(strict=True)
    cursor = case_dir
    for part in rel.parts:
        if part in ("", "."):
            continue
        cursor = cursor / part
        info = _lstat(cursor)
        if info is None:
            raise ValueError(f"evidence ref missing: {rel_ref!r}")
        if stat.S_ISLNK(info.st_mode):
            raise ValueError(f"evidence ref must not be a symlink: {rel_ref!r}")
    real = cursor.resolve(strict=True)
    try:
        real.relative_to(root)
    except ValueError as exc:
        raise ValueError(f"evidence ref escapes case directory: {rel_ref!r}") from exc
    info = os.lstat(real)
    if not stat.S_ISREG(info.st_mode):
        raise ValueError(f"evidence ref must be a regular file: {rel_ref!r}")
    if info.st_size <= 0:
        raise ValueError(f"evidence ref is empty: {rel_ref!r}")
    return real


def _normalize_evidence_refs(
    case_dir: Path,
    finding_dir: Path,
    finding_id: str,
    refs: Sequence[str],
) -> list[str]:
    """Copy/reuse evidence files inside ``finding_dir/evidence`` and return relative refs."""
    evidence_root = _ensure_safe_dir(finding_dir, ["evidence"])
    normalized: list[str] = []
    prefix = f"findings/{finding_id}/"
    for raw in refs:
        text = str(raw or "").strip()
        if not text:
            continue
        if text.startswith(prefix):
            # Already addressed relative to the case findings tree.
            inner = text[len(prefix) :]
            source = _resolve_contained_file(case_dir, text)
            if inner.startswith("evidence/"):
                rel_target = Path(inner)
            else:
                rel_target = Path("evidence") / Path(inner).name
        else:
            source = _resolve_contained_file(case_dir, text)
            rel = Path(text)
            if rel.parts and rel.parts[0] == "evidence":
                rel_target = rel
            else:
                rel_target = Path("evidence") / rel.name

        # Reject any traversal or absolute target components.
        if rel_target.is_absolute() or ".." in rel_target.parts or not rel_target.parts or rel_target.parts[0] != "evidence":
            raise ValueError(f"unsafe normalized evidence path for {text!r}")
        target = evidence_root / Path(*rel_target.parts[1:])
        target_parent = _ensure_safe_dir(evidence_root, rel_target.parts[1:-1])
        target = target_parent / rel_target.parts[-1]
        if target == source:
            pass
        else:
            data = source.read_bytes()
            if not data:
                raise ValueError(f"evidence ref is empty: {text!r}")
            if target.exists():
                if target.is_symlink() or not target.is_file():
                    raise ValueError(f"refusing unsafe evidence target: {target}")
                if target.read_bytes() != data:
                    stem, suffix = target.stem, target.suffix
                    idx = 2
                    while True:
                        candidate = target_parent / f"{stem}-{idx}{suffix}"
                        if not candidate.exists():
                            target = candidate
                            break
                        if candidate.is_file() and not candidate.is_symlink() and candidate.read_bytes() == data:
                            target = candidate
                            break
                        idx += 1
            if target.exists():
                info = os.lstat(target)
                if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
                    raise ValueError(f"refusing unsafe evidence target: {target}")
            else:
                target.write_bytes(data)
        rel_out = "evidence/" + target.relative_to(evidence_root).as_posix()
        if rel_out not in normalized:
            normalized.append(rel_out)
    return normalized


def _discover_evidence(case_dir: Path, finding_dir: Path) -> list[str]:
    refs: list[str] = []
    for base, prefix in ((finding_dir / "evidence", f"findings/{finding_dir.name}/evidence"), (case_dir / "evidence", "evidence")):
        info = _lstat(base)
        if info is None or stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            continue
        for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if not (Path(dirpath) / d).is_symlink())
            for name in sorted(filenames):
                p = Path(dirpath) / name
                st = _lstat(p)
                if st is None or stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_size <= 0:
                    continue
                rel = p.relative_to(base).as_posix()
                refs.append(f"{prefix}/{rel}")
    return refs


def _safe_scope(case_dir: Path) -> dict[str, Any]:
    path = case_dir / "scope.json"
    info = _lstat(path)
    if info is None or stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _matching_source_asset(scope: Mapping[str, Any], asset: str) -> Optional[dict[str, Any]]:
    if not asset:
        return None
    for item in scope.get("source_assets") or ():
        if isinstance(item, Mapping) and str(item.get("url") or "") == asset:
            return dict(item)
    return None


def _confirmed_hypotheses(case_dir: Path) -> list[Any]:
    try:
        chk = HypothesisChecklist.from_case_dir(case_dir)
    except Exception:
        return []
    return [h for h in chk.hypotheses if str(getattr(h, "status", "")).lower() == "confirmed"]


def synthesize_finding(
    case_dir: Path | str,
    finding_id: str | Mapping[str, Any] = "F-001",
    *,
    case_id: str = "",
    title: str = "",
    asset: str = "",
    scope_entry: str = "",
    severity: str = "",
    summary: str = "",
    confirmed_impact: str = "",
    reproduction_steps: Sequence[str] = (),
    evidence: Sequence[str] = (),
    evidence_refs: Sequence[str] = (),
    bounty_eligible: Optional[bool] = None,
    poc_command: str = "",
    cwe: str = "",
    duplicate_check: Optional[Mapping[str, Any]] = None,
    fix_attached: bool = False,
    tip_evidence: Optional[Mapping[str, Any]] = None,
    authorization_basis: Any = None,
    identity_matrix: Any = None,
    semantic_diff: Any = None,
    public_or_shared_explanation_ruled_out: Any = None,
    state_change: Any = None,
    data_minimization: Any = None,
    duplicate_search: Any = None,
    promotion_decision: Any = None,
    cvss_vector: str = "",
    cvss_metrics: Optional[Mapping[str, Any]] = None,
    cvss_capabilities: Optional[Mapping[str, Any]] = None,
    cvss_dubious: Optional[bool] = None,
    draft: Optional[Mapping[str, Any]] = None,
    write: bool = True,
) -> FindingRecord:
    """Create a durable finding packet and return the normalized :class:`FindingRecord`.

    ``finding_id`` may also be a mapping (for convenience when called with a
    decoded draft packet).  All evidence is copied into the finding's own
    ``evidence/`` directory and returned as ``evidence/<name>`` relative paths.
    """
    draft_data: dict[str, Any] = dict(draft or {})
    if isinstance(finding_id, Mapping):
        draft_data = {**dict(finding_id), **draft_data}
        finding_id = str(draft_data.get("finding_id") or draft_data.get("id") or "F-001")
    fid = validate_case_id(str(finding_id or "").strip())
    cdir = Path(case_dir)
    if not cdir.is_dir() or cdir.is_symlink():
        raise ValueError(f"case_dir must be an existing non-symlink directory: {cdir}")

    scope = _safe_scope(cdir)
    confirmed = _confirmed_hypotheses(cdir)

    def _pick(explicit: Any, key: str, default: Any = "") -> Any:
        if explicit not in (None, "", [], ()):
            return explicit
        if key in draft_data and draft_data.get(key) not in (None, ""):
            return draft_data.get(key)
        return default

    cid = str(_pick(case_id or draft_data.get("case_id"), "case_id", cdir.name))
    if not cid:
        cid = cdir.name
    title_val = str(_pick(title, "title", "") or "").strip()
    if not title_val and confirmed:
        title_val = str(confirmed[0].statement or "").strip()
    if not title_val:
        title_val = f"Finding in {cid}"

    asset_val = str(_pick(asset, "asset", "") or "").strip()
    if not asset_val:
        sources = [a for a in (scope.get("source_assets") or ()) if isinstance(a, Mapping)]
        eligible_sources = [a for a in sources if a.get("bounty_eligible") is True]
        chosen = (eligible_sources or sources)[0] if (eligible_sources or sources) else None
        asset_val = str(chosen.get("url") or "") if chosen else ""
    if not asset_val:
        http_assets = [a for a in (scope.get("eligible_http_assets") or ()) if isinstance(a, Mapping)]
        if http_assets:
            asset_val = str(http_assets[0].get("origin") or "")
    scope_entry_val = str(_pick(scope_entry, "scope_entry", "") or "").strip() or asset_val

    sev_val = str(_pick(severity, "severity", "") or "").strip().lower()
    if not sev_val:
        sev_val = "medium"

    summary_val = str(_pick(summary, "summary", "") or "").strip()
    if not summary_val and confirmed:
        hyp = confirmed[0]
        summary_val = str(hyp.statement or hyp.approach or hyp.next_step or "").strip()
    if not summary_val:
        summary_val = title_val
    impact_val = str(_pick(confirmed_impact, "confirmed_impact", "") or "").strip() or summary_val

    raw_steps = _pick(list(reproduction_steps), "reproduction_steps", [])
    steps = [str(s).strip() for s in (raw_steps or ()) if str(s).strip()]
    if not steps and confirmed:
        hyp = confirmed[0]
        for candidate in (hyp.next_step, hyp.approach, hyp.statement):
            if str(candidate or "").strip():
                steps = [str(candidate).strip()]
                break
    if not steps:
        steps = [summary_val]

    raw_refs: list[str] = []
    for source in (
        list(evidence or ()),
        list(evidence_refs or ()),
        list(draft_data.get("evidence") or ()),
        list(draft_data.get("evidence_refs") or ()),
    ):
        for item in source:
            text = str(item or "").strip()
            if text and text not in raw_refs:
                raw_refs.append(text)
    if not raw_refs and confirmed:
        for hyp in confirmed:
            for ref in getattr(hyp, "evidence_refs", ()) or ():
                text = str(ref or "").strip()
                if text and text not in raw_refs:
                    raw_refs.append(text)

    # Optional structured tip evidence (tips: differential auth, CORS, etc.).
    # Validated/redacted/bounded before any finding directories are created so a
    # malformed or unsafe packet leaves no partial artifacts behind.
    raw_tip = tip_evidence if tip_evidence is not None else draft_data.get("tip_evidence")
    tip_extras: dict[str, Any] = {}
    explicit_tip = {
        "authorization_basis": authorization_basis,
        "identity_matrix": identity_matrix,
        "semantic_diff": semantic_diff,
        "public_or_shared_explanation_ruled_out": public_or_shared_explanation_ruled_out,
        "state_change": state_change,
        "data_minimization": data_minimization,
        "duplicate_search": duplicate_search,
        "promotion_decision": promotion_decision,
    }
    for key, value in explicit_tip.items():
        if value is not None:
            tip_extras[key] = value
        elif key in draft_data and draft_data.get(key) is not None:
            tip_extras[key] = draft_data.get(key)
    tip_norm: dict[str, Any] = {}
    if raw_tip is not None or tip_extras:
        try:
            from bounty_hunter.discovery.fp_ledger import normalize_tip_evidence

            tip_norm = normalize_tip_evidence(raw_tip, extras=tip_extras)
        except Exception as exc:
            raise ValueError(f"invalid tip_evidence: {exc}") from exc

    # Optional deterministic CVSS v3.1 rating (computed, never model-written).
    cvss_payload: dict[str, Any] = {}
    raw_cvss_field = draft_data.get("cvss")
    raw_vector = cvss_vector or (
        draft_data.get("cvss_vector") if isinstance(draft_data.get("cvss_vector"), str) else ""
    )
    if not raw_vector and isinstance(raw_cvss_field, str):
        raw_vector = raw_cvss_field
    raw_metrics: Any = cvss_metrics
    if raw_metrics is None:
        raw_metrics = draft_data.get("cvss_metrics")
        if raw_metrics is None and isinstance(raw_cvss_field, Mapping):
            raw_metrics = raw_cvss_field
    if raw_metrics is None and not raw_vector:
        raw_metrics = draft_data.get("metrics")
    raw_caps = cvss_capabilities
    if raw_caps is None:
        raw_caps = draft_data.get("cvss_capabilities", draft_data.get("capabilities"))
    raw_dubious = (
        cvss_dubious
        if cvss_dubious is not None
        else draft_data.get("cvss_dubious")
    )
    max_score_raw = draft_data.get("cvss_max_score")
    if raw_vector or raw_metrics is not None:
        try:
            from bounty_hunter.security.cvss import evaluate_cvss

            rating = evaluate_cvss(
                vector=raw_vector or None,
                metrics=raw_metrics,
                capabilities=raw_caps,
                max_score=max_score_raw,
                dubious=bool(raw_dubious) if raw_dubious is not None else False,
            )
        except Exception as exc:
            raise ValueError(f"invalid cvss: {exc}") from exc
        cvss_payload = {
            "cvss_vector": rating["vector"],
            "cvss_metrics": rating["metrics"],
            "cvss_score": rating["score"],
            "cvss_severity": rating["severity"],
            "cvss_base_vector": rating["base_vector"],
            "cvss_base_score": rating["base_score"],
            "cvss_clipped": bool(rating["clipped"]),
        }
        if raw_dubious is not None:
            cvss_payload["cvss_dubious"] = bool(raw_dubious)

    # Validate every referenced source before creating any finding directories so
    # failed drafts never leave partial artifacts behind.
    for ref in raw_refs:
        _resolve_contained_file(cdir, ref)
    fdir = finding_dir_for(cdir, fid)
    _ensure_safe_dir(cdir, ["findings", fid, "evidence"])
    if not raw_refs:
        raw_refs = _discover_evidence(cdir, fdir)
    evidence_list = _normalize_evidence_refs(cdir, fdir, fid, raw_refs)

    source_asset = _matching_source_asset(scope, asset_val)
    if source_asset is not None:
        eligible_val = source_asset.get("bounty_eligible") is True
    elif bounty_eligible is not None:
        eligible_val = bool(bounty_eligible)
    elif "bounty_eligible" in draft_data:
        eligible_val = draft_data.get("bounty_eligible") is True
    else:
        eligible_val = False

    dup = duplicate_check if isinstance(duplicate_check, Mapping) else draft_data.get("duplicate_check")
    dup_dict = dict(dup) if isinstance(dup, Mapping) else {}
    poc_val = str(_pick(poc_command, "poc_command", "") or "").strip()
    cwe_val = str(_pick(cwe, "cwe", "") or "").strip()
    fix_val = bool(fix_attached or draft_data.get("fix_attached") is True)
    created = utc_now()

    payload: dict[str, Any] = {
        "id": fid,
        "finding_id": fid,
        "case_id": cid,
        "title": title_val,
        "asset": asset_val,
        "scope_entry": scope_entry_val,
        "severity": sev_val,
        "summary": summary_val,
        "confirmed_impact": impact_val,
        "reproduction_steps": steps,
        "evidence": evidence_list,
        "duplicate_check": dup_dict,
        "bounty_eligible": bool(eligible_val),
        "fix_attached": fix_val,
        "created_at": created.isoformat(),
    }
    if poc_val:
        payload["poc_command"] = poc_val
    if cwe_val:
        payload["cwe"] = cwe_val
    if tip_norm:
        payload["tip_evidence"] = tip_norm
    if cvss_payload:
        payload.update(cvss_payload)

    if write:
        target = fdir / "finding.json"
        info = _lstat(target)
        if info is not None and (stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode)):
            raise ValueError(f"refusing unsafe finding.json path: {target}")
        target.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    return FindingRecord(
        finding_id=fid,
        case_id=cid,
        title=title_val,
        asset=asset_val,
        scope_entry=scope_entry_val,
        severity=sev_val,
        summary=summary_val,
        confirmed_impact=impact_val,
        reproduction_steps=list(steps),
        evidence=list(evidence_list),
        duplicate_check=dict(dup_dict),
        bounty_eligible=bool(eligible_val),
        fix_attached=fix_val,
        created_at=created,
    )


def _parse_dt(raw: Any) -> datetime:
    if isinstance(raw, str) and raw.strip():
        text = raw.strip()
        try:
            parsed = datetime.fromisoformat(text[:-1] + "+00:00" if text.endswith("Z") else text)
            return parsed
        except ValueError:
            pass
    return utc_now()


def _locate_finding_json(case_dir_or_finding_dir: Path | str, finding_id: Optional[str]) -> Optional[tuple[Path, Path]]:
    p = Path(case_dir_or_finding_dir)
    if p.name == "finding.json":
        return p, p.parent
    if p.is_dir():
        direct = p / "finding.json"
        if direct.is_file():
            return direct, p
        if finding_id:
            fid = validate_case_id(str(finding_id).strip())
            fdir = p / "findings" / fid
            return fdir / "finding.json", fdir
        findings_dir = p / "findings"
        if findings_dir.is_dir():
            for cand in sorted(findings_dir.iterdir()):
                if cand.is_dir() and (cand / "finding.json").is_file():
                    return cand / "finding.json", cand
    return None


def load_finding(
    case_dir_or_finding_dir: Path | str,
    finding_id: Optional[str] = None,
) -> Optional[FindingRecord]:
    """Load a finding packet from ``finding.json``; return ``None`` if absent or invalid."""
    try:
        located = _locate_finding_json(case_dir_or_finding_dir, finding_id)
    except (ValueError, OSError):
        return None
    if located is None:
        return None
    fjson, fdir = located
    info = _lstat(fjson)
    if info is None or stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        return None
    try:
        data = json.loads(fjson.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    fid = str(data.get("finding_id") or data.get("id") or fdir.name).strip()
    if not fid:
        return None
    case_id = str(data.get("case_id") or "").strip()
    if not case_id and fdir.parent.name == "findings" and len(fdir.parents) >= 2:
        case_id = fdir.parents[1].name
    steps_raw = data.get("reproduction_steps")
    steps = [str(s) for s in steps_raw if isinstance(s, str) and s.strip()] if isinstance(steps_raw, list) else []
    ev_raw = data.get("evidence")
    evidence = [str(e) for e in ev_raw if isinstance(e, str) and e.strip()] if isinstance(ev_raw, list) else []
    dup_raw = data.get("duplicate_check")
    dup = dict(dup_raw) if isinstance(dup_raw, dict) else {}
    asset = str(data.get("asset") or "").strip()
    return FindingRecord(
        finding_id=fid,
        case_id=case_id,
        title=str(data.get("title") or "").strip(),
        asset=asset,
        scope_entry=str(data.get("scope_entry") or "").strip(),
        severity=str(data.get("severity") or "").strip().lower(),
        summary=str(data.get("summary") or "").strip(),
        confirmed_impact=str(data.get("confirmed_impact") or "").strip(),
        reproduction_steps=steps,
        evidence=evidence,
        duplicate_check=dup,
        bounty_eligible=data.get("bounty_eligible") is True,
        fix_attached=data.get("fix_attached") is True,
        created_at=_parse_dt(data.get("created_at")),
    )


__all__ = [
    "finding_dir_for",
    "load_finding",
    "synthesize_finding",
]
