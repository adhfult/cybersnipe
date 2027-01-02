"""Pure presentation helpers for the desktop autonomy and findings views."""

import re


PHASE_LABELS = {
    "sync": "Syncing programs",
    "syncing": "Syncing programs",
    "sync_programs": "Syncing programs",
    "program_sync": "Syncing programs",
    "scope_sync": "Syncing programs",
    "discover": "Discovering leads",
    "discovering": "Discovering leads",
    "discovery": "Discovering leads",
    "qualify": "Qualifying leads",
    "qualifying": "Qualifying leads",
    "qualification": "Qualifying leads",
    "qualify_enqueue": "Qualifying and enqueuing leads",
    "enqueue": "Enqueuing leads",
    "enqueuing": "Enqueuing leads",
    "drain": "Draining tasks",
    "draining": "Draining tasks",
    "dispatch": "Draining tasks",
    "finalize": "Finalizing cycle",
    "finalizing": "Finalizing cycle",
    "complete": "Finalizing cycle",
    "completing": "Finalizing cycle",
    "waiting": "Waiting for next cycle",
    "sleeping": "Waiting for next cycle",
    "idle": "Idle",
}

_LAST_CYCLE_COUNT_KEYS = (
    "programs_synced",
    "diffs_detected",
    "leads_generated",
    "leads_qualified",
    "leads_enqueued",
    "leads_skipped",
)


def _mapping(value) -> dict:
    return value if isinstance(value, dict) else {}


def _text(value, limit: int = 160) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "yes" if value else "no"
    try:
        limit = max(1, int(limit))
    except (TypeError, ValueError):
        limit = 160
    text = str(value).replace("\r", " ").replace("\n", " ").strip()
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _int(value, default: int = 0, maximum: int = 1_000_000_000) -> int:
    if isinstance(value, bool):
        return default
    try:
        number = int(value)
    except (TypeError, ValueError):
        return default
    if number < 0:
        return 0
    return min(number, maximum)


def _list(value) -> list:
    if isinstance(value, list):
        return value
    if isinstance(value, tuple):
        return list(value)
    return []


def _task_status_map(status) -> dict:
    status = _mapping(status)
    campaign = _mapping(status.get("campaign"))
    for candidate in (status.get("tasks_by_status"), campaign.get("tasks_by_status")):
        if isinstance(candidate, dict):
            return candidate
    remaining = _mapping(status.get("remaining"))
    if isinstance(remaining.get("tasks_by_status"), dict):
        return remaining["tasks_by_status"]
    last = last_cycle(status)
    remaining = _mapping(last.get("remaining"))
    if isinstance(remaining.get("tasks_by_status"), dict):
        return remaining["tasks_by_status"]
    return {}


def phase_label(value, limit: int = 48) -> str:
    """Humanize a campaign phase identifier with a bounded fallback label."""
    if value is None or isinstance(value, bool):
        return ""
    raw = str(value).replace("\r", " ").replace("\n", " ").strip()
    if not raw:
        return ""
    key = re.sub(r"[\s\-/]+", "_", raw).strip("_").casefold()
    if key in PHASE_LABELS:
        return _text(PHASE_LABELS[key], limit)
    human = re.sub(r"[_\-/]+", " ", raw)
    human = re.sub(r"\s+", " ", human).strip()
    if human and human[0].islower():
        human = human[0].upper() + human[1:]
    return _text(human or raw, limit)


def active_phase(status, limit: int = 48) -> str:
    status = _mapping(status)
    campaign = _mapping(status.get("campaign"))
    value = campaign.get("active_phase")
    if value in (None, ""):
        value = status.get("active_phase")
    return phase_label(value, limit)


def active_cycle(status):
    status = _mapping(status)
    campaign = _mapping(status.get("campaign"))
    value = campaign.get("active_cycle")
    if value in (None, ""):
        value = status.get("active_cycle")
    if value in (None, ""):
        return None
    if isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return _text(value, 32) or None


def last_cycle(status) -> dict:
    status = _mapping(status)
    campaign = _mapping(status.get("campaign"))
    for candidate in (campaign.get("last_cycle"), status.get("last_cycle")):
        if isinstance(candidate, dict) and candidate:
            return candidate
    return {}


def last_cycle_counts(status) -> dict:
    last = last_cycle(status)
    counts = {
        key: _int(last.get(key, 0), 0)
        for key in _LAST_CYCLE_COUNT_KEYS
    }
    raw_errors = last.get("errors")
    if isinstance(raw_errors, (list, tuple)):
        errors = len(raw_errors)
    elif isinstance(raw_errors, str):
        errors = 1 if raw_errors.strip() else 0
    else:
        errors = _int(raw_errors, 0)
    counts["errors"] = errors
    raw_rejected = last.get("rejected")
    if isinstance(raw_rejected, (list, tuple)):
        rejected = len(raw_rejected)
    elif isinstance(raw_rejected, str):
        rejected = 1 if raw_rejected.strip() else 0
    else:
        rejected = _int(raw_rejected, 0)
    counts["rejected"] = rejected
    return counts


def last_cycle_summary(status, limit: int = 320) -> str:
    """Format bounded counts for the most recent completed cycle."""
    last = last_cycle(status)
    if not last:
        return ""
    counts = last_cycle_counts(status)
    parts = [
        f"{counts['programs_synced']} programs synced",
        f"{counts['diffs_detected']} diffs",
        (
            f"leads {counts['leads_generated']} generated / "
            f"{counts['leads_qualified']} qualified / "
            f"{counts['leads_enqueued']} enqueued / "
            f"{counts['leads_skipped']} skipped"
        ),
        f"{counts['errors']} errors",
    ]
    if counts.get("rejected"):
        parts.insert(3, f"{counts['rejected']} rejected")
    cycle = last.get("cycle")
    prefix = ""
    if cycle not in (None, ""):
        prefix = f"Cycle {_text(cycle, 24)}: "
    return _text(prefix + " · ".join(parts), limit)


def rejected_reasons(status, limit: int = 5, reason_limit: int = 160) -> list[str]:
    """Return bounded, deduplicated rejected/skipped lead explanations."""
    status = _mapping(status)
    try:
        limit = max(0, int(limit))
    except (TypeError, ValueError):
        limit = 5
    if not limit:
        return []
    last = last_cycle(status)
    raw = last.get("rejected")
    if not isinstance(raw, (list, tuple)):
        raw = status.get("rejected")
    if isinstance(raw, dict):
        raw = [raw]
    elif isinstance(raw, str):
        raw = [raw]
    else:
        raw = _list(raw)
    reasons: list[str] = []
    seen: set[str] = set()
    for item in raw:
        if isinstance(item, dict):
            reason = _text(
                item.get("reason")
                or item.get("rejected_reason")
                or item.get("error")
                or item.get("message")
                or "rejected",
                reason_limit,
            )
            subject = _text(
                item.get("program_key")
                or item.get("program")
                or item.get("lead_id")
                or item.get("lane")
                or "",
                48,
            )
            text = f"{subject}: {reason}" if subject else reason
        else:
            text = _text(item, reason_limit)
        if not text or text in seen:
            continue
        seen.add(text)
        reasons.append(text)
        if len(reasons) >= limit:
            break
    counts = last_cycle_counts(status)
    raw_count = len(raw)
    extra_skipped = max(0, counts["leads_skipped"] - raw_count)
    if extra_skipped and len(reasons) < limit:
        note = f"{extra_skipped} more lead(s) skipped (duplicates, active targets, or per-cycle limit)"
        if note not in seen:
            reasons.append(_text(note, reason_limit))
    return reasons[:limit]


def cycle_errors(status, limit: int = 4, error_limit: int = 180) -> list[str]:
    """Return bounded cycle error lines from the latest status payload."""
    status = _mapping(status)
    campaign = _mapping(status.get("campaign"))
    try:
        limit = max(0, int(limit))
    except (TypeError, ValueError):
        limit = 4
    if not limit:
        return []
    lines: list[str] = []
    seen: set[str] = set()

    def add(value):
        text = _text(value, error_limit)
        if text and text not in seen:
            seen.add(text)
            lines.append(text)

    last = last_cycle(status)
    add(last.get("error"))
    for key in ("errors", "error"):
        raw = last.get(key)
        if isinstance(raw, (list, tuple)):
            for item in raw:
                add(item)
        else:
            add(raw)
    add(campaign.get("last_error"))
    add(status.get("last_error"))
    add(status.get("error"))
    raw_status_errors = status.get("errors")
    if isinstance(raw_status_errors, (list, tuple)):
        for item in raw_status_errors:
            add(item)
    return lines[:limit]


def task_counts(status) -> dict:
    raw = _task_status_map(status)
    counts = {}
    for key in ("queued", "running", "done", "blocked", "failed"):
        counts[key] = _int(raw.get(key, 0), 0)
    return counts


def failed_task_count(status) -> int:
    return task_counts(status).get("failed", 0)


def task_summary(status, limit: int = 200) -> str:
    counts = task_counts(status)
    text = " · ".join(f"{counts[key]} {key}" for key in ("queued", "running", "done", "blocked", "failed"))
    return _text(text, limit)


def blocked_reasons(status, ready=None, limit: int = 6) -> list[str]:
    """Explain why the campaign or Scout dispatch cannot make progress."""
    status = _mapping(status)
    try:
        limit = max(0, int(limit))
    except (TypeError, ValueError):
        limit = 6
    if not limit:
        return []
    if not status:
        return ["Workspace status is unavailable. Refresh or reopen the workspace."]
    if ready is None:
        ready = readiness(status).get("ready", False)
    reasons: list[str] = []
    seen: set[str] = set()

    def add(value, text_limit=220):
        text = _text(value, text_limit)
        if text and text not in seen:
            seen.add(text)
            reasons.append(text)

    if not ready:
        for blocker in readiness(status).get("blockers", [])[:2]:
            add(blocker)
    gate = _text(status.get("dispatch_gate"), 40)
    campaign = _mapping(status.get("campaign"))
    marker = _text(status.get("dispatch_marker"), 40)
    if gate.casefold() == "blocked":
        detail = f"Scout dispatch is blocked by the dispatch gate"
        if marker and marker.casefold() not in ("unknown", "present"):
            detail += f" (marker: {marker})"
        add(detail + ". Enable dispatch by starting a campaign or reviewing rules.")
    elif gate.casefold() == "disabled":
        add("Scout dispatch is disabled. Start a campaign or enable dispatch when ready.")
    add(campaign.get("last_error"))
    last = last_cycle(status)
    last_status = _text(last.get("status"), 32)
    if last_status.casefold() in ("blocked", "error", "failed", "failure"):
        detail = f"Last cycle status was {last_status}"
        error = next(iter(cycle_errors(status, limit=1)), "")
        if error:
            detail += f": {error}"
        add(detail, 240)
    counts = task_counts(status)
    if counts.get("failed"):
        add(f"{counts['failed']} task(s) failed; review recent task errors.", 180)
    if counts.get("blocked"):
        add(f"{counts['blocked']} task(s) are blocked; review recent task errors.", 180)
    return reasons[:limit]


def no_progress_reasons(status, ready=None, limit: int = 6) -> list[str]:
    """Explain blocked states and why a completed cycle enqueued nothing new."""
    status = _mapping(status)
    try:
        limit = max(0, int(limit))
    except (TypeError, ValueError):
        limit = 6
    if not limit:
        return []
    reasons = blocked_reasons(status, ready=ready, limit=limit)
    seen = set(reasons)
    if len(reasons) >= limit:
        return reasons
    if not status:
        return reasons
    if ready is None:
        ready = readiness(status).get("ready", False)
    campaign = _mapping(status.get("campaign"))
    running = bool(campaign.get("running"))
    last = last_cycle(status)

    def add(value, text_limit=220):
        text = _text(value, text_limit)
        if text and text not in seen and len(reasons) < limit:
            seen.add(text)
            reasons.append(text)

    if last:
        counts = last_cycle_counts(status)
        if counts["leads_enqueued"] == 0:
            if counts["leads_generated"] == 0:
                add(
                    f"Last cycle synced {counts['programs_synced']} program(s) with "
                    f"{counts['diffs_detected']} diff(s) and found no new leads. Scout may be "
                    "waiting for program changes or enabled discovery lanes.",
                    240,
                )
            elif counts["leads_qualified"] == 0:
                add(
                    f"Last cycle generated {counts['leads_generated']} lead(s) but none qualified; "
                    "see rejection reasons below.",
                    220,
                )
            elif counts["leads_skipped"]:
                add(
                    f"All {counts['leads_qualified']} qualified lead(s) were skipped or already queued.",
                    220,
                )
            else:
                add(
                    f"Last cycle qualified {counts['leads_qualified']} lead(s) but enqueued none; "
                    "check cycle errors below.",
                    220,
                )
    elif not running:
        if ready:
            add("No campaign cycle has run yet. Start the campaign or run one cycle.", 180)
        else:
            add("Campaign has not started because the workspace is not ready.", 180)
    elif running and not active_phase(status):
        add("Campaign is running but has not reported an active phase yet.", 180)
    return reasons[:limit]


# Alias for callers that describe the combined blocked/no-progress notes.
progress_reasons = no_progress_reasons


def tasks_total(status) -> int:
    status = _mapping(status)
    try:
        if status.get("tasks_total") is not None:
            return int(status.get("tasks_total") or 0)
    except (TypeError, ValueError):
        pass
    return sum(task_counts(status).values())


def readiness(status) -> dict:
    """Derive ready state and actionable blockers from a campaign status dict."""
    status = _mapping(status)
    blockers: list[str] = []
    notes: list[str] = []
    if not status:
        return {"ready": False, "blockers": ["Workspace status is unavailable. Refresh or reopen the workspace."],
                "notes": []}
    if status.get("initialized") is False:
        blockers.append("Initialize this workspace in Setup or create a new workspace.")
    config = _mapping(status.get("config"))
    try:
        failures = int(config.get("failures", 0) or 0)
    except (TypeError, ValueError):
        failures = 0
    try:
        warnings = int(config.get("warnings", 0) or 0)
    except (TypeError, ValueError):
        warnings = 0
    if failures:
        details = []
        raw_diagnostics = status.get("diagnostics")
        if not isinstance(raw_diagnostics, list):
            raw_diagnostics = status.get("config_diagnostics")
        if isinstance(raw_diagnostics, list):
            for item in raw_diagnostics:
                if isinstance(item, dict) and item.get("level") == "fail":
                    message = _text(item.get("message"), 240)
                    if message and message not in details:
                        details.append(message)
        if details:
            for message in details[:4]:
                blockers.append("Fix configuration: " + message)
        else:
            blockers.append(f"Fix {failures} configuration failure(s) in Setup or run doctor.")
    providers = status.get("providers") if isinstance(status.get("providers"), list) else []
    valid_providers = [provider for provider in providers if isinstance(provider, dict)]
    if not valid_providers:
        blockers.append("Add at least one model provider in Setup.")
    else:
        has_referenced = any("referenced" in provider for provider in valid_providers)
        missing_keys = []
        for provider in valid_providers:
            if has_referenced and not provider.get("referenced"):
                continue
            if provider.get("local"):
                continue
            if not provider.get("configured"):
                env_name = _text(provider.get("api_key_env") or provider.get("name") or "provider")
                if env_name not in missing_keys:
                    missing_keys.append(env_name)
        if missing_keys:
            if status.get("sample_routing"):
                blockers.append("Sample models are assigned. Setup can clear the examples without deleting saved keys.")
            else:
                blockers.append("Your saved model assignments reference unset keys: " + ", ".join(missing_keys) + ".")
    roles = _mapping(status.get("roles"))
    has_roles = any(
        (isinstance(role, dict) and (role.get("provider") or role.get("model") or role.get("candidates")))
        or (not isinstance(role, dict) and bool(role))
        for role in roles.values()
    )
    if not has_roles:
        blockers.append("Assign model roles in Setup.")
    if isinstance(status.get("missing_env"), list) and status["missing_env"]:
        notes.append("Health lists unset integration variables under Integration details.")
    error = status.get("error")
    if error:
        notes.append("Status: " + _text(error, 200))
    ready_flag = status.get("ready")
    if ready_flag is True:
        ready = True
        blockers = []
    else:
        if not blockers:
            unavailable = bool(status.get("fallback") or status.get("status_unavailable"))
            if unavailable and error:
                blockers.append(
                    "Live campaign status is unavailable: "
                    + _text(error, 200)
                    + ". Refresh the workspace status."
                )
            else:
                blockers.append("Workspace status is not ready yet. Refresh status or open Health for details.")
        ready = False
    if ready and warnings:
        notes.append(f"{warnings} configuration warning(s) remain; open Health for details.")
    return {"ready": ready, "blockers": blockers, "notes": notes}


def campaign_state(status, ready=None) -> str:
    status = _mapping(status)
    if ready is None:
        ready = readiness(status).get("ready", False)
    campaign = _mapping(status.get("campaign"))
    if not ready:
        return "Blocked"
    if campaign.get("running"):
        return "Running"
    return "Stopped"


def task_row(task) -> dict:
    task = _mapping(task)
    case_id = task.get("case_id", task.get("case", task.get("task_id", "")))
    return {
        "role": _text(task.get("role") or task.get("kind") or "task", 40),
        "status": _text(task.get("status") or "unknown", 32),
        "case": _text(case_id, 48),
        "error": _text(
            task.get("error")
            or task.get("error_message")
            or task.get("last_error")
            or task.get("reason")
            or "",
            120,
        ),
    }


def finding_chips(finding) -> list[tuple[str, str]]:
    finding = _mapping(finding)
    def value(key, fallback="pending"):
        raw = finding.get(key)
        if raw is None or raw == "":
            return fallback
        if isinstance(raw, bool):
            return "yes" if raw else "no"
        return _text(raw, 80)
    return [
        ("Report ready", value("report_ready", "no")),
        ("Review verdict", value("review_verdict")),
        ("Second opinion", value("second_opinion")),
        ("Submission draft", value("submission_draft", "none")),
        ("Approval required", value("approval_required", "yes")),
    ]


def finding_title(finding) -> str:
    finding = _mapping(finding)
    severity = _text(finding.get("severity") or "unrated", 24)
    title = _text(finding.get("title") or finding.get("finding_id") or "Untitled finding", 100)
    case_id = _text(finding.get("case_id") or "", 40)
    return f"[{severity}] {title}" + (f"  ·  {case_id}" if case_id else "")


def safe_field(value, limit: int = 500) -> str:
    return _text(value, limit)


# ---------------------------------------------------------------------------
# Go-live readiness helpers (pure, bounded, read-only)
# ---------------------------------------------------------------------------

GO_LIVE_SCOPE_LINES = (
    "Authorized target/scope means you have written permission from the program or "
    "owner for one exact program and its listed assets.",
    "The scope file must be fresh (verified within 24 hours), status active, "
    "cash-paying and policy-evidenced, with exact eligible HTTP assets: origin, "
    "paths and excluded paths.",
    "Source-only work instead needs pinned source assets; it cannot test live HTTP "
    "targets or use active-testing methods.",
    "Active online testing also needs an owner-approved grant under state/active-testing/ "
    "matching the program, platform, hosts, assets, methods and rate limits: either an "
    "unexpired grant (72 hours maximum) or persistent approval in BLANKET_APPROVAL.json "
    "(no expiry). If no grant exists, the Go live page creates BLANKET_APPROVAL.json in "
    "one step after your acknowledgement (GET/HEAD, 0.2 RPS); revoke it immediately by "
    "deleting the file or setting owner_approved: false / revoked: true / revoked_at.",
    "A working loopback scope proxy socket and sandbox are required. Missing, "
    "stale, ambiguous, paused, non-paying or out-of-scope authorization fails closed.",
    "Public report submission is never automatic: every report still needs "
    "independent review and explicit per-report owner approval.",
)

GO_LIVE_CHECK_LABELS = {
    "workspace": "Workspace",
    "state_directory": "State directory",
    "config": "Pipeline config",
    "autonomy_config": "Autonomy config",
    "marker_consistency": "Dispatch marker",
    "scope": "Authorized scope",
    "active_grant": "Active-testing grant",
    "active_grant_expiry": "Grant or approval status",
    "proxy_config": "Scope proxy config",
    "proxy_socket": "Loopback proxy socket",
    "proxy_permissions": "Proxy directory permissions",
    "sandbox": "Sandbox",
    "bwrap": "Bubblewrap sandbox",
    "operator_inbox": "Operator inbox",
    "livestream_redaction": "Redacted livestream",
    "authorization_acknowledgement": "Owner approval acknowledgement",
}

_GO_LIVE_CREDENTIAL = re.compile(
    r"(?i)(?<![A-Za-z0-9])"
    r"(api[ _-]?key|access[ _-]?token|refresh[ _-]?token|auth[ _-]?token|"
    r"private[ _-]?key|token|secret|password|passwd|authorization)"
    r"(\s*[:=]\s*)(?:(?:bearer|basic)\s+)?(?:\"[^\"]*\"|'[^']*'|[^\s,;]+)"
)
_GO_LIVE_TOKEN = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9]{12,}|"
    r"github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|"
    r"AIza[0-9A-Za-z_-]{20,})\b"
)
_GO_LIVE_BEARER = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/-]{8,}=*")


def _go_live_text(value, limit: int = 320) -> str:
    """Bound, flatten and redact common credential shapes for display."""
    text = _text(value, 4000)
    text = _GO_LIVE_CREDENTIAL.sub(r"\1\2<redacted>", text)
    text = _GO_LIVE_TOKEN.sub("<redacted>", text)
    text = _GO_LIVE_BEARER.sub("Bearer <redacted>", text)
    return _text(text, limit)


def go_live_scope_explainer(limit: int = 6) -> list[str]:
    """Return bounded plain-language lines explaining authorized target/scope."""
    try:
        limit = max(0, int(limit))
    except (TypeError, ValueError):
        limit = 6
    return [_go_live_text(line, 320) for line in GO_LIVE_SCOPE_LINES[:limit]]


def go_live_check_label(name, limit: int = 48) -> str:
    raw = _text(name, 80).strip()
    if not raw:
        return "Check"
    label = GO_LIVE_CHECK_LABELS.get(raw)
    if label:
        return _text(label, limit)
    human = re.sub(r"[_\-/]+", " ", raw).strip()
    if human and human[0].islower():
        human = human[0].upper() + human[1:]
    return _go_live_text(human or raw, limit)


def go_live_data(status) -> dict:
    status = _mapping(status)
    guide = status.get("go_live")
    return guide if isinstance(guide, dict) else {}


def go_live_checks(status, limit: int = 40) -> list[dict]:
    """Return sanitized readiness check rows for display."""
    guide = go_live_data(status)
    preflight = _mapping(guide.get("preflight"))
    raw_checks = _list(preflight.get("checks"))
    try:
        limit = max(0, int(limit))
    except (TypeError, ValueError):
        limit = 40
    rows: list[dict] = []
    for item in raw_checks:
        if not isinstance(item, dict):
            continue
        name = _go_live_text(item.get("name") or "check", 64)
        ok = bool(item.get("ok"))
        severity = _go_live_text(item.get("severity") or ("info" if ok else "blocker"), 24).lower()
        detail = _go_live_text(item.get("detail") or item.get("message") or "", 320)
        remediation = "" if ok else _go_live_text(item.get("remediation") or "", 400)
        rows.append(
            {
                "name": name,
                "label": go_live_check_label(name),
                "ok": ok,
                "severity": severity,
                "detail": detail,
                "remediation": remediation,
            }
        )
        if len(rows) >= limit:
            break
    return rows


def go_live_blockers(status, limit: int = 12) -> list[str]:
    guide = go_live_data(status)
    preflight = _mapping(guide.get("preflight"))
    summary = _mapping(guide.get("preflight_summary"))
    raw = _list(preflight.get("blockers")) or _list(summary.get("blockers"))
    try:
        limit = max(0, int(limit))
    except (TypeError, ValueError):
        limit = 12
    rows: list[str] = []
    seen: set[str] = set()
    for item in raw:
        text = _go_live_text(item, 320)
        if text and text not in seen:
            seen.add(text)
            rows.append(text)
        if len(rows) >= limit:
            break
    return rows


def go_live_warnings(status, limit: int = 12) -> list[str]:
    guide = go_live_data(status)
    preflight = _mapping(guide.get("preflight"))
    summary = _mapping(guide.get("preflight_summary"))
    raw = _list(preflight.get("warnings")) or _list(summary.get("warnings"))
    try:
        limit = max(0, int(limit))
    except (TypeError, ValueError):
        limit = 12
    rows: list[str] = []
    seen: set[str] = set()
    for item in raw:
        text = _go_live_text(item, 320)
        if text and text not in seen:
            seen.add(text)
            rows.append(text)
        if len(rows) >= limit:
            break
    return rows


def go_live_steps(status, limit: int = 14) -> list[str]:
    """Return ordered remediation/next-step strings without duplicates."""
    guide = go_live_data(status)
    raw_steps = guide.get("next_steps")
    rows: list[str] = []
    if isinstance(raw_steps, (list, tuple)):
        for item in raw_steps:
            if isinstance(item, dict):
                text = item.get("action") or item.get("step") or item.get("message")
            else:
                text = item
            value = _go_live_text(text, 400)
            if value and value not in rows:
                rows.append(value)
    if not rows:
        for item in _list(_mapping(guide.get("preflight")).get("next_steps")):
            if isinstance(item, dict):
                value = _go_live_text(item.get("action") or "", 400)
                if value and value not in rows:
                    rows.append(value)
    if not rows:
        for item in _list(guide.get("steps")):
            value = _go_live_text(item, 400)
            if value and value not in rows:
                rows.append(value)
    try:
        limit = max(0, int(limit))
    except (TypeError, ValueError):
        limit = 14
    return rows[:limit]


def go_live_paths(status, limit: int = 12) -> list[tuple[str, str]]:
    """Return labeled inspected paths for the readiness page."""
    guide = go_live_data(status)
    paths = _mapping(guide.get("paths"))
    rows: list[tuple[str, str]] = []

    def add(label: str, key: str, fallback: str = "") -> None:
        value = paths.get(key)
        if isinstance(value, str) and value:
            rows.append((label, _go_live_text(value, 300)))
        elif fallback:
            rows.append((label, _go_live_text(fallback, 300)))

    add("Workspace", "workspace")
    add("Scope file", "scope", "Not found — expected under cases/<case>/scope.json")
    candidates = _list(paths.get("scope_candidates"))
    if candidates and not paths.get("scope"):
        preview = ", ".join(_go_live_text(item, 180) for item in candidates[:3])
        if preview:
            rows.append(("Scope candidates", _go_live_text(preview, 300)))
    add(
        "Active-testing grant",
        "grant",
        "Not found — expected under state/active-testing/<platform>__<handle>.json",
    )
    add(
        "Blanket approval",
        "blanket_approval",
        "Not found — optional persistent approval at state/active-testing/BLANKET_APPROVAL.json",
    )
    add("Pipeline config (YAML)", "config_yaml")
    add("Pipeline config (JSON)", "config_json")
    add("State directory", "state_directory")
    add("Dispatch marker", "marker")
    add("Scope proxy socket", "proxy_socket", "Not found — start the per-case loopback proxy")
    proxy_sockets = _list(paths.get("proxy_socket_candidates"))
    if proxy_sockets and not paths.get("proxy_socket"):
        preview = ", ".join(_go_live_text(item, 180) for item in proxy_sockets[:3])
        if preview:
            rows.append(("Scope proxy candidates", _go_live_text(preview, 300)))
    add("Grant directory", "grant_directory")
    add("Audit log", "audit")
    try:
        limit = max(0, int(limit))
    except (TypeError, ValueError):
        limit = 12
    return rows[:limit]


def go_live_controls(status) -> dict:
    status = _mapping(status)
    controls = _mapping(status.get("controls"))
    dispatch_enabled = controls.get("dispatch_enabled")
    active_enabled = controls.get("allow_active_testing_default")
    cron_paused = controls.get("cron_paused")
    if dispatch_enabled is None:
        dispatch_enabled = str(controls.get("dispatch", "")).casefold() == "enabled"
    if active_enabled is None:
        active_enabled = str(controls.get("testing", "")).casefold() == "enabled"
    if cron_paused is None:
        cron_paused = str(controls.get("scheduled", "")).casefold() != "unpaused"
    return {
        "dispatch_enabled": dispatch_enabled is True,
        "active_testing_enabled": active_enabled is True,
        "cron_paused": cron_paused is not False,
        "continuous_scheduling": cron_paused is False,
    }


def go_live_overview(status) -> dict:
    """Summarize readiness, controls and opt-in safety state for the Go live page."""
    status = _mapping(status)
    guide = go_live_data(status)
    summary = _mapping(guide.get("preflight_summary"))
    blockers = go_live_blockers(status)
    warnings = go_live_warnings(status)
    checks = go_live_checks(status)
    controls = go_live_controls(status)
    available = bool(guide)
    ready = bool(guide.get("ready")) if available else False
    error = _go_live_text(guide.get("error") or status.get("go_live_error") or "", 240)
    if not available:
        error = error or "Live readiness checks have not reported yet. Refresh or reopen this page."
    blocker_count = _int(
        summary.get("blocker_count"),
        len(blockers),
        maximum=999,
    )
    warning_count = _int(
        summary.get("warning_count"),
        len(warnings),
        maximum=999,
    )
    if blocker_count < len(blockers):
        blocker_count = len(blockers)
    return {
        "available": available,
        "ready": ready,
        "status": "ready" if ready else "blocked",
        "status_label": "Ready" if ready else ("Blocked" if available else "Checking"),
        "headline": (
            "Ready for explicit live opt-in"
            if ready
            else "Blocked — resolve the checks below"
            if available
            else "Readiness checks unavailable"
        ),
        "active_testing_evaluated": bool(guide.get("active_testing")),
        "active_testing_requires_grant": bool(
            guide.get("active_testing_requires_grant")
            or guide.get("active_testing_requested")
            or guide.get("grant_required")
            or guide.get("requires_grant")
        ),
        "dispatch_enabled": controls["dispatch_enabled"],
        "active_testing_enabled": controls["active_testing_enabled"],
        "cron_paused": controls["cron_paused"],
        "continuous_scheduling": controls["continuous_scheduling"],
        "blocker_count": blocker_count,
        "warning_count": warning_count,
        "blockers": blockers,
        "warnings": warnings,
        "checks": checks,
        "steps": go_live_steps(status),
        "paths": go_live_paths(status),
        "owner_approval_reminder": _go_live_text(
            guide.get("owner_approval_reminder")
            or "Confirm written authorization and owner approval for every live target.",
            700,
        ),
        "acknowledgement_required": bool(guide.get("acknowledgement_required", True)),
        "persistent_approval_present": bool(
            guide.get("persistent_approval_present")
            or _mapping(guide.get("paths")).get("blanket_approval_present")
        ),
        "persistent_approval_valid": bool(guide.get("persistent_approval_valid")),
        "can_create_persistent_approval": bool(
            guide.get("can_create_persistent_approval")
        ),
        "one_click_setup_available": bool(guide.get("one_click_setup_available")),
        "read_only": guide.get("read_only") is not False,
        "network_io": bool(guide.get("network_io")) if available else False,
        "error": error,
    }


def go_live_result_summary(result) -> dict:
    """Sanitize an enable/disable payload into a short display summary."""
    result = _mapping(result)
    ok = result.get("ok") is True
    error = _go_live_text(result.get("error") or "", 400)
    dispatch = result.get("dispatch_enabled")
    active = result.get("allow_active_testing_default")
    cron_paused = result.get("cron_paused")
    if ok:
        if result.get("enabled") is True or dispatch is True:
            parts = ["Live hunting enabled"]
        elif result.get("changed") is False:
            parts = ["Live hunting already disabled"]
        else:
            parts = ["Live hunting disabled"]
        if dispatch is True:
            parts.append("dispatch on")
        elif dispatch is False:
            parts.append("dispatch off")
        if active is True:
            parts.append("active testing on")
        elif active is False:
            parts.append("active testing off")
        if result.get("persistent_approval_created") is True:
            parts.append("persistent approval created")
        if cron_paused is True:
            parts.append("schedules paused")
        elif cron_paused is False:
            parts.append("continuous scheduling unpaused")
        message = ", ".join(parts) + "."
    else:
        message = error or "Live hunting change failed."
    return {
        "ok": ok,
        "message": _go_live_text(message, 500),
        "error": error,
        "enabled": result.get("enabled") is True,
        "unpause_cron_requested": result.get("unpause_cron_requested") is True,
        "persistent_approval_created": result.get("persistent_approval_created") is True,
        "dispatch_enabled": dispatch if type(dispatch) is bool else None,
        "active_testing_enabled": active if type(active) is bool else None,
        "cron_paused": cron_paused if type(cron_paused) is bool else None,
    }


def go_live_signature(status) -> dict:
    """Stable go-live snapshot for change detection (excludes timestamps)."""
    overview = go_live_overview(status)
    return {
        "available": overview["available"],
        "ready": overview["ready"],
        "status": overview["status"],
        "active_testing_evaluated": overview["active_testing_evaluated"],
        "active_testing_requires_grant": overview["active_testing_requires_grant"],
        "can_create_persistent_approval": overview["can_create_persistent_approval"],
        "one_click_setup_available": overview["one_click_setup_available"],
        "persistent_approval_present": overview["persistent_approval_present"],
        "persistent_approval_valid": overview["persistent_approval_valid"],
        "dispatch_enabled": overview["dispatch_enabled"],
        "active_testing_enabled": overview["active_testing_enabled"],
        "cron_paused": overview["cron_paused"],
        "blockers": overview["blockers"],
        "warnings": overview["warnings"],
        "checks": [
            (
                row["name"],
                row["ok"],
                row["severity"],
                row["detail"],
                row["remediation"],
            )
            for row in overview["checks"]
        ],
        "steps": overview["steps"],
        "paths": overview["paths"],
        "error": overview["error"],
    }
