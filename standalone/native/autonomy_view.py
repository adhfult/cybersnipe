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
