"""Pure presentation helpers for the desktop autonomy and findings views."""


def _mapping(value) -> dict:
    return value if isinstance(value, dict) else {}


def _text(value, limit: int = 160) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "yes" if value else "no"
    text = str(value).replace("\r", " ").replace("\n", " ").strip()
    return text if len(text) <= limit else text[: limit - 1] + "…"


def task_counts(status) -> dict:
    status = _mapping(status)
    raw = _mapping(status.get("tasks_by_status"))
    counts = {}
    for key in ("queued", "running", "done", "blocked"):
        try:
            counts[key] = int(raw.get(key, 0) or 0)
        except (TypeError, ValueError):
            counts[key] = 0
    return counts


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
            if status.get("fallback"):
                blockers.append("Live campaign status is unavailable; resolve setup diagnostics and refresh.")
            else:
                blockers.append("Resolve setup diagnostics in Setup before starting a campaign.")
        ready = False
    if ready and warnings:
        notes.append(f"{warnings} configuration warning(s) remain; review Setup diagnostics.")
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
        "error": _text(task.get("error") or task.get("error_message") or "", 120),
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
