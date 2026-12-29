"""Pure approval rules. Storage serializes and records the transition separately."""

from datetime import datetime, timedelta, timezone

from bounty_hunter.core.models import ApprovalRecord

CEILING = timedelta(hours=24)


def permits_consumption(
    record: ApprovalRecord, *, case_id: str, finding_id: str, scope_hash: str,
    revoked: bool, now: datetime, max_age: timedelta = CEILING,
) -> bool:
    """Require a fresh, specific, affirmative owner decision, valid only once."""
    if now.utcoffset() is None or record.approved_at.utcoffset() is None:
        return False
    if not all(isinstance(x, str) and x.strip() for x in (record.approval_id, case_id, finding_id, scope_hash)):
        return False
    age = now.astimezone(timezone.utc) - record.approved_at.astimezone(timezone.utc)
    return (
        record.approved is True and record.consumed is False and revoked is False
        and record.approver == "owner" and record.action == "submit-public-report"
        and (record.case_id, record.finding_id, record.scope_hash) == (case_id, finding_id, scope_hash)
        and max_age > timedelta(0) and timedelta(0) <= age <= min(max_age, CEILING)
    )
