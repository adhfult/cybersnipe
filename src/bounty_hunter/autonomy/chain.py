"""Deterministic chain validation and durable failure-note preservation (P1).

``validate_chains`` checks a :class:`HypothesisChecklist` (or its dict form) for
dangling ``chain_refs``, duplicate hypothesis ids, and reference cycles, while
reporting preserved chain groups (especially ``half_finding`` chains) together
with their confirmed/falsified states and readiness.

``record_failure_note`` keeps failed hypotheses durable instead of deleting
them: the source hypothesis is preserved/marked falsified and a deterministic
note (or ``half_finding``) hypothesis links back to it via ``chain_refs``.
Repeated calls update the same durable note (idempotent) and sanitize text.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Optional

from bounty_hunter.core.checklist import HypothesisChecklist
from bounty_hunter.core.models import Hypothesis, utc_now


class ChainError(ValueError):
    """Raised when chain state cannot be validated or updated safely."""


NOTE_SUFFIX = "-note"
_FAILED_STATUSES = ("falsified", "blocked", "won_t_pursue")
_NOTE_STATUSES = ("note", "half_finding")

_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_SPACE_RE = re.compile(r"\s+")


@dataclass
class ChainValidation:
    """Result of deterministic :func:`validate_chains`."""

    ok: bool
    issues: list[str] = field(default_factory=list)
    cycles: list[list[str]] = field(default_factory=list)
    dangling_refs: list[dict[str, str]] = field(default_factory=list)
    duplicate_ids: list[str] = field(default_factory=list)
    preserved_chains: list[dict[str, Any]] = field(default_factory=list)

    @property
    def ready_chains(self) -> list[dict[str, Any]]:
        return [chain for chain in self.preserved_chains if chain.get("ready")]

    @property
    def half_finding_chains(self) -> list[dict[str, Any]]:
        return [chain for chain in self.preserved_chains if chain.get("has_half_finding")]

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "issues": list(self.issues),
            "cycles": [list(cycle) for cycle in self.cycles],
            "dangling_refs": [dict(item) for item in self.dangling_refs],
            "duplicate_ids": list(self.duplicate_ids),
            "preserved_chains": [dict(chain) for chain in self.preserved_chains],
            "ready_chains": [dict(chain) for chain in self.ready_chains],
        }

    def __getitem__(self, key: str) -> Any:
        return self.to_dict()[key]

    def get(self, key: str, default: Any = None) -> Any:
        return self.to_dict().get(key, default)


def _sanitize_text(value: Any, *, max_len: int = 1000) -> str:
    """Remove control characters, collapse whitespace, and cap length."""
    text = str(value or "")
    text = _CONTROL_RE.sub("", text)
    text = _SPACE_RE.sub(" ", text).strip()
    if max_len > 0 and len(text) > max_len:
        text = text[: max_len - 3].rstrip() + "..."
    return text


def _sanitize_refs(refs: Any) -> list[str]:
    if refs is None:
        return []
    if isinstance(refs, str):
        raw_values = [refs]
    else:
        try:
            raw_values = list(refs)
        except TypeError:
            raw_values = [refs]
    cleaned: list[str] = []
    for ref in raw_values:
        text = _sanitize_text(ref, max_len=300)
        if text and text not in cleaned:
            cleaned.append(text)
    return cleaned


def _checklist_from_input(checklist: HypothesisChecklist | Mapping[str, Any]) -> HypothesisChecklist:
    if isinstance(checklist, HypothesisChecklist):
        return checklist
    if isinstance(checklist, Mapping):
        data = dict(checklist)
        hypotheses_raw = data.get("hypotheses")
        if hypotheses_raw is not None and not isinstance(hypotheses_raw, list):
            raise ChainError("checklist['hypotheses'] must be a list")
        if isinstance(hypotheses_raw, list):
            normalized: list[Any] = []
            for item in hypotheses_raw:
                if isinstance(item, Mapping):
                    item = dict(item)
                    for key in ("chain_refs", "evidence_refs"):
                        value = item.get(key)
                        if isinstance(value, str):
                            item[key] = [value]
                normalized.append(item)
            data["hypotheses"] = normalized
        try:
            return HypothesisChecklist.from_dict(data)
        except (KeyError, TypeError, ValueError) as exc:
            raise ChainError(f"invalid checklist mapping: {exc}") from exc
    raise ChainError("checklist must be a HypothesisChecklist or mapping")


def _raw_hypotheses(checklist: HypothesisChecklist) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for hyp in checklist.hypotheses:
        if isinstance(hyp, Hypothesis):
            hyp_id = str(hyp.id or "").strip()
            status = str(hyp.status or "untested").strip()
            chain_refs = _sanitize_refs(hyp.chain_refs)
            statement = str(hyp.statement or "")
        elif isinstance(hyp, Mapping):
            hyp_id = str(hyp.get("id") or "").strip()
            status = str(hyp.get("status") or "untested").strip()
            chain_refs = _sanitize_refs(hyp.get("chain_refs"))
            statement = str(hyp.get("statement") or "")
        else:
            raise ChainError(f"unsupported hypothesis entry: {type(hyp).__name__}")
        if not hyp_id:
            raise ChainError("every hypothesis requires a non-empty id")
        records.append(
            {
                "id": hyp_id,
                "status": status,
                "chain_refs": chain_refs,
                "statement": statement,
            }
        )
    return records


def _find_cycles(graph: dict[str, list[str]]) -> list[list[str]]:
    cycles: list[list[str]] = []
    seen_keys: set[tuple[str, ...]] = set()
    visited: set[str] = set()
    stack: list[str] = []
    on_stack: set[str] = set()

    def canonical(nodes: list[str]) -> tuple[str, ...]:
        if not nodes:
            return ()
        minimal = min(range(len(nodes)), key=lambda idx: nodes[idx])
        rotated = nodes[minimal:] + nodes[:minimal]
        return tuple(rotated)

    def dfs(node: str) -> None:
        visited.add(node)
        on_stack.add(node)
        stack.append(node)
        for nxt in sorted(graph.get(node, [])):
            if nxt not in graph:
                continue
            if nxt in on_stack:
                idx = stack.index(nxt)
                cycle_nodes = stack[idx:]
                key = canonical(cycle_nodes)
                if key not in seen_keys:
                    seen_keys.add(key)
                    cycles.append(list(cycle_nodes) + [nxt])
            elif nxt not in visited:
                dfs(nxt)
        stack.pop()
        on_stack.remove(node)

    for node in sorted(graph):
        if node not in visited:
            dfs(node)
    cycles.sort(key=lambda cyc: (len(cyc), cyc))
    return cycles


def validate_chains(
    checklist: HypothesisChecklist | Mapping[str, Any],
) -> ChainValidation:
    """Validate chain references and return preserved chain readiness.

    Structural problems (dangling refs, cycles, duplicate ids) are reported in
    ``issues`` and make ``ok`` false.  Chain groups report states and whether a
    half_finding chain is ready (confirmed present, no falsified/blocked member)
    or blocked (contains falsified state).
    """
    chk = _checklist_from_input(checklist)
    records = _raw_hypotheses(chk)
    issues: list[str] = []
    dangling_refs: list[dict[str, str]] = []
    duplicate_ids: list[str] = []

    by_id: dict[str, dict[str, Any]] = {}
    for record in records:
        hyp_id = record["id"]
        if hyp_id in by_id:
            if hyp_id not in duplicate_ids:
                duplicate_ids.append(hyp_id)
                issues.append(f"duplicate_hypothesis_id: {hyp_id}")
            continue
        by_id[hyp_id] = record

    graph: dict[str, list[str]] = {}
    for hyp_id, record in sorted(by_id.items()):
        edges: list[str] = []
        for ref in record["chain_refs"]:
            if ref not in by_id:
                dangling_refs.append({"from": hyp_id, "to": ref})
                issues.append(f"dangling_chain_ref: {hyp_id} references missing {ref}")
                continue
            if ref not in edges:
                edges.append(ref)
        graph[hyp_id] = edges

    cycles = _find_cycles(graph)
    for cycle in cycles:
        issues.append(f"cycle: {' -> '.join(cycle)}")

    # Undirected adjacency for chain groups (preserved components).
    adjacency: dict[str, set[str]] = {hyp_id: set() for hyp_id in by_id}
    for hyp_id, edges in graph.items():
        for ref in edges:
            adjacency[hyp_id].add(ref)
            adjacency[ref].add(hyp_id)

    involved: set[str] = set()
    for hyp_id, record in by_id.items():
        if record["status"] == "half_finding":
            involved.add(hyp_id)
        if graph.get(hyp_id):
            involved.add(hyp_id)
            involved.update(graph[hyp_id])
    # Any hypothesis referenced by another is involved too (already covered),
    # and falsified/blocked hypotheses with chain refs are preserved.

    component_cycle_nodes: set[str] = set()
    for cycle in cycles:
        component_cycle_nodes.update(cycle)
    dangling_from = {item["from"] for item in dangling_refs}

    visited_comp: set[str] = set()
    groups: list[list[str]] = []
    for start in sorted(involved):
        if start in visited_comp:
            continue
        stack = [start]
        comp: list[str] = []
        while stack:
            node = stack.pop()
            if node in visited_comp:
                continue
            visited_comp.add(node)
            comp.append(node)
            for nxt in sorted(adjacency.get(node, set())):
                if nxt not in visited_comp:
                    stack.append(nxt)
        groups.append(sorted(comp))
    groups.sort(key=lambda comp: comp[0] if comp else "")

    preserved_chains: list[dict[str, Any]] = []
    for index, members in enumerate(groups, start=1):
        states = {hid: by_id[hid]["status"] for hid in members}
        statuses = sorted(set(states.values()))
        has_confirmed = "confirmed" in statuses
        has_falsified = any(status in ("falsified",) for status in states.values())
        has_blocked = any(status in ("blocked", "won_t_pursue") for status in states.values())
        has_half_finding = "half_finding" in statuses
        unresolved = [
            hid for hid in members if by_id[hid]["status"] in ("untested", "testing")
        ]

        member_set = set(members)
        invalid = bool(
            any(hid in dangling_from for hid in members)
            or any(cycle and cycle[0] in member_set for cycle in cycles)
            or any(hid in component_cycle_nodes for hid in members)
        )
        if invalid:
            readiness = "invalid"
            ready = False
            preserved = True
        elif has_falsified or has_blocked:
            readiness = "blocked"
            ready = False
            preserved = True
        elif has_confirmed and not unresolved:
            readiness = "ready"
            ready = True
            preserved = True
        elif has_confirmed:
            readiness = "partial"
            ready = False
            preserved = True
        elif has_half_finding:
            readiness = "partial"
            ready = False
            preserved = True
        else:
            readiness = "preserved"
            ready = False
            preserved = True

        preserved_chains.append(
            {
                "chain_id": f"chain-{index}",
                "members": list(members),
                "states": states,
                "statuses": statuses,
                "has_confirmed": has_confirmed,
                "has_falsified": has_falsified,
                "has_blocked": has_blocked,
                "has_half_finding": has_half_finding,
                "unresolved": unresolved,
                "preserved": preserved,
                "ready": ready,
                "readiness": readiness,
            }
        )

    return ChainValidation(
        ok=not issues,
        issues=issues,
        cycles=cycles,
        dangling_refs=dangling_refs,
        duplicate_ids=duplicate_ids,
        preserved_chains=preserved_chains,
    )


def _note_id_for(checklist: HypothesisChecklist, source_id: str) -> str:
    base = f"{source_id}{NOTE_SUFFIX}"
    candidate = base
    suffix = 2
    while True:
        existing = checklist.get_hypothesis(candidate)
        if existing is None:
            return candidate
        if existing.id != source_id and (
            source_id in existing.chain_refs or existing.status in _NOTE_STATUSES
        ):
            return candidate
        candidate = f"{base}-{suffix}"
        suffix += 1


def record_failure_note(
    case_dir: Path | str,
    hypothesis_id: str,
    reason: str,
    *,
    evidence_refs: Any = (),
    next_step: str = "",
    status: str = "note",
) -> Hypothesis:
    """Record a durable failure note chained to ``hypothesis_id``.

    The source hypothesis is never deleted: its status becomes ``falsified``
    (unless already ``confirmed`` or ``blocked``), and its evidence/next_step
    are updated.  A deterministic note hypothesis (``<id>-note``) is created or
    updated with ``chain_refs`` pointing back to the source.  Repeated calls
    are idempotent and all text is sanitized.
    """
    if status not in _NOTE_STATUSES:
        raise ChainError(f"status must be one of {_NOTE_STATUSES}, got {status!r}")
    source_id = _sanitize_text(hypothesis_id, max_len=200)
    if not source_id:
        raise ChainError("hypothesis_id must be non-empty")
    reason_text = _sanitize_text(reason, max_len=1000)
    if not reason_text:
        raise ChainError("reason must be non-empty")
    next_text = _sanitize_text(next_step, max_len=1000)
    refs = _sanitize_refs(evidence_refs)

    root = Path(case_dir)
    checklist = HypothesisChecklist.from_case_dir(root)
    source = checklist.get_hypothesis(source_id)
    if source is None:
        raise ChainError(f"unknown hypothesis {source_id!r}")

    if source.status not in ("confirmed", "blocked"):
        source.status = "falsified"
    for ref in refs:
        if ref not in source.evidence_refs:
            source.evidence_refs.append(ref)
    if next_text:
        source.next_step = next_text
    elif not source.next_step:
        source.next_step = reason_text
    source.updated_at = utc_now()

    note_id = _note_id_for(checklist, source_id)
    note = checklist.get_hypothesis(note_id)
    if note is None:
        note = Hypothesis(
            id=note_id,
            statement=reason_text,
            approach="failure_note",
            status=status,
            next_step=next_text,
        )
    else:
        note.statement = reason_text
        note.approach = note.approach or "failure_note"
        note.status = status
        if next_text:
            note.next_step = next_text

    if source_id not in note.chain_refs:
        note.chain_refs.append(source_id)
    for ref in refs + list(source.evidence_refs):
        if ref not in note.evidence_refs:
            note.evidence_refs.append(ref)
    note.updated_at = utc_now()

    checklist.add_hypothesis(note)
    checklist.save(root)
    return note


def failed_hypotheses_to_notes(
    checklist: HypothesisChecklist | Mapping[str, Any],
    *,
    status: str = "note",
) -> list[Hypothesis]:
    """Return durable note hypotheses representing failed/blocked hypotheses.

    Source hypotheses are preserved; existing notes linked via ``chain_refs``
    are reused.  The input checklist is not mutated.
    """
    if status not in _NOTE_STATUSES:
        raise ChainError(f"status must be one of {_NOTE_STATUSES}, got {status!r}")
    chk = _checklist_from_input(checklist)
    existing_notes: dict[str, Hypothesis] = {}
    for hyp in chk.hypotheses:
        if not isinstance(hyp, Hypothesis):
            continue
        if hyp.status in _NOTE_STATUSES:
            for ref in hyp.chain_refs:
                if ref != hyp.id and ref not in existing_notes:
                    existing_notes[ref] = hyp
    notes: list[Hypothesis] = []
    used_ids = {hyp.id for hyp in chk.hypotheses if isinstance(hyp, Hypothesis)}
    for hyp in sorted(chk.hypotheses, key=lambda item: item.id):
        if hyp.status not in _FAILED_STATUSES:
            continue
        note = existing_notes.get(hyp.id)
        if note is not None:
            notes.append(note)
            continue
        candidate = f"{hyp.id}{NOTE_SUFFIX}"
        suffix = 2
        while candidate in used_ids:
            candidate = f"{hyp.id}{NOTE_SUFFIX}-{suffix}"
            suffix += 1
        used_ids.add(candidate)
        detail = hyp.next_step.strip() or hyp.statement.strip() or f"Failed hypothesis {hyp.id}"
        note = Hypothesis(
            id=candidate,
            statement=_sanitize_text(detail),
            approach="failure_note",
            status=status,
            evidence_refs=_sanitize_refs(hyp.evidence_refs),
            chain_refs=[hyp.id],
        )
        notes.append(note)
    return notes


__all__ = [
    "ChainError",
    "ChainValidation",
    "failed_hypotheses_to_notes",
    "record_failure_note",
    "validate_chains",
]
