"""Local case management and comparison of operator-supplied control observations."""

from dataclasses import asdict
import hashlib
from pathlib import Path
from uuid import uuid4

from bounty_hunter.core.checklist import HypothesisChecklist
from bounty_hunter.core.models import (CaseRecord, FindingRecord, Hypothesis, ProgramDetail,
                                      ProgramSummary, ReviewRecord, utc_now)
from bounty_hunter.core.store import Store
from bounty_hunter.case_projects import record, tags
from bounty_hunter.local_cases import assess, clean, snapshot, validate


def compare(case_id, data):
    state, rows = assess(data)
    checklist = HypothesisChecklist(case_id=case_id)
    changed = []
    statuses = {"Matched": "confirmed", "Missing": "blocked", "Different": "falsified"}
    for index, row in enumerate(rows, 1):
        key, status = row["name"], row["status"]
        if status == "Extra":
            checklist.environment_facts.append(f"Outside baseline: {key} = {row['observed']}")
            continue
        if status == "Different":
            changed.append(key)
        hypothesis = Hypothesis(id=f"H{index}", statement=f"{key} = {row['expected']}", target_asset=data["scope"])
        checklist.add_hypothesis(hypothesis)
        evidence = [] if status == "Missing" else [f"{key} = {row['observed']}"]
        checklist.settle_hypothesis(hypothesis.id, status=statuses[status], evidence_refs=evidence)
    return state, checklist, changed


class Casebook:
    def __init__(self, root: Path):
        self.root = root
        self.db = Store(root / "cases.db")
        program = ProgramSummary("local", "review", "Offline evidence", "", "", submission_state="closed")
        self.db.upsert_program(ProgramDetail(summary=program))
        self.program = program.program_key
        self.ids = []

    def entry(self, key):
        data = self.db.get_case(key).metadata
        return {k: data[k] for k in ("fields", "notes", "tags", "history")}

    def import_entries(self, entries):
        start = len(self.ids)
        try:
            with self.db.write_txn():
                for entry in entries:
                    self.save(entry["fields"], notes=entry["notes"], labels=entry["tags"],
                              history=entry["history"])
        except Exception:
            del self.ids[start:]
            raise
        return self.ids[start]

    def save(self, fields, *, case_id=None, notes=None, labels=None, history=None):
        fields = validate(fields)
        scope_hash = hashlib.sha256(fields["scope"].encode()).hexdigest()
        if case_id is None:
            case = CaseRecord("synthetic-" + uuid4().hex, self.program, str(self.root), scope_hash, synthetic=True)
        else:
            case = self.db.get_case(case_id)
            if case is None:
                raise ValueError("Case unavailable.")
            case.scope_hash = scope_hash
        if notes is None:
            notes = case.metadata.get("notes", "")
        case.metadata = dict(fields=fields, notes=clean(notes, 1000),
                             tags=tags(labels) if labels is not None else case.metadata.get("tags", []),
                             history=case.metadata.get("history", []) if history is None else history)
        case.status = "Ready"
        case.updated_at = utc_now()
        with self.db.write_txn():
            self.db.upsert_case(case)
            self.db.save_checklist(case.case_id, HypothesisChecklist(case_id=case.case_id).to_dict())
        if case_id is None:
            self.ids.append(case.case_id)
        return case.case_id

    def run_pending(self):
        return [self.run(key) for key in self.ids if self.db.get_case(key).status == "Ready"]

    def run(self, case_id):
        case = self.db.get_case(case_id)
        if case.status != "Ready":
            raise ValueError("Edit the inputs before running another comparison.")
        data = case.metadata["fields"]
        state, checklist, changed = compare(case_id, data)
        if changed:
            finding = FindingRecord("local-1", case_id, data["title"], data["scope"], data["scope"],
                                    "unrated", "Controls differ: " + ", ".join(changed), data["impact"],
                                    evidence=[ref for h in checklist.hypotheses if h.status == "falsified"
                                              for ref in h.evidence_refs])
            case.metadata["finding"] = asdict(finding) | {"created_at": finding.created_at.isoformat()}
        record(case.metadata)
        case.status = state
        case.updated_at = utc_now()
        with self.db.write_txn():
            self.db.upsert_case(case)
            self.db.save_checklist(case_id, checklist.to_dict())
        return state

    def review(self, case_id, accept, notes):
        case = self.db.get_case(case_id)
        notes = clean(notes, 1000)
        if case.status != "In review" or not notes or type(accept) is not bool:
            raise ValueError("Run a complete comparison and add a review note.")
        record = ReviewRecord(case_id=case_id, finding_id=case.metadata["finding"]["finding_id"],
                              reviewer="local tester", reviewer_family="manual", verdict="pass" if accept else "fail",
                              independent=False, independent_reproduction=False, scope_confirmed=False,
                              duplicate_check_confirmed=False, evidence_confirmed=accept, notes=notes)
        case.metadata["review"] = asdict(record) | {"reviewed_at": record.reviewed_at.isoformat()}
        case.metadata["notes"] = notes
        case.status = "Draft ready" if accept else "Changes requested"
        case.updated_at = utc_now()
        self.db.upsert_case(case)

    def snapshot(self, case_id):
        data = self.db.get_case(case_id).metadata
        return snapshot(data["fields"], data["notes"])

    def evidence(self, case_id):
        case = self.db.get_case(case_id)
        if case.status == "Ready":
            return []
        return [line for _, line in self.describe(case.metadata["fields"])]

    @staticmethod
    def describe(fields):
        _, rows = assess(fields)
        descriptions = {
            "Matched": "Both values for “{name}” are “{expected}”.",
            "Different": "You expected “{expected}” for “{name}” and recorded “{observed}”.",
            "Missing": "You expected “{expected}” for “{name}”. No value was recorded.",
            "Extra": "You recorded “{observed}” for “{name}” without an expected value.",
        }
        return [(row["status"], descriptions[row["status"]].format(**row)) for row in rows]

    def report(self, case_id):
        case = self.db.get_case(case_id)
        info = case.metadata
        if case.status != "Draft ready" or info.get("review", {}).get("verdict") != "pass":
            raise ValueError("A local review is required for this draft.")
        finding, review = info["finding"], info["review"]
        return "\n".join(["CyberSnipe  |  Offline draft", finding["title"], "", "Scope", finding["scope_entry"],
                          "", "Observation", finding["summary"], *self.evidence(case_id),
                          "", "Reported impact", finding["confirmed_impact"], "", "Local review",
                          review["reviewed_at"], review["notes"], "",
                          "User-supplied evidence. No independent verification or submission approval."])
