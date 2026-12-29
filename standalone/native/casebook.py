"""Local case management and comparison of operator-supplied control observations."""

from dataclasses import asdict
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from uuid import uuid4

from bounty_hunter.core.checklist import HypothesisChecklist
from bounty_hunter.core.models import (CaseRecord, FindingRecord, Hypothesis, ProgramDetail,
                                      ProgramSummary, ReviewRecord, utc_now)
from bounty_hunter.core.store import Store


FIELDS = ("title", "scope", "expected", "observed", "impact")
SAMPLES = (
    dict(title="Retention review", scope="Sample · export records",
         expected="retention_days = 30\nowner = assigned\nreview = current",
         observed="retention_days = 45\nowner = assigned\nreview = current",
         impact="Sample records remain in storage for 15 extra days."),
    dict(title="Backup verification", scope="Sample · monthly recovery drill",
         expected="backup = complete\nrestore = verified",
         observed="backup = complete", impact="Recovery readiness is unknown."),
    dict(title="Access review", scope="Sample · quarterly sign-off",
         expected="owner = assigned\nreview = signed",
         observed="review = signed\nowner = assigned", impact="No change observed."),
)


def clean(text, limit):
    if (not isinstance(text, str) or len(text) > limit or
            any(not c.isprintable() and c != "\n" for c in text)):
        raise ValueError(f"Use plain text up to {limit} characters.")
    return text.strip()


def controls(text):
    items = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        key, _, value = line.partition("=")
        key = key.strip().casefold()
        if not re.fullmatch(r"[a-z][a-z0-9_ .-]{0,47}", key) or not 1 <= len(value.strip()) <= 150:
            raise ValueError("Use one name = value per line. Start each name with a letter.")
        if key in items:
            raise ValueError("Each control name must be unique within a column.")
        items[key] = value.strip()
    if len(items) > 50:
        raise ValueError("Use up to 50 controls in each column.")
    return items


def validate(data):
    if not isinstance(data, dict) or set(data) != set(FIELDS):
        raise ValueError("Unexpected case fields.")
    fields = {k: clean(data[k], 100 if k in ("title", "scope") else 4096) for k in FIELDS}
    for k in ("title", "scope"):
        if not fields[k] or "\n" in fields[k]:
            raise ValueError("Provide a title and scope, each on one line.")
    if not controls(fields["expected"]):
        raise ValueError("Add at least one expected control.")
    controls(fields["observed"])
    return fields


def compare(case_id, data):
    expected, actual = controls(data["expected"]), controls(data["observed"])
    checklist = HypothesisChecklist(case_id=case_id)
    missing, changed = [], []
    for index, (key, target) in enumerate(expected.items(), 1):
        hypothesis = Hypothesis(id=f"H{index}", statement=f"{key} = {target}", target_asset=data["scope"])
        checklist.add_hypothesis(hypothesis)
        if key not in actual:
            missing.append(key)
            status, evidence = "blocked", []
        else:
            status = "confirmed" if actual[key] == target else "falsified"
            evidence = [f"{key} = {actual[key]}"]
            if status == "falsified":
                changed.append(key)
        checklist.settle_hypothesis(hypothesis.id, status=status, evidence_refs=evidence)
    for key in sorted(actual.keys() - expected.keys()):
        checklist.environment_facts.append(f"Outside baseline: {key}")
    if missing:
        state = "Needs evidence"
    elif not changed:
        state = "Matched"
    elif not data["impact"]:
        state = "Needs impact"
    else:
        state = "In review"
    return state, checklist, changed


def private_write(path, text):
    with open(path, "x", encoding="utf-8", opener=lambda name, flags: os.open(name, flags, 0o600)) as out:
        out.write(text)


def _unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate JSON field.")
    return result


def read_case(path):
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError("Choose a regular case file.")
    with path.open("rb") as source:
        raw = source.read(128 * 1024 + 1)
    if len(raw) > 128 * 1024:
        raise ValueError("Case file is too large.")
    try:
        item = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    except (ValueError, RecursionError):
        raise ValueError("Invalid case JSON.") from None
    if (not isinstance(item, dict) or set(item) != {"format", "case", "notes"}
            or item["format"] != "cybersnipe-local-1"):
        raise ValueError("Choose a CyberSnipe case file.")
    return validate(item["case"]), clean(item["notes"], 1000)


class Casebook:
    def __init__(self, root: Path):
        self.root = root
        self.db = Store(root / "cases.db")
        program = ProgramSummary("local", "review", "Offline evidence", "", "", submission_state="closed")
        self.db.upsert_program(ProgramDetail(summary=program))
        self.program = program.program_key
        self.ids = []

    def save(self, fields, *, case_id=None, notes=None):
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
        case.metadata = {"fields": fields, "notes": clean(notes, 1000)}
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
        # A file from someone else can supply text only. Never import a decision or executable instructions.
        return json.dumps({"format": "cybersnipe-local-1", "case": data["fields"], "notes": data["notes"]},
                          ensure_ascii=False, indent=2)

    def evidence(self, case_id):
        checks = HypothesisChecklist.from_dict(self.db.load_checklist(case_id))
        labels = {"confirmed": "Matched", "falsified": "Different", "blocked": "Missing"}
        rows = []
        for item in checks.hypotheses:
            line = f"{labels[item.status]}   ·   {item.statement}"
            if item.status == "falsified":
                line += "   /   observed " + item.evidence_refs[0].partition(" = ")[2]
            rows.append(line)
        return rows + checks.environment_facts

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
