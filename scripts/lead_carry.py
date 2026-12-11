"""Carry untested leads from one research run into the next.

A research run that ends with honest zeros is not a dead end: its ledger names the hypotheses it
could not test and why. Without a feedback loop every run starts cold, re-derives the same
hypotheses, and makes no progress. This module reads a case's ledger, extracts the untested
leads, and renders them as the starting point for the next research card.

The ledger format is the one the preflight skill mandates:

    | hypothesis | approach | outcome | evidence |
    |---|---|---|---|
    | A1: <statement> | <approach> | **untested** — <why> | <files> |

    ## Best untested leads
    1. **A1** — <what to do next>

Both are parsed. A run that produced a finding yields no leads (the work is done), and a ledger
that cannot be parsed yields no leads rather than guessed ones.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

LEDGER_NAMES = ("ledger.md", "LEDGER.md")

# A hypothesis row. Real ledgers write the ID in several shapes, and all of them are legitimate:
#
#   | A1: statement | approach | outcome | evidence |      <- the documented form
#   | **B2** pre-informer-sync window | **FALSE** | ... |  <- bolded ID, no colon
#   | R1 | requestheader X-Remote-Uid | ... |             <- bare ID cell
#
# Matching only the first shape made every real ledger parse to zero hypotheses, so the
# continuation loop silently never carried anything: each run started cold and re-derived the
# previous run's work. Accept all three, and require only that the row starts with an ID.
_ROW = re.compile(r"^\|\s*(?:\*\*)?(?P<id>[A-Z]\d+)(?:\*\*)?"
                  r"(?:\s*:\s*|\s+|\s*\|\s*)(?P<rest>.+)$")
# A heading verdict: "## 2. H1 — statement — **FALSIFIED**" or "## H1: statement — Rejected".
_HEADING_HYP = re.compile(r"^(?:\d+\.\s*)?(?P<id>[A-Z]\d+)\s*[:—-]?\s*(?P<statement>.*?)"
                          r"\s*[—-]+\s*(?P<outcome>\*\*)?(?P<verdict>[^—]+?)(?:\*\*)?\s*$")
# A numbered lead under "Best untested leads": 1. **A1** — text
_LEAD = re.compile(r"^\s*\d+\.\s*\*\*(?P<id>[A-Z]\d+)\*\*\s*[—-]+\s*(?P<text>.+)$")


def _clean(text: str) -> str:
    """Strip markdown emphasis and collapse whitespace."""
    return re.sub(r"\s+", " ", text.replace("**", "").replace("`", "")).strip()


# Words that begin a verdict cell. Used to locate the verdict column instead of assuming a
# position, because ledgers legitimately put it last (per-lead tables) or third (hypothesis tables).
_VERDICT_START = ("rejected", "confirmed", "finding", "not a vulnerability", "falsified", "false",
                  "no finding", "closed", "not a bug", "not exploitable", "unreproducible",
                  "untested", "open", "inconclusive", "partial", "blocked", "pending",
                  # Real ledgers also write verdicts as prose: "Real defect ... but NOT
                  # submittable", "Real, not security". Without these the lead is carried
                  # forever and the next run re-does settled work.
                  "real", "not submittable", "not security", "not payable", "informational",
                  "by design", "intended", "wontfix", "won't fix", "duplicate")


def _verdict_index(cells: list[str]) -> int | None:
    """Index (within ``cells``) of the cell that reads as a hypothesis verdict, if any.

    The LAST matching cell wins: a per-lead table has a "Mechanism" column reading ``**FALSE**``
    before the final "Verdict" column, and the verdict is the one that summarises the row.
    """
    found = None
    for i, cell in enumerate(cells):
        low = cell.lower().lstrip("* ")
        if low.startswith(_VERDICT_START):
            found = i
    return found


def find_ledger(case_dir: Path) -> Path | None:
    case_dir = Path(case_dir)
    for name in LEDGER_NAMES:
        candidate = case_dir / name
        if candidate.is_file():
            return candidate
    return None


def parse_ledger(path: Path) -> dict[str, Any]:
    """Parse a ledger into ``{hypotheses: [...], leads: [...], environment: [...]}``.

    Never raises on malformed content: an unparseable ledger simply yields empty lists, because
    inventing leads from garbage is worse than starting cold.
    """
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {"hypotheses": [], "leads": [], "environment": []}

    hypotheses = []
    # Heading verdicts: "## 2. H1 — ONCE Campfire authorization — **FALSIFIED**". Real ledgers use
    # this shape as often as tables, and a ledger that parses to zero hypotheses looks unsettled,
    # so the same program gets re-audited.
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped.startswith('## '):
            continue
        heading = stripped[3:]
        match = _HEADING_HYP.match(heading)
        if not match:
            continue
        # A section title like "## 3. Hypothesis (required format)" is not a verdict. Require the
        # trailing segment to actually read as one, or the parser invents open leads.
        verdict = _clean(match.group('verdict')).lower().lstrip('* ')
        if not verdict.startswith(_VERDICT_START):
            continue
        hypotheses.append({
            'id': match.group('id'),
            'statement': _clean(match.group('statement')),
            'approach': '',
            'outcome': _clean(match.group('verdict')),
            'evidence': '',
        })

    for line in text.splitlines():
        match = _ROW.match(line.strip())
        if not match:
            continue
        # The row's remaining cells vary in count and meaning between ledgers. Split them and
        # map positionally with safe fallbacks rather than requiring one exact column layout.
        cells = [c for c in match.group("rest").split("|")]
        cells = [_clean(c) for c in cells]
        while cells and not cells[-1]:
            cells.pop()
        if not cells:
            continue
        statement = cells[0]
        # The verdict's column varies: a per-lead table ends with "| ... | **Falsified** |", while
        # the documented four-column form puts it third ("| approach | **untested** | evidence |").
        # Position cannot distinguish them, so find the cell that actually reads as a verdict.
        outcome_idx = _verdict_index(cells[1:])
        if outcome_idx is None:
            outcome_idx = len(cells) - 1 if len(cells) > 1 else 0
        else:
            outcome_idx += 1
        outcome = cells[outcome_idx] if cells else ""
        rest_cells = [c for i, c in enumerate(cells) if i not in (0, outcome_idx)]
        approach = rest_cells[0] if rest_cells else ""
        evidence = rest_cells[1] if len(rest_cells) > 1 else ""
        hypotheses.append({
            "id": match.group("id"),
            "statement": statement,
            "approach": approach,
            "outcome": outcome,
            "evidence": evidence,
        })

    leads = []
    in_leads = False
    environment = []
    in_env = False
    last_lead = None
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("## "):
            heading = stripped[3:].lower()
            in_leads = "untested lead" in heading
            in_env = "environment" in heading
            last_lead = None
            continue
        if in_leads:
            match = _LEAD.match(line)
            if match:
                last_lead = {"id": match.group("id"), "text": _clean(match.group("text"))}
                leads.append(last_lead)
            elif last_lead is not None and stripped and not stripped[0].isdigit():
                # A wrapped continuation line belongs to the lead above it.
                last_lead["text"] = (last_lead["text"] + " " + _clean(stripped)).strip()
        elif in_env and stripped.startswith("- "):
            environment.append(_clean(stripped[2:]))

    return {"hypotheses": hypotheses, "leads": leads, "environment": environment}


def untested(parsed: dict[str, Any]) -> list[dict[str, Any]]:
    """Hypotheses whose outcome is not a rejection or a finished finding.

    The test is on the outcome's *verdict word*, not on any word in the sentence. A row reading
    "untested — code path confirmed, exploitability depends on X" is still open: the trace was
    confirmed, the vulnerability was not. Rejecting it on the substring "confirmed" would drop
    exactly the leads most worth carrying forward.
    """
    out = []
    for item in parsed.get("hypotheses", []):
        outcome = item["outcome"].lower().lstrip("* ")
        # Every word a ledger uses to mean "this hypothesis is settled". Missing one here is not
        # harmless: a settled lead gets carried forward and the next run re-does finished work.
        if outcome.startswith(("rejected", "confirmed", "finding", "not a vulnerability",
                               "falsified", "false", "no finding", "closed", "not a bug",
                               "not exploitable", "unreproducible", "real", "not submittable",
                               "not security", "not payable", "informational", "by design",
                               "intended", "wontfix", "won't fix", "duplicate")):
            continue
        out.append(item)
    return out


def render_continuation(case_dir: Path) -> str:
    """Markdown to prepend to the next research card, or '' when there is nothing to carry.

    Only genuinely open work is carried: a rejected hypothesis is not repeated, and a ledger with
    no untested rows produces nothing.
    """
    ledger = find_ledger(case_dir)
    if ledger is None:
        return ""
    parsed = parse_ledger(ledger)
    open_items = untested(parsed)
    if not open_items:
        return ""
    by_id = {item["id"]: item for item in open_items}
    lines = [
        "## CONTINUATION — open leads from the previous run",
        "",
        "Do NOT restart from a blank slate. These hypotheses were traced but not settled. Start "
        "with the first one, unless the code has changed in a way that settles it.",
        "",
    ]
    # Prefer the ledger's own ordering of "best untested leads"; fall back to table order.
    ordered = []
    for lead in parsed.get("leads", []):
        if lead["id"] in by_id and lead["id"] not in [o["id"] for o in ordered]:
            ordered.append({"id": lead["id"], "next": lead["text"], **by_id[lead["id"]]})
    for item in open_items:
        if item["id"] not in [o["id"] for o in ordered]:
            ordered.append({"id": item["id"], "next": "", **item})
    for item in ordered:
        lines.append(f"### {item['id']}: {item['statement']}")
        lines.append(f"- traced so far: {item['approach']}")
        lines.append(f"- why it is still open: {item['outcome']}")
        if item["next"]:
            lines.append(f"- next concrete step: {item['next']}")
        lines.append("")
    if parsed.get("environment"):
        lines.append("### Environment facts carried from the last run")
        for fact in parsed["environment"]:
            lines.append(f"- {fact}")
        lines.append("")
    return "\n".join(lines)


def main(argv=None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Render the continuation block for a case.")
    parser.add_argument("case_dir")
    args = parser.parse_args(argv)
    block = render_continuation(Path(args.case_dir))
    if not block:
        print("no open leads")
        return 1
    print(block)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
