"""Deterministic HackerOne program discovery and cash screening.

Why this module exists
----------------------
The Scout used to be handed a short list of program handles and told that
``offers_bounties`` means "pays cash". That field lies. Nextcloud reports
``offers_bounties: true`` while its own policy says, in bold, "No monetary bounties ... we have
temporarily suspended our paid bounty program". A Scout trusting the flag selects a program that
cannot pay, researches it for an hour, and produces a report worth nothing.

So screening is done here, in code, from the policy text:

* ``offers_bounties`` and ``submission_state`` are necessary but not sufficient.
* A policy that disclaims money (suspended, no cash, recognition only, swag only, ...) is
  disqualified no matter what the flag says.
* Only programs that survive both are eligible.

This is deliberately conservative: a false negative costs one skipped program, a false positive
costs an entire research run and a wasted submission.

Enumeration
-----------
``/directory/programs`` is a JavaScript shell with no program data. ``/sitemap.xml`` is
server-rendered and lists ``?first=a`` .. ``?first=z`` shards, each holding thousands of program
URLs. ``enumerate_handles`` reads those shards.

Nothing here contacts a target. It reads the public directory only.
"""
from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Callable, Iterable

SITEMAP_INDEX = "https://hackerone.com/sitemap.xml"
SHARD = "https://hackerone.com/sitemap.xml?first=%s"

# A program page URL is https://hackerone.com/<handle> with no further path segments.
_HANDLE_PATH = re.compile(r"^https://(?:www\.)?hackerone\.com/([A-Za-z0-9][A-Za-z0-9_.-]{1,60})$")

# Pages under hackerone.com that are not programs.
_NOT_PROGRAMS = frozenset({
    "directory", "hacktivity", "opportunities", "programs", "reports", "users", "settings",
    "login", "signup", "blog", "support", "about", "legal", "terms", "privacy", "graphql",
    "assets", "images", "favicon.ico", "robots.txt", "sitemap.xml", "security", "leaderboard",
})

# Phrases that mean "this program does not pay cash", regardless of offers_bounties.
# Each is matched case-insensitively against the policy text.
_NO_CASH_PATTERNS = (
    r"no monetary bount",
    r"no financial reward",
    r"no cash (reward|bount|payout)",
    r"not (offer|offering|offers) (a )?(monetary|financial|cash) (bount|reward)",
    r"temporarily suspended",
    r"bount(y|ies) (program )?(is |are |has been )?(currently )?suspended",
    r"suspended (our|the) (paid|bounty|monetary)",
    r"recognition[- ]only",
    r"swag[- ]only",
    r"points[- ]only",
    r"no bount(y|ies) (will be|are|is) (awarded|paid|offered)",
    r"without (a )?bount",
    r"not eligible for (a )?bount",
    r"we do not pay",
    r"we don't pay",
    r"non[- ]monetary",
    r"no payout",
    # A program can keep offers_bounties=true while announcing that payment is on hold. Discourse
    # does exactly this ("has suspended bounties while we process our backlog"), and a broad
    # "suspend" match is wrong because policies routinely say "do not suspend accounts" or "the
    # portal may be suspended". These require the suspension to be ABOUT the bounty itself.
    r"(suspend|paus|halt)(ed|ing)?\s+(our\s+|the\s+|all\s+)?(paid\s+|cash\s+|monetary\s+)?bount",
    r"bount(y|ies)\s+(program\s+)?(is|are|has been|have been)\s+(currently\s+)?"
    r"(suspend|paus|halt|on hold|closed)",
    r"while we (process|work through) (our )?backlog",
    r"(temporarily\s+)?(paus|suspend|halt)(ed|ing)?\s+(our|the)\s+(program|bounty program)",
)

# Phrases that describe a *partial* exclusion ("Fizzy is not eligible for bounties") rather than a
# program-wide one. A policy containing these still pays for its other assets, so they must not
# disqualify the whole program.
_SCOPED_EXCLUSION = re.compile(
    # "X is not eligible for a bounty" excludes one asset. The article matters: policies write
    # "are not eligible for a bounty", and a pattern that demanded "for bount" silently failed,
    # which marked Elastic -- a program that publishes a bounty structure and pays at triage -- as
    # not paying cash. That false negative is how a paying target gets dropped from the shortlist.
    r"(is|are)\s+not\s+eligible\s+for\s+(a\s+|an\s+)?bount", re.I)

# Policies state payment positively far more often than they deny it ("bounty amounts", "we award
# bounty eligible reports at triage"). When the policy does that, a lone "not eligible for a bounty"
# sentence is an excluded asset class, not a disclaimed program.
_POSITIVE_PAYOUT = re.compile(
    r"(bounty (amounts?|structure|table)|we (award|pay)\b|will pay|paid at triage|"
    r"payout (range|table)|reward amount)", re.I)


def _policy_disclaims_cash(policy: str) -> str | None:
    """Return the matched phrase when the policy says this program does not pay cash."""
    if not policy:
        return None
    text = policy
    for pattern in _NO_CASH_PATTERNS:
        match = re.search(pattern, text, re.I)
        if not match:
            continue
        # "X is not eligible for bounties" excludes one asset, not the program. Look at the
        # sentence around the match: if it is scoped to a named asset, keep the program.
        start = max(0, match.start() - 160)
        window = text[start:match.end() + 40]
        if _SCOPED_EXCLUSION.search(window) and not re.search(
                r"\b(program|all|entire|any)\b", window[:80], re.I):
            continue
        return match.group(0)
    return None


def screen_program(record: dict[str, Any]) -> tuple[bool, str]:
    """Decide whether a program record is a cash-paying, open, eligible target.

    Returns ``(eligible, reason)``. ``reason`` explains a rejection and is always populated.
    """
    if not isinstance(record, dict):
        return False, "not a program record"

    handle = record.get("handle") or "?"
    state = (record.get("submission_state") or "").lower()
    if state != "open":
        return False, f"{handle}: submission_state={state or 'missing'} (not open)"

    if record.get("rejecting_submissions"):
        return False, f"{handle}: rejecting_submissions=true"

    if not record.get("offers_bounties"):
        return False, f"{handle}: offers_bounties=false"

    policy = record.get("policy") or ""
    hit = _policy_disclaims_cash(policy)
    if hit:
        # A policy that publishes payout amounts and still excludes a narrow asset class is not
        # disclaiming cash. "not eligible for a bounty" is the scoped form by construction, so it
        # only rejects the program when the policy states no payment at all.
        scoped_family = re.search(r"not eligible for (a |an )?bount", hit, re.I)
        if not (scoped_family and _POSITIVE_PAYOUT.search(policy)):
            return False, f"{handle}: policy disclaims cash ({hit!r}) despite offers_bounties=true"

    # A program that has never resolved a report cannot demonstrate it pays.
    resolved = record.get("resolved_report_count")
    if isinstance(resolved, int) and resolved <= 0:
        return False, f"{handle}: resolved_report_count={resolved}"

    return True, f"{handle}: open, cash-paying, policy confirms payment"


# Phrases that downgrade source-only work. A program carrying one of these pays less for a
# finding proved by code review alone, which is exactly what a sandboxed researcher produces.
_CODE_ONLY_DOWNGRADE = (
    r"code[- ]only",
    r"without (a )?proof of exploitation",
    r"code review reports?",
    r"assessed at (a )?lower severity",
    r"lower severity level",
    r"static analysis",
)


def severity_ceiling(record: dict[str, Any]) -> str | None:
    """The phrase showing this program downgrades code-only findings, if any.

    Used to rank, not to reject: a downgraded finding still pays, just less. A program with no
    such phrase is a better use of an hour of sandboxed research than one that explicitly marks
    source-only work down.
    """
    policy = record.get("policy") or ""
    for pattern in _CODE_ONLY_DOWNGRADE:
        match = re.search(pattern, policy, re.I)
        if match:
            return match.group(0)
    return None


_DOLLAR = re.compile(r"\$\s?([0-9][0-9,]{1,7})")


# Repos that are not auditable product source: policy/config repos, tooling, and docs.
_NON_CODE_REPO = re.compile(
    r"(^|/)(\.github|bug-bounty.*|.*-profiles|.*-config|.*-docs|.*-site|.*-website|"
    r".*-examples?|.*-samples?|.*-templates?|awesome-.*|.*-useragent|.*-burp.*|"
    r".*\.github\.io|homebrew-.*)$", re.I)


def auditable_repos(repos: Iterable[str]) -> list[str]:
    """Repos worth reading for a vulnerability, from the raw github.com links in a policy.

    A program's policy links its policy repo, its burp extension, its docs site and its product
    source with equal weight. Ranking a run on "has any repo" therefore promoted programs whose
    only link was `org/bug-bounty-server-profiles`. Filter to things that could contain a bug.
    """
    out = []
    for repo in repos:
        name = repo.strip()
        if not name or "/" not in name:
            continue
        if _NON_CODE_REPO.search(name):
            continue
        # A trailing dot is a sentence artifact, not part of the repo name.
        name = name.rstrip(".,)")
        if name not in out:
            out.append(name)
    return out


def payout_confidence(record: dict[str, Any]) -> str:
    """How strongly the policy itself evidences a cash payout.

    ``offers_bounties`` is a flag the program sets; it has been observed true on programs that
    pay nothing. The policy text is the stronger signal, so record which one applies:
    ``stated`` (a dollar range appears), ``mentioned`` (bounty language, no figure), ``flag``
    (only the flag).
    """
    policy = record.get("policy") or ""
    if _DOLLAR.search(policy):
        return "stated"
    if re.search(r"\bbount(y|ies)\b", policy, re.I):
        return "mentioned"
    return "flag"


def max_payout(record: dict[str, Any]) -> int:
    """Largest dollar figure stated in the policy, as a rough payout ceiling.

    Not a guarantee: policies mention ranges, caps, and example severities. It is used only to
    rank otherwise-comparable programs, never to reject one.
    """
    policy = record.get("policy") or ""
    amounts = []
    for raw in _DOLLAR.findall(policy):
        digits = raw.replace(",", "")
        if digits.isdigit():
            amounts.append(int(digits))
    return max(amounts) if amounts else 0


# Past this many resolved reports a program is saturated: heavily picked over by thousands of
# researchers, which is the opposite of a good target for one slow autonomous run.
SATURATION_REPORTS = 1500

# How many research runs one program may absorb inside RECENT_HOURS before it steps aside. Three
# allows a vendor with several distinct repositories to be explored without one of them consuming
# the whole day: Vercel absorbed nine consecutive ticks and produced nine zero-finding runs.
MAX_RESEARCH_PER_PROGRAM = 3


def payout_rank(row: dict[str, Any]) -> tuple:
    """Sort key answering "does this program pay, and is it worth an hour of our research?".

    Ordered most-significant first, and every element is a small integer or bool so the ordering
    is obvious at a glance:

    * **pays** -- resolved-report bands. 2 for 100+, 1 for 10+, 0 for some, -1 for none. A program
      with no resolved report has never shown it pays.
    * **live surface** -- a run can observe behaviour instead of modelling it.
    * **no code-only downgrade** -- a downgrade clause is a real cut in payout.
    * **not saturated** -- see SATURATION_REPORTS.
    * **stated payout** -- the amount, not a boolean: $10,000 must beat $500.
    * **resolved reports** -- final tiebreak, more history among equals.
    * **has source** -- last tiebreak only. It never decides what gets worked, but when everything
      else is equal a repo the researcher can read is a small plus.
    """
    count = int(row.get("resolved_report_count") or 0)
    if count >= 100:
        pays = 2
    elif count >= 10:
        pays = 1
    elif count > 0:
        pays = 0
    else:
        pays = -1
    return (
        pays,
        row.get("has_live_surface") is True,
        row.get("code_only_downgrade") is None,
        count <= SATURATION_REPORTS,
        int(row.get("max_payout") or 0),
        count,
        bool(row.get("has_source")),
    )


def ranked_candidates(records: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Eligible programs, best first.

    Ranking prefers programs a sandboxed researcher can actually *test*: a live HTTP surface it
    may send requests to, then a stack it can boot locally, then disclosed history.

    This ordering was deliberately reversed. It used to put "has in-scope open-source source"
    first, on the theory that source-only research needs no accounts. Fifteen runs later the
    result was 25 hypotheses, 0 confirmed: reading well-scrutinized code in short runs falsifies
    hypotheses cheaply and confirms nothing. A live surface lets a run send a request and observe
    the answer, which is the difference between a theory and a finding.
    """
    out = []
    for record in records:
        ok, reason = screen_program(record)
        if not ok:
            continue
        policy = record.get("policy") or ""
        repos = sorted(set(re.findall(
            r"github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)", policy)))
        ceiling = severity_ceiling(record)
        code_repos = auditable_repos(repos)
        out.append({
            "handle": record.get("handle"),
            "name": (record.get("profile") or {}).get("name") or record.get("name") or "",
            "resolved_report_count": record.get("resolved_report_count") or 0,
            "source_repos": code_repos,
            "has_source": bool(code_repos),
            "code_only_downgrade": ceiling,
            "max_payout": max_payout(record),
            "payout_confidence": payout_confidence(record),
            "has_live_surface": has_live_surface(policy),
            "bootable_stack": bootable_stack(code_repos),
            "reason": reason,
        })
    # Rank by "where findings actually pay", not "biggest program". Two signals pull in opposite
    # directions and both were previously mis-weighted:
    #
    #   * A program that has resolved no report has never shown it pays; below about ten the
    #     evidence is thin. So payout history now leads.
    #   * A program with thousands of resolved reports is heavily picked over. AT&T (10,536),
    #     Twilio (3,110) and AmazonVRP (2,752) top a raw-count ranking, and a sandboxed autonomous
    #     researcher is very unlikely to land something still unclaimed there.
    #
    # So history is ranked as evidence bands rather than a raw number, and saturation past
    # SATURATION_REPORTS is demoted. Source presence is gone from the key entirely: the owner
    # takes source-only and live findings alike, so it must not decide what gets worked. Live
    # surface and a clean code-only policy break the ties, because a live surface is what lets a
    # run demonstrate impact and a downgrade clause is a real cut in payout.
    out.sort(key=payout_rank, reverse=True)
    return out


def parse_sitemap(xml_text: str) -> list[str]:
    """Program handles from one sitemap shard. Never raises on malformed XML."""
    handles = []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        # Fall back to a regex: a truncated shard still yields useful handles.
        for loc in re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", xml_text):
            match = _HANDLE_PATH.match(loc)
            if match and match.group(1).lower() not in _NOT_PROGRAMS:
                handles.append(match.group(1))
        return handles
    for element in root.iter():
        if not element.tag.endswith("loc") or not element.text:
            continue
        match = _HANDLE_PATH.match(element.text.strip())
        if match and match.group(1).lower() not in _NOT_PROGRAMS:
            handles.append(match.group(1))
    return handles


def enumerate_handles(fetch: Callable[[str], str], letters: str = "abcdefghijklmnopqrstuvwxyz",
                      ) -> tuple[list[str], list[str]]:
    """All program handles across the sitemap shards.

    ``fetch(url) -> text`` is injected so this is testable without a network and so the caller
    decides the egress path. Returns ``(handles, errors)``; a failed shard is reported rather than
    silently shrinking coverage.
    """
    seen: dict[str, None] = {}
    errors: list[str] = []
    for letter in letters:
        url = SHARD % letter
        try:
            text = fetch(url)
        except Exception as exc:  # noqa: BLE001 - a shard failure must not abort the sweep
            errors.append(f"{letter}: {type(exc).__name__}: {exc}")
            continue
        found = parse_sitemap(text)
        if not found:
            errors.append(f"{letter}: shard returned no handles")
        for handle in found:
            seen.setdefault(handle, None)
    return list(seen), errors


def screen_handles(handles: Iterable[str], fetch: Callable[[str], str],
                   limit: int | None = None) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Fetch each program's JSON and screen it.

    Returns ``(eligible, rejected)``. ``rejected`` carries the reason so a run can record why a
    program was skipped instead of silently omitting it.
    """
    eligible, rejected = [], []
    for i, handle in enumerate(handles):
        if limit is not None and i >= limit:
            break
        try:
            body = fetch(f"https://hackerone.com/{handle}?format=json")
            record = json.loads(body)
        except Exception as exc:  # noqa: BLE001
            rejected.append({"handle": handle, "reason": f"fetch/parse failed: {exc}"})
            continue
        ok, reason = screen_program(record)
        if ok:
            eligible.append(record)
        else:
            rejected.append({"handle": handle, "reason": reason})
    return eligible, rejected

# --- Incremental, cached screening -------------------------------------------------------------
#
# A full sweep is 48k handles; at the 1 rps floor the proxy enforces, that is ~13 hours of
# screening for one tick, which an hourly job can never finish. So screening is incremental: each
# tick screens a bounded batch, records verdicts in a cache, and the shortlist grows over runs.
# Re-screening is avoided entirely, so the cache is the durable record of what was decided.

CACHE_NAME = "program_cache.json"


def load_cache(path) -> dict[str, Any]:
    """Verdicts from previous ticks. A corrupt cache yields an empty one, never a crash."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_cache(path, cache: dict[str, Any]) -> None:
    Path(path).write_text(json.dumps(cache, indent=2), encoding="utf-8")


def has_live_surface(policy: str) -> bool:
    """True when the policy names an in-scope HTTP surface a sandbox may send requests to.

    A live surface is what separates "read the code and theorise" from "send a request and
    observe". Fifteen source-only runs produced 25 hypotheses and zero confirmations, so this
    signal now outranks `has_source` in ranking. It is a policy-text heuristic, not a scope
    grant: a program still needs an owner-approved active-testing scope before any request.
    """
    if not policy:
        return False
    lowered = policy.lower()
    # Policy language that explicitly authorises testing a running service.
    for phrase in ("in scope", "in-scope", "eligible for testing", "may be tested",
                   "testing is permitted", "you may test"):
        if phrase in lowered:
            break
    else:
        return False
    # And at least one named web asset that is not source code.
    return bool(re.search(r"https?://(?!github\.com|gitlab\.com|raw\.)", policy, re.I))


def bootable_stack(source_repos: Iterable[str]) -> bool | None:
    """True/False when known, ``None`` when it cannot be determined from a repo name alone.

    A repo name does not carry its language, and guessing one would be a fabricated signal that
    silently reorders the shortlist. ``assess_fixability`` needs an actual file listing, which the
    Scout does not have at screening time. So this returns ``None`` (unknown) unless a caller
    supplies a known language, and ranking treats ``None`` as neither an advantage nor a penalty.
    """
    return None


def _screen_one(handle: str, fetch: Callable[[str], str]) -> dict[str, Any]:
    """Screen a single handle into a cache entry. Never raises."""
    try:
        record = json.loads(fetch(f"https://hackerone.com/{handle}?format=json"))
    except Exception as exc:  # noqa: BLE001
        return {"eligible": False, "reason": f"fetch/parse failed: {exc}"}
    ok, reason = screen_program(record)
    entry: dict[str, Any] = {"eligible": ok, "reason": reason}
    if ok:
        policy = record.get("policy") or ""
        repos = auditable_repos(sorted(set(re.findall(
            r"github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)", policy))))
        entry.update({
            "name": (record.get("profile") or {}).get("name") or record.get("name") or "",
            "resolved_report_count": record.get("resolved_report_count") or 0,
            "source_repos": repos,
            "code_only_downgrade": severity_ceiling(record),
            "max_payout": max_payout(record),
            "payout_confidence": payout_confidence(record),
            # Ranking signals: can a run observe behaviour, and can it boot locally?
            "has_live_surface": has_live_surface(policy),
            "bootable_stack": bootable_stack(repos),
        })
    return entry


def screen_batch(handles: Iterable[str], fetch: Callable[[str], str], cache: dict[str, Any],
                 batch: int = 120, workers: int = 4) -> int:
    """Screen up to ``batch`` handles not already in ``cache``, updating it in place.

    Screening is dominated by network latency (~0.5s per program), not by the rate limit, so
    requests run concurrently. The proxy's limiter is shared and per-host, so concurrency cannot
    exceed the published rate -- it only stops the sweep from idling between requests.

    Returns how many were newly screened. Already-cached handles are skipped, so repeated ticks
    make forward progress instead of redoing work.
    """
    # Rotate the starting point each tick. Screening alphabetically from the head every time
    # means the sweep never gets past "az" -- Basecamp and 8x8 were never reached across 870
    # programs, so the shortlist was all early-alphabet programs with no in-scope source.
    handle_list = list(handles)
    if not any(h not in cache for h in handle_list):
        return 0
    # Sample ACROSS the alphabet rather than walking it. The directory is 304k handles and
    # 25k of them start with "a", so a positional walk spends ~42 hourly ticks inside "a" and
    # never reaches programs like basecamp or 8x8. Round-robin over first letters instead, so
    # every tick is a representative sample of the whole directory.
    buckets: dict[str, list[str]] = {}
    for handle in handle_list:
        if handle in cache:
            continue
        buckets.setdefault(handle[0].lower(), []).append(handle)
    if not buckets:
        return 0
    letters = sorted(buckets)
    pending: list[str] = []
    # Round-robin over letters, taking the head of each bucket. Buckets are rebuilt from the
    # unscreened set every tick, so no offset bookkeeping is needed -- a screened handle simply
    # stops appearing. This keeps the sample spread across the whole directory.
    depth = 0
    while len(pending) < batch:
        progressed = False
        for letter in letters:
            if len(pending) >= batch:
                break
            bucket = buckets[letter]
            if depth < len(bucket):
                pending.append(bucket[depth])
                progressed = True
        if not progressed:
            break
        depth += 1
    if not pending:
        return 0
    if not pending:
        return 0
    done = 0
    if workers <= 1:
        for handle in pending:
            cache[handle] = _screen_one(handle, fetch)
            done += 1
        return done
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(_screen_one, h, fetch): h for h in pending}
        for future in as_completed(futures):
            handle = futures[future]
            try:
                cache[handle] = future.result()
            except Exception as exc:  # noqa: BLE001 - a worker crash must not lose the batch
                cache[handle] = {"eligible": False, "reason": f"screening failed: {exc}"}
            done += 1
    return done


def shortlist_from_cache(cache: dict[str, Any], recent=()) -> list[dict[str, Any]]:
    """Eligible programs in the cache, ranked by the same rule as ``ranked_candidates``.

    The two must not drift: this is the function the Scout actually calls, so a ranking change
    made only in ``ranked_candidates`` would be silently inert. Entries screened before the
    live-surface signal existed carry no value for it; ``None`` ranks as neither an advantage nor
    a penalty rather than being treated as False.
    """
    rows = []
    for handle, entry in cache.items():
        if handle.startswith("__") or not isinstance(entry, dict):
            continue  # bookkeeping keys (e.g. __cursor__) are not programs
        if not entry.get("eligible"):
            continue
        rows.append({
            "handle": handle,
            "name": entry.get("name", ""),
            "resolved_report_count": entry.get("resolved_report_count", 0),
            "source_repos": entry.get("source_repos", []),
            "has_source": bool(entry.get("source_repos")),
            "code_only_downgrade": entry.get("code_only_downgrade"),
            "max_payout": entry.get("max_payout", 0),
            "payout_confidence": entry.get("payout_confidence", "flag"),
            "has_live_surface": entry.get("has_live_surface"),
            "bootable_stack": entry.get("bootable_stack"),
            "reason": entry.get("reason", ""),
        })
    # Freshness beats payout, but only up to a point. A stable ranked list re-selects the same
    # program every hour, and Vercel was picked on nine of twelve consecutive ticks. Excluding by
    # vendor is wrong -- Vercel's Tier-2 scope names Eve, chat, ms, SvelteKit and so on as separate
    # repositories, and the Scout was right that vercel/eve is not vercel/ai. Grinding one vendor
    # for a whole day is also wrong. So a program may be worked a few times, then it steps aside
    # until the window rolls over.
    # A demotion is advisory: an agent can still pick a demoted program, and the Scout did exactly
    # that -- "Highest-ranked workable program: vercel... vercel-labs/skills". Vercel has enough
    # distinct repositories that a fresh one can always justify the pick, so reordering a list
    # cannot stop it. Over-cap programs are removed outright and return automatically once the 24h
    # window rolls past their runs.
    counts = {}
    for handle, count in (recent or {}).items() if hasattr(recent or {}, 'items') else ():
        counts[str(handle).lower()] = int(count)
    if not counts and isinstance(recent, (set, list, tuple)):
        counts = {str(h).lower(): MAX_RESEARCH_PER_PROGRAM for h in recent}
    capped = {h for h, c in counts.items() if c >= MAX_RESEARCH_PER_PROGRAM}
    filtered = [r for r in rows if str(r["handle"]).lower() not in capped]
    # Never hand back nothing. If every eligible program is over cap the alternative is a wasted
    # tick that selects nothing, which is worse than revisiting the best-scoring program.
    if filtered:
        rows = filtered
    rows.sort(key=lambda r: (counts.get(str(r["handle"]).lower(), 0) == 0, payout_rank(r)),
              reverse=True)
    return rows
