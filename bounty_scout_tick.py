#!/usr/bin/env python3
"""Hourly no-agent Scout scheduling.

Cards are created **blocked** by default (dispatch disabled). Pass ``--dispatchable`` only after
the owner has verified sandbox and scope enforcement: a blocked card is inert, a ready card will
be picked up by the dispatcher and act.

Durability rules:
  * one card per UTC hour through a Hermes idempotency key;
  * an exclusive lock stops overlapping ticks;
  * stdout stays empty; problems go to stderr with a nonzero exit.
"""
try:
    import fcntl
except ImportError:  # Windows native Python
    fcntl = None
    import msvcrt


def _try_lock(handle) -> bool:
    """Acquire a non-blocking exclusive lock (POSIX flock or Windows msvcrt)."""
    if fcntl is not None:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except BlockingIOError:
            return False
    try:
        handle.seek(0)
        msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        return True
    except OSError:
        return False
import json
import os
import re
import time
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

# The script lives either beside ``scripts/`` (workspace layout) or inside it (the crew cron
# copy). Both are searched, and the shared workspace scripts dir is a last resort: the crew copy
# is a synced snapshot, so a sibling module added to the workspace and not yet synced is MISSING
# there -- which killed six hourly ticks in a row with ModuleNotFoundError: review_guard while
# the same script imported fine from the workspace.
def _safe_is_dir(path: Path) -> bool:
    try:
        return path.is_dir()
    except OSError:
        return False


_HERE = Path(__file__).resolve().parent
WORKSPACE = Path(os.environ.get('BOUNTY_WORKSPACE', str(Path.home() / 'bounty-workspace')))
_SHARED_SCRIPTS = WORKSPACE / 'scripts'
_MODULE_DIRS = [d for d in (_HERE / 'scripts', _HERE, _SHARED_SCRIPTS) if _safe_is_dir(d)]
for _candidate in reversed(_MODULE_DIRS):
    if str(_candidate) not in sys.path:
        sys.path.insert(0, str(_candidate))
import scout_handoff  # noqa: E402  (needs the path insert above)
import researcher_scope  # noqa: E402
import lead_carry  # noqa: E402
import review_guard  # noqa: E402
import advisory_miner  # noqa: E402
import planner_pass  # noqa: E402
import stuck_research  # noqa: E402
import h1_scope  # noqa: E402  (needs the path insert above); SUPPLY_ONLY is reused below

BOARD = 'bug-bounty'
ASSIGNEE = 'bounty-scout'
# Live dispatch is controlled by a state file, not a CLI flag, because the cron job runs this
# script with no arguments. Absent or unreadable => blocked (fail closed). The file must contain
# exactly the word "enabled" to turn dispatch on.
DISPATCH_FLAG = WORKSPACE / 'state' / 'scout_dispatch.enabled'
BODY = ('Public HackerOne directory and official policies only. Enumerate accessible directory '
        'pages, exclude non-paying or bounty-ineligible programs, and create at most one research '
        'handoff. Never contact target assets.\n\n'
        'CONTINUATION TAKES PRIORITY: if a CONTINUATION block is supplied at the top of this '
        'body (or in `continuation.md` in this case directory), it names untested hypotheses from '
        'a previous run. In that case do NOT select a new '
        'program. Re-select the SAME program the leads came from and create the research card for '
        'it, carrying the leads. Depth compounds; a fresh program every hour compounds nothing. '
        'Only select a new program when there is no continuation block, or when the leads are '
        'settled or the program is no longer cash-paying/open.\n\n'
        'NETWORK: the sandbox has no DNS and no direct internet. This directory contains '
        'fetch.py, a working client for the only egress path. Use it -- do not hand-roll the '
        'socket protocol:\n'
        '    python3 fetch.py https://www.hackerone.com/\n'
        '    python3 fetch.py https://hackerone.com/directory/programs --save page.html\n'
        'It prints STATUS then the body. https:// ONLY (plain http and CONNECT are refused by '
        'design). Allowed hosts: hackerone.com, www.hackerone.com, github.com, '
        'api.github.com, raw.githubusercontent.com. Anything else is refused.\n\n'
        'HOW TO ENUMERATE PROGRAMS: /directory/programs is a JavaScript shell with no program '
        'data. Use the sitemap instead -- it is server-rendered and needs no login:\n'
        '    python3 fetch.py "https://hackerone.com/sitemap.xml" --save index.xml\n'
        '    python3 fetch.py "https://hackerone.com/sitemap.xml?first=v" --save v.xml\n'
        'The index lists ?first=a .. ?first=z; each returns thousands of program URLs.\n\n'
        'CASH SCREENING IS ALREADY DONE FOR YOU: program_shortlist.json in this directory lists '
        'the programs that were enumerated from the public sitemap and screened against their '
        'actual policy text. Its "eligible" array is ALREADY RANKED -- take the highest-ranked '
        'program you can actually work; do not re-rank it yourself. Each entry carries '
        '"has_live_surface" (the policy names a web asset), "max_payout" and '
        '"resolved_report_count" (evidence it pays), and "source_repos" (in-scope open-source '
        'code, if any). Its "rejected" array carries the reason each program was '
        'skipped -- read it so you do not re-screen work already done.\n'
        'HOW TO CHOOSE: prefer has_live_surface true with a stated max_payout. Fifteen previous '
        'runs targeted source-only programs and produced 25 falsified hypotheses and zero '
        'confirmations, because reading well-scrutinized code in a short run confirms nothing. '
        'Source repos are a tiebreaker, not the objective.\n'
        'PAYABILITY OF A SOURCE CASE IS NOT THE SAME AS PAYABILITY: "source_payability" is the host '
        'screen for whether the program pays for an application-logic finding in its own source. '
        '"covered" means an eligible source row pays for logic -- build the case. "supply-only" '
        'means the only source row is SLSA build integrity (Elastic is exactly this): a logic '
        'finding there can never pay, so take the next entry. "not-named" means the structured '
        'scopes name no source row -- unproven, not disproven, and allowed only if you quote the '
        'policy sentence covering the repository in handoff.json reason. "unverified" is a failed '
        'lookup and is never a pass.\n'
        'CRITICAL: offers_bounties LIES. Nextcloud reports offers_bounties=true while its policy '
        'says "No monetary bounties ... we have temporarily suspended our paid bounty program". '
        'Never select a program on the flag alone; the shortlist already applied the policy '
        'screen. If you select a program not in the shortlist, you MUST quote the policy sentence '
        'that confirms it pays cash.\n'
        'To re-check any program: python3 fetch.py "https://hackerone.com/<handle>?format=json" '
        '--save p.json (fields: offers_bounties, submission_state, resolved_report_count, '
        'policy). Do NOT use api.hackerone.com (requires credentials) and do NOT attempt POST '
        '/graphql (Cloudflare-blocked; off limits).\n\n'
        'REQUIRED: write handoff.json in the workspace root -- that is the current directory, '
        'NOT a subdirectory of it -- with keys: '
        'idempotency_key ("scout:<case>"), selected (null, or an object with program, url, '
        'cash_paying: true, bounty_eligible: true), and reason (non-empty when selected is null). '
        'Also write scope.json beside it with allow_active_testing: false, in_scope: [], and a '
        'verified_at timestamp. A run with no qualifying program must still write handoff.json '
        'with selected: null and a reason -- zero findings is success, a missing file is failure.\n\n'
        'IN-SCOPE ASSETS (required for active testing): inside `selected`, also report '
        '"in_scope_assets": a list of the exact web assets the program policy authorizes testing '
        'on. Each entry is {"origin": "https://host", "paths": ["/prefix/"], '
        '"excluded_paths": ["/prefix/out/"], "methods": ["GET", "HEAD"], "bounty_eligible": true, '
        '"quote": "<the policy sentence that authorizes testing this asset>"}. Rules: origin must '
        'be a bare https:// host -- no wildcard, no port, no path. paths must be exact prefixes '
        'starting and ending with "/". methods may only be GET and HEAD unless the policy '
        'explicitly permits writes. ONLY report assets whose policy text you actually read -- '
        'copy the policy sentence into "quote". If the program forbids live testing for '
        'open-source findings, or you cannot quote policy text that authorizes contact, omit '
        'in_scope_assets entirely: the researcher then stays source-only, which is correct.\n\n'
        'Also report "active_testing_evidence": the verbatim policy sentence that authorizes '
        'testing the program (not merely paying a bounty). Without it, active testing is not '
        'granted.\n\n'
        'LIVE TESTING IS AUTHORIZED. A standing owner authorization permits GET/HEAD against exact '
        'in-scope origins at 0.2 req/s for up to four hours per program. So actively PREFER a '
        'program whose policy authorizes testing origins you can reach; do not pass over a paying '
        'program merely because its main surface wants an account. Many programs require login for '
        'the application but authorize unauthenticated testing of named hosts, APIs, docs or '
        'static assets: read the scope table and select those. Equally, do not invent an origin the '
        'policy does not name, and never test anything the policy excludes. If the only authorized '
        'surface needs credentials you cannot obtain, say so plainly and fall back to source-only '
        'rather than guessing.\n\n'
        'GRANT CHECK -- DO THIS BEFORE CREATING ANY RESEARCH CARD. If the card targets live '
        'hosts (any URL, GET/HEAD, "unauthenticated"), the program must already have an '
        'active-testing grant. Check it with this exact command and read the result:\n'
        '  python3 -c "import sys; sys.path.insert(0,\'scripts\'); import active_testing_grant as g; '
        f'print(g.has_grant(\'PROGRAM_HANDLE\', workspace=\'{WORKSPACE}\'))"\n'
        'True -> proceed. False -> do NOT create a research card. Write the selection into '
        'handoff.json with the reason "no active-testing grant" and say plainly in your summary '
        'that the target was parked. A card created without the grant is blocked minutes later '
        'and burns a selection; parking it honestly is the correct outcome.\n\n'
        'IF YOU SELECT A PROGRAM, create exactly ONE research card and assign it to '
        '`bounty-researcher` (NOT to yourself). That profile is sandboxed and is the only stage '
        'allowed to do research work. Use kanban_create with assignee "bounty-researcher".\n'
        'The research card MUST use --workspace "dir:<HOST path to a research case dir>" '
        f'(e.g. dir:{WORKSPACE}/cases/research-<program>). A scratch '
        'workspace is wrong: findings written there are not durable and the pipeline cannot '
        'find them.\n'
        'DO NOT TRY TO CREATE THAT DIRECTORY YOURSELF. Your sandbox has no /var and cannot '
        'mkdir a host path -- attempting it fails with a read-only filesystem and is not an '
        'error on your part. The host tick creates the directory from the path you name in '
        'handoff.json, so just name it and move on.\n'
        f'CRITICAL: use the HOST path ({WORKSPACE}/cases/...), never the '
        'sandbox path (/workspace/cases/...). Inside your sandbox those two are the same '
        'directory, but the dispatcher runs the researcher in a DIFFERENT sandbox where '
        '/workspace is bound to the host directory you name. Naming /workspace/... makes the '
        'researcher bind a path that does not exist on the host, so its findings are lost.\n'
        'WRITE THE LEADS WHERE THE RESEARCHER CAN SEE THEM: if you settled any leads this run, '
        'write lead_settlement.md into YOUR OWN case directory (the one you can write). The '
        'host tick copies it into the research case directory you named, so you do not need '
        'write access there. The researcher reads its own workspace, so a settlement '
        'you already finished.\n'
        'The research card body MUST be the hypothesis-first contract: load and follow the '
        '`bug-bounty-research-preflight` skill; state the hypothesis as "If <input> reaches '
        '<sink> without <check>, then <impact>"; trace file:line in the pinned ref; build a '
        'deterministic local PoC with synthetic data AND negative controls; record duplicate '
        'search queries; write ledger.md even on zero findings; try up to three materially '
        'different approaches; 45-90 minute budget; reject missing-header/version-guess/self-XSS/'
        'scanner-only/unproven-impact candidates; zero findings is acceptable and must be '
        'reported honestly; never manufacture a candidate. The researcher must ALSO produce a '
        'fix packet (fix.patch + fix-test/ + fix.json with before/after exit codes) for any '
        'confirmed candidate -- a finding without a verified fix is not ready for review.\n'
        'If a CONTINUATION block of open leads from a previous run is supplied at the top of this '
        'body (or in `continuation.md`), paste it '
        'verbatim into the research card body: the researcher must start from those leads rather '
        'than re-deriving work that was already done.\n'
        'If the program has public source code, also include in `selected`: '
        '"source_repository" (the https URL the policy names, e.g. https://github.com/elastic) '
        'and "source_ref" (an EXACT tag, release branch, or commit SHA -- never "HEAD", never '
        '"master", never "main"). Resolve a concrete ref before creating the card and record it; '
        'a finding against a moving branch is not reproducible. The researcher proxy allowlists '
        'exactly the hosts of the assets you pin, so an unpinned or missing repository means it '
        'cannot read the code at all.\n'
        'WHAT ACTUALLY PAYS (from 190 disclosed paid reports): auth/session bugs top out at '
        '$35,000, info leak $25,000, business logic $12,000, injection $6,000, authz/IDOR $5,000. '
        'Open redirect and CSRF pay little ($500-$4,600). Prefer targets where the interesting '
        'code is real source, not a compiled vendor bundle: a finding in a prebuilt artifact '
        'cannot be patched, so the run ends with a PoC and no fix.\n'
        'HOW TO RESOLVE source_ref (github.com is allowlisted for this): read the tag list and '
        'pick a real release, then record the tag exactly as GitHub prints it.\n'
        '    python3 fetch.py "https://api.github.com/repos/<owner>/<repo>/releases/latest" --save rel.json\n'
        '    python3 fetch.py "https://api.github.com/repos/<owner>/<repo>/tags?per_page=10" --save tags.json\n'
        'Use the `tag_name` field verbatim (e.g. "v1.37.2"). Do NOT invent a version, do NOT use '
        '"HEAD"/"master"/"main", and do NOT guess from a changelog. If the program restricts '
        'scope to recent releases, pick the newest tag that the policy still covers. If the API '
        'returns 403 rate-limit, wait and retry once; if it still fails, set source_ref null and '
        'say so in source_ref_note rather than fabricating one.\n'
        'MEMORY HYGIENE (OMH/RECALL): never store or trust memory/recall packs for whether a '
        'program is active, cash-paying, in-scope, or granted -- only a fresh <=24h scope.json '
        'and saved policy count.\n'
        'DO NOT name helper scripts after Python stdlib modules (inspect.py, json.py, types.py, '
        'os.py, ...). This directory is on sys.path, so such a file replaces the real module and '
        'crashes the next run before it starts. Prefix your scripts, e.g. `scout_inspect.py`.')


RESEARCH_BODY = (
    'Load and follow the `bug-bounty-research-preflight` skill before anything else. It is a '
    'gate, not advice.\n\n'
    'WORK HYPOTHESIS-FIRST, NOT SCANNER-FIRST. State the hypothesis in this exact shape before '
    'writing code: "If <attacker-controlled input> reaches <security-sensitive sink> without '
    '<the check that should stop it>, then an attacker can <concrete impact>." Name all four '
    'parts or you have a hunch, not a hypothesis.\n\n'
    'REQUIRED SEQUENCE:\n'
    '1. Read scope.json, any prior ledger.md, and the saved policy. Do not repeat prior work. '
    'Never trust memory/recall packs (including OMH) for scope, active status, payout eligibility, '
    'or active-testing grants -- only a fresh <=24h scope.json counts.\n'
    '2. Capability probe: local code execution, pinned-source read (if the program has source), '
    'proxy reachability, toolchain. Report honestly which are available; a missing capability '
    'is a fact to record, not a failure to hide.\n'
    '3. Trace the data flow. If the program pins source, trace it in the PINNED ref and record '
    'file:line for every hop; NEVER read master/main -- pin an exact tag, release branch, or '
    'commit SHA. If the program has NO source repo, trace from the live surface instead: name '
    'the endpoint, the parameter, and the observed response, and record the exact request that '
    'produced it. A live-surface finding is evidenced by requests and responses, not file:line.\n'
    '4. Build a deterministic, harmless LOCAL PoC with synthetic data AND negative controls '
    'showing the bug does not trigger when the check is present. Code inspection alone is NOT a '
    'confirmed finding.\n'
    '5. Duplicate search with recorded queries, before expensive validation.\n'
    '6. Write ledger.md (hypotheses/approaches/outcomes/evidence + best untested leads) even on '
    'zero findings.\n\n'
    'PERSISTENCE: a failed tool, install, harness or first PoC does not reject a plausible '
    'hypothesis. Try up to three MATERIALLY DIFFERENT approaches (local unit harness, mock '
    'service, published-package or adjacent-version diff). Repeating the same failed probe is '
    'not persistence.\n\n'
    'TOOLCHAINS AVAILABLE IN YOUR SANDBOX (all on PATH; do not claim a language is '
    '"unworkable" without checking): node v22 + npm, go, ruby 3.3 + bundler, rust 1.100 '
    'with cargo and rustc, and php 8.4 + composer. Every one of these can build and run a '
    'fixture, so a sink in any of them can be reproduced with a real before/after exit code. '
    'PHP projects (WordPress, Phabricator, Matomo and similar) are IN scope for reproduction: '
    'composer install and a runnable fixture are expected, not a reason to skip. Source hosts: '
    'a GitHub pin is readable, and a GitLab pin '
    'IS reachable (gitlab.com is allowlisted whenever your scope pins a gitlab.com asset), so '
    "do not skip a program because its source lives on GitLab.\n\n"
    'BUDGET: normal research budget is 45-90 minutes. On a no-finding run, finish the primary '
    'angle, then go DEEPER on the same boundary rather than switching to a new one: build the '
    'harness that can actually test it, or read the second-order behaviour around the same sink. '
    'A second, unrelated hypothesis is the weaker move -- fifteen runs produced 25 falsified '
    'hypotheses this way and confirmed nothing. If you end under 30 minutes, explain why further '
    'autonomous work would not help.\n\n'
    'ONLY IF ALL OF 1-6 PASS: write finding.json, reproduction.md, report.md and real files under '
    'evidence/ (relative paths, inside the finding dir), then create ONE review card assigned to '
    '`bounty-reviewer`.\n\n'
    'BEFORE INVESTING IN A HYPOTHESIS, CHECK IT IS FIXABLE. Run '
    '`python3 scripts/fixability.py --repo <owner/repo> --ref <ref>` (or call '
    'fixability.assess_fixability on the tree listing). If the sink lives under compiled/, '
    'dist/, vendor/, node_modules/ or a *.min.js artifact, a patch there is not a shippable fix '
    '-- the source is another repository and the build overwrites the edit. That is a reason to '
    'prefer a different sink, NOT a reason to abandon a confirmed vulnerability: a generated '
    'artifact can still contain the shipped bug, and the finding stands on its reproduction.\n\n'
    'A CONFIRMED VULNERABILITY IS A CANDIDATE EVEN WITH NO FIX. HackerOne reports do not '
    'require a patch, and pipeline_guard accepts a finding with no fix packet. Never downgrade a '
    'reproduced bug to "falsified" because you could not patch it -- record the fix status '
    'separately (fixed / not-attempted / blocked:<reason>) and hand the finding on.\n\n'
    'THEN ATTEMPT THE FIX (strongly preferred, never a veto). In the same finding dir write '
    'fix.patch (a unified diff against the pinned ref), fix-test/ (a regression test that FAILS '
    'on the unfixed ref and PASSES on the patched one), and fix.json with keys: finding_id, '
    'pinned_ref, files_changed, rationale, test_command, before {exit_code, output}, after '
    '{exit_code, output}. before.exit_code MUST be nonzero and after.exit_code MUST be 0 -- if '
    'the test already passed before your patch, it does not test the bug. Verify with '
    '`python3 scripts/fix_guard.py <finding_dir>` before handing off. If no fix is deliverable, '
    'write fix.json with "status": "blocked" and the reason, and hand the finding on anyway.\n\n'
    'REJECT YOUR OWN CANDIDATE if it is: missing required headers, a version guess, self-XSS, '
    'generic hardening, scanner output with no traced path, policy-excluded behavior, unproven '
    'impact, or an unjustifiable severity. ZERO FINDINGS IS ACCEPTABLE AND MUST BE REPORTED '
    'HONESTLY. Never manufacture a candidate.\n\n'
    'NEVER contact a target host unless scope.json has allow_active_testing true and the host is '
    'in in_scope. Source-only cases permit local analysis and local PoCs only.'
)


def tick_key(when):
    if when.tzinfo is None or when.utcoffset() is None:
        raise ValueError('tick time must be timezone-aware')
    return 'bounty-scout:' + when.astimezone(timezone.utc).strftime('%Y-%m-%dT%H')


def scout_workspace(when, workspace=WORKSPACE):
    """The per-run case directory for this tick: ``<workspace>/cases/scout-<UTC hour>``.

    A Scout run gets its OWN directory, never the shared root. Binding the root would expose
    every other case and the ``state/`` directory to that worker, and the sandbox backend
    correctly refuses a card whose workspace is the root -- which silently sent the report to
    the per-task directory instead of the workspace the operator asked for.
    """
    stamp = when.astimezone(timezone.utc).strftime('%Y-%m-%dT%H')
    return Path(workspace) / 'cases' / f'scout-{stamp}'


def shadowing_modules(case_dir):
    """Module names in ``case_dir`` that would shadow a Python stdlib module.

    A worker's case directory is on ``sys.path``, so a file it writes called ``inspect.py`` (or
    ``json.py``, ``types.py``, ...) replaces the real stdlib module for every later process that
    runs there -- including the next worker, which then crashes before it can start. This is not
    hypothetical: a Scout run wrote ``inspect.py`` and bricked the following three runs.
    """
    import sys as _sys
    case_dir = Path(case_dir)
    try:
        names = {p.stem for p in case_dir.glob('*.py')}
    except OSError:
        return []
    return sorted(names & set(_sys.stdlib_module_names))


def install_fetch_helper(case_dir, workspace=WORKSPACE):
    """Copy ``fetch.py`` and ``scope_client.py`` into the case directory.

    The Scout cannot hand-roll the proxy's wire protocol reliably (it tried plaintext HTTP and
    CONNECT tunnels, both refused by design). Shipping a working client into the case directory
    turns "speak absolute-URI over a unix socket" into ``python3 fetch.py <url>``.
    """
    import shutil
    src = Path(workspace) / 'scripts'
    case_dir = Path(case_dir)
    installed = []
    for name in ('fetch.py', 'scope_client.py', 'fixability.py', 'fix_guard.py'):
        source = src / name
        if not source.is_file():
            continue
        target = case_dir / name
        shutil.copyfile(source, target)
        installed.append(name)
    return installed


def open_leads(workspace=WORKSPACE):
    """Continuation text from the most recent case that has open leads.

    A run that ended with honest zeros names the hypotheses it could not settle. Carrying them
    into the next card is what turns hourly runs into progress instead of repetition.

    Returns ``(block, program)``. ``program`` is the HackerOne handle the leads belong to, taken
    from the case's handoff, so the Scout can re-select the SAME program instead of starting a
    fresh one -- otherwise the leads have nothing to attach to.
    """
    workspace = Path(workspace)
    cases = workspace / 'cases'
    if not cases.is_dir():
        return '', ''
    # Only real case directories. A sandbox artifact (e.g. a stray `default/` holding an old
    # worker's ledger) sorts by mtime among the cases and hijacks the continuation, sending the
    # next run back to a program that was already settled.
    candidates = sorted((p for p in cases.iterdir()
                         if p.is_dir() and (p.name.startswith('scout-')
                                            or p.name.startswith('research-'))),
                        key=lambda p: p.stat().st_mtime, reverse=True)
    for case_dir in candidates[:12]:
        block = lead_carry.render_continuation(case_dir)
        if not block:
            continue
        program = ''
        handoff = case_dir / 'handoff.json'
        if handoff.is_file():
            try:
                data = json.loads(handoff.read_text(encoding='utf-8'))
                selected = data.get('selected') or {}
                program = (selected.get('handle') or selected.get('program') or '').strip()
            except (OSError, ValueError):
                program = ''
        if not program:
            # A run that wrote its ledger to a scratch workspace has no handoff beside it. The
            # ledger's own title names the program: "# Ledger — Kubernetes (HackerOne) ...".
            ledger = lead_carry.find_ledger(case_dir)
            if ledger is not None:
                try:
                    first = ledger.read_text(encoding='utf-8', errors='replace').splitlines()[0]
                except (OSError, IndexError):
                    first = ''
                match = re.search(r'—\s*([A-Za-z0-9][A-Za-z0-9 ._-]{0,40}?)\s*\(', first)
                if match:
                    program = match.group(1).strip().lower().replace(' ', '-')
        if _is_parked(case_dir.name, program, workspace):
            continue
        return block, program
    return '', ''


def fix_bypass_candidate(workspace=WORKSPACE):
    """(block, program, candidate) for the newest unconsumed mined fix-bypass commit.

    A mined candidate outranks a carried lead because it names a commit and a diff: the productive
    question is "what did this security fix miss?", and that was the only lane that produced real
    findings in the first five days. Returns ('', '', None) when the queue is empty or unreadable.
    """
    path = Path(workspace) / 'state' / 'fix_bypass_queue.json'
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return '', '', None
    parked = {str(k).lower() for k in parked_programs(workspace)}
    candidates = [c for c in (data.get('candidates') or [])
                  if isinstance(c, dict) and not c.get('consumed')
                  and advisory_miner.drop_parked([c], parked or set())]
    if not candidates:
        return '', '', None
    top = candidates[0]
    block = advisory_miner.continuation_block(top)
    # One strong-model pass names the hypotheses; the executor works them instead of re-deriving.
    try:
        block += planner_pass.block_for(top)
    except Exception:  # noqa: BLE001 - a planner outage must not cost the tick a card
        pass
    return block, str(top.get('program_hint') or ''), top


def consume_fix_bypass(candidate, card_id, workspace=WORKSPACE):
    """Mark a mined candidate used, so the next tick moves to the next commit."""
    if not isinstance(candidate, dict):
        return
    path = Path(workspace) / 'state' / 'fix_bypass_queue.json'
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return
    for entry in data.get('candidates') or []:
        if isinstance(entry, dict) and entry.get('repo') == candidate.get('repo') \
                and entry.get('sha') == candidate.get('sha'):
            entry['consumed'] = True
            entry['card_id'] = card_id
    try:
        path.write_text(json.dumps(data, indent=1), encoding='utf-8')
    except OSError:
        pass


def parked_programs(workspace=WORKSPACE):
    """{case-or-program: reason} the owner has parked: no further lanes until unparked."""
    try:
        data = json.loads((Path(workspace) / 'state' / 'parked_cases.json').read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _is_parked(case_name, program, workspace=WORKSPACE):
    """True when this case or its program is parked.

    Parking is how a settled program stops eating hourly runs: once a finding is packaged for
    filing, or a lead is closed as not worth the build time, the continuation must not pull the
    Scout back. Without it the tick kept creating fresh Elastic lanes while a finished report was
    waiting on the owner.
    """
    parked = {str(k).strip().lower() for k in parked_programs(workspace)}
    if not parked:
        return False
    return case_name.strip().lower() in parked or (bool(program) and program.strip().lower() in parked)


def _read_scope_beside(handoff_path):
    """The ``scope.json`` sitting beside a handoff, or ``None`` when absent or unreadable."""
    try:
        scope_path = Path(handoff_path).parent / researcher_scope.SCOPE_NAME
        if not scope_path.is_file():
            return None
        return json.loads(scope_path.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return None


def _scout_handoff_for(case_dir, workspace):
    """The most recent scout ``handoff.json`` whose selection names ``case_dir``.

    The Scout writes its handoff into its own case directory and records the research directory
    it wants under ``selected.research_case_dir`` (older handoffs used ``research_workspace``).
    Returns the handoff path, or ``None`` when no scout handoff names this directory.
    """
    cases = Path(workspace) / 'cases'
    if not cases.is_dir():
        return None
    target = Path(case_dir).resolve()
    try:
        scout_dirs = sorted((p for p in cases.iterdir()
                             if p.is_dir() and p.name.startswith('scout-')),
                            key=lambda p: p.stat().st_mtime, reverse=True)
    except OSError:
        return None
    for scout_dir in scout_dirs:
        handoff = scout_dir / 'handoff.json'
        if not handoff.is_file():
            continue
        try:
            data = json.loads(handoff.read_text(encoding='utf-8'))
        except (OSError, ValueError):
            continue
        selected = data.get('selected')
        if not isinstance(selected, dict):
            continue
        for key in ('research_case_dir', 'research_workspace'):
            named = selected.get(key)
            if not isinstance(named, str):
                continue
            # Handoffs use both a bare path and a "dir:<path>" workspace spec.
            cleaned = named.strip()
            if cleaned.startswith('dir:'):
                cleaned = cleaned[4:]
            try:
                if Path(cleaned).resolve() == target:
                    return handoff
            except OSError:
                continue
    return None


def record_grantless_selections(workspace=WORKSPACE, limit=10):
    """Name the selections the scout made for programs that grant no active testing.

    The scout is told to prefer programs whose policy authorizes testing origins, but a model can
    pick a program whose grant file does not exist. The card it creates is then blocked by the
    live-surface gate minutes later, which is correct but silent: the owner never learns that a
    target was chosen and dropped. This records both the decision and the reason, so the digest can
    say "three selections parked for want of a grant" instead of nothing.

    Returns the list of programs newly parked.
    """
    import active_testing_grant
    state = Path(workspace) / 'state'
    parked_path = state / 'parked-selections.json'
    try:
        parked = json.loads(parked_path.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        parked = {}
    entries = parked.get('programs') or {}
    added = []
    handoffs = sorted((Path(workspace) / 'cases').glob('scout-*/handoff.json'),
                      key=lambda p: p.stat().st_mtime, reverse=True)[:limit]
    live = re.compile(r'https?://|\bGET\b|\bHEAD\b|unauthenticated', re.I)
    for path in handoffs:
        try:
            handoff = json.loads(path.read_text(encoding='utf-8'))
        except (OSError, ValueError):
            continue
        selected = handoff.get('selected') or {}
        program = str(selected.get('program') or '').strip().lower()
        if not program:
            continue
        text = ' '.join(str(selected.get(k) or '') for k in ('asset', 'target', 'targets', 'reason', 'surface'))
        if not live.search(text):
            continue
        if active_testing_grant.has_grant(program, workspace=workspace):
            continue
        if program in entries:
            continue
        entries[program] = {'first_seen': time.strftime('%Y-%m-%dT%H:%M:%S'),
                            'scout_case': path.parent.name,
                            'reason': 'live host selection with no active-testing grant'}
        marker = Path(workspace) / 'cases' / str(handoff.get('research_case') or '') / 'NO-ACTIVE-TESTING-GRANT'
        try:
            if marker.parent.is_dir():
                marker.write_text(entries[program]['reason'] + '\n', encoding='utf-8')
        except OSError:
            pass
        added.append(program)
    if added:
        try:
            state.mkdir(parents=True, exist_ok=True)
            parked_path.write_text(json.dumps({'programs': entries}, indent=1), encoding='utf-8')
        except OSError:
            pass
    return added


def publish_researcher_scope(case_dir, workspace=WORKSPACE):
    """Derive the researcher's own scope for a case and install it on the researcher proxy.

    The researcher must not inherit the Scout's scope (source-only, pinned to the directory
    host) and must not run with none (which would 403 everything). Its scope is derived from the
    handoff and written to the case directory, then copied to the researcher proxy's live
    ``scope.json`` so the proxy enforces it.

    The handoff lives in the SCOUT's case directory, not the research one: the Scout writes
    ``handoff.json`` beside itself and names the research directory it wants created. Looking
    only inside ``case_dir`` therefore never found a handoff, so no scope was ever published for
    a Scout-created research card and the researcher ran against whatever program was published
    last (a PortSwigger run was denied every GitHub host because the live scope still said
    Basecamp). Fall back to the most recent scout handoff that names this research directory.

    Returns ``(ok, message)``. Never raises: a case with no selection simply has no researcher
    scope, which is correct.
    """
    import shutil
    case_dir = Path(case_dir)
    handoff_path = case_dir / 'handoff.json'
    if not handoff_path.is_file():
        handoff_path = _scout_handoff_for(case_dir, Path(workspace))
    if handoff_path is None or not handoff_path.is_file():
        return False, 'no handoff.json; no researcher scope'
    try:
        handoff = json.loads(handoff_path.read_text(encoding='utf-8'))
        # write_researcher_scope reads a sibling scope.json from the case directory it writes
        # into, but the handoff (and its scope.json) live in the SCOUT's case directory. Pass
        # the scout's scope explicitly so verified_at is found where the Scout recorded it.
        sibling_scope = _read_scope_beside(handoff_path)
        path = researcher_scope.write_researcher_scope(
            case_dir, handoff, scope=sibling_scope, workspace=Path(workspace))
    except (OSError, ValueError, researcher_scope.ScopeDerivationError) as exc:
        return False, f'no researcher scope: {exc}'
    # A program may mandate a header as a condition of its safe harbour (CLEAR requires
    # X-Bug-Bounty). Kept as a per-program file beside the workspace rather than in the handoff,
    # so it survives scope regeneration -- which now happens on every run, because grants expire
    # and the provisioner re-derives the scope to refresh them.
    try:
        written = json.loads(Path(path).read_text(encoding='utf-8'))
    except (OSError, ValueError):
        written = None
    if isinstance(written, dict):
        program = str(written.get('program_name') or '').strip().lower()
        header_file = Path(workspace) / 'state' / 'required-headers' / f'{program}.json'
        if program and header_file.is_file():
            try:
                headers = json.loads(header_file.read_text(encoding='utf-8'))
                if isinstance(headers, dict) and headers:
                    written['required_headers'] = headers
                    Path(path).write_text(json.dumps(written, indent=2), encoding='utf-8')
            except (OSError, ValueError):
                pass
    live = Path(workspace) / 'state' / 'researcher-proxy' / 'scope.json'
    try:
        shutil.copyfile(path, live)
    except OSError as exc:
        return False, f'wrote {path} but could not publish it: {exc}'
    return True, f'researcher scope -> {live}'


def settled_programs(workspace=WORKSPACE):
    """Programs already audited to completion, so the Scout does not re-select them.

    A Scout run created a research card for Basecamp before checking that the researcher had
    already audited the identical pinned commits an hour earlier and falsified every hypothesis.
    ``open_leads`` only carries *open* work, so a fully-settled program looked brand new.
    Returns ``{handle: {"refs": [...], "case": name}}``.
    """
    workspace = Path(workspace)
    cases = workspace / 'cases'
    if not cases.is_dir():
        return {}
    settled = {}
    for case_dir in sorted((p for p in cases.iterdir()
                            if p.is_dir() and p.name.startswith('research-')),
                           key=lambda p: p.stat().st_mtime, reverse=True)[:40]:
        ledger = case_dir / 'ledger.md'
        if not ledger.is_file():
            continue
        try:
            import lead_carry
            parsed = lead_carry.parse_ledger(ledger)
        except Exception:  # noqa: BLE001
            continue
        hypotheses = parsed.get('hypotheses') or []
        if not hypotheses:
            continue
        # Settled means nothing is still open.
        if lead_carry.untested(parsed):
            continue
        handle = case_dir.name[len('research-'):]
        handoff = case_dir / 'handoff.json'
        refs = []
        if handoff.is_file():
            try:
                data = json.loads(handoff.read_text(encoding='utf-8'))
                for asset in data.get('source_assets') or []:
                    if isinstance(asset, dict) and asset.get('ref'):
                        refs.append(str(asset['ref']))
            except (OSError, ValueError):
                pass
        settled.setdefault(handle, {'refs': sorted(set(refs)), 'case': case_dir.name})
    return settled


def publish_active_research_scope(workspace=WORKSPACE, runner=subprocess.run, limit=10):
    """Publish the researcher proxy's scope for whichever research card is about to run.

    The live researcher scope is a single file, and it was only ever written from a Scout
    handoff. A research card created directly by the Scout therefore ran against whatever
    program was published last -- a Phabricator run hit Basecamp's scope and got blanket 403s.
    Each tick, publish the scope for the most recent active research card.
    """
    workspace = Path(workspace)
    cases = workspace / 'cases'
    if not cases.is_dir():
        return None, 'no cases directory'
    active = []
    for status in ('running', 'ready'):
        listing = _kanban_json(['hermes', 'kanban', '--board', BOARD, 'list',
                                '--status', status, '--json'], runner)
        rows = listing if isinstance(listing, list) else (
            listing.get('tasks') if isinstance(listing, dict) else None)
        if isinstance(rows, list):
            active.extend(rows)
    for row in active[:limit]:
        if not isinstance(row, dict):
            continue
        path = row.get('workspace_path')
        if not isinstance(path, str):
            continue
        case_dir = Path(path)
        if not case_dir.name.startswith('research-') or not case_dir.is_dir():
            continue
        ok, message = publish_researcher_scope(case_dir, workspace)
        if ok:
            return case_dir.name, message
    return None, 'no active research card with a publishable scope'


def block_orphan_research_cards(workspace=WORKSPACE, runner=subprocess.run, limit=10):
    """Block research cards that duplicate work already settled on disk.

    A Scout worker can only block its own card, so a duplicate it created before checking
    history sits in ``ready`` and dispatches. The tick runs on the host and can block it.
    Returns ``[(card_id, blocked, message), ...]``.
    """
    workspace = Path(workspace)
    settled = settled_programs(workspace)
    if not settled:
        return []
    results = []
    for status in ('ready', 'running'):
        listing = _kanban_json(['hermes', 'kanban', '--board', BOARD, 'list',
                                '--status', status, '--json'], runner)
        rows = listing if isinstance(listing, list) else (
            listing.get('tasks') if isinstance(listing, dict) else None)
        if not isinstance(rows, list):
            continue
        for row in rows[:limit]:
            if not isinstance(row, dict):
                continue
            card_id = row.get('id')
            path = row.get('workspace_path')
            if not isinstance(card_id, str) or not isinstance(path, str):
                continue
            case_dir = Path(path)
            if not case_dir.name.startswith('research-'):
                continue
            handle = case_dir.name[len('research-'):]
            info = settled.get(handle)
            if not info:
                continue
            # Only block when the card is not itself the case that did the settling.
            if case_dir.name == info['case']:
                continue
            message = (f'duplicate: {handle} already settled in {info["case"]} '
                       f'(all hypotheses closed). Not re-running.')
            _kanban_json(['hermes', 'kanban', '--board', BOARD, 'block', card_id, message], runner)
            results.append((card_id, True, message))
    return results


def _card_for_case(case_dir, runner):
    """The existing card bound to ``case_dir``, or None.

    ``kanban list --json`` does not expose the idempotency key, so the case directory is the
    usable identity: one card per hour owns one ``cases/scout-<hour>`` directory. Returns None
    when the board cannot be read, which makes the caller create a fresh card rather than reuse
    an unknown one.
    """
    listing = _kanban_json(['hermes', 'kanban', '--board', BOARD, 'list', '--json'], runner)
    if isinstance(listing, list):
        rows = listing
    elif isinstance(listing, dict):
        rows = listing.get('tasks')
    else:
        return None
    if not isinstance(rows, list):
        return None
    wanted = str(Path(case_dir))
    for row in rows:
        if isinstance(row, dict) and row.get('workspace_path') == wanted:
            return row
    return None


def build_command(when, workspace=WORKSPACE, dispatchable=False, key_suffix='', body=None):
    """The ``hermes kanban create`` argv for one tick.

    ``dispatchable=False`` (default) creates the card ``blocked``: inert, never picked up. Only an
    explicit opt-in omits ``--initial-status``, which lets Hermes create the card in its default
    ``ready`` state -- a card the dispatcher will run.
    """
    argv = ['hermes', 'kanban', '--board', BOARD, 'create',
            'Hourly public program scouting', '--assignee', ASSIGNEE,
            '--workspace', f'dir:{scout_workspace(when, workspace)}',
            '--idempotency-key', tick_key(when) + key_suffix, '--max-runtime', '3h',
            '--max-retries', '3']
    if not dispatchable:
        argv += ['--initial-status', 'blocked']
    argv += ['--json', '--body', body if body is not None else BODY]
    return argv


def _run(args, runner):
    result = runner(args, capture_output=True, text=True, timeout=45, check=True)
    return json.loads(result.stdout)


def write_state(path, record):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix='.tick-')
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as handle:
            json.dump(record, handle, sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def dispatch_enabled(flag=DISPATCH_FLAG):
    """True only when the owner has written the exact word ``enabled`` to the flag file.

    Any read error, missing file, or other content means dispatch stays off: a broken flag must
    never silently enable live dispatch.
    """
    try:
        return flag.read_text(encoding='utf-8').strip() == 'enabled'
    except (OSError, ValueError):
        return False


def _kanban_json(args, runner):
    """Run a kanban command that emits JSON and return the parsed object, or None."""
    try:
        result = runner(args, capture_output=True, text=True, timeout=120, check=True)
    except (subprocess.SubprocessError, OSError):
        return None
    try:
        return json.loads(result.stdout)
    except (TypeError, ValueError):
        return None


def check_research_workspaces(workspace=WORKSPACE, runner=subprocess.run, limit=10):
    """Block research cards whose workspace is a sandbox path instead of a host path.

    The Scout runs inside a sandbox where /workspace is bound to its own case directory. If it
    names a research card's workspace as /workspace/cases/research-<program>, that string is
    meaningless to the dispatcher: the researcher gets its own sandbox where /workspace is bound
    to whatever host directory the card names. A sandbox path therefore binds nothing, and the
    researcher's findings land nowhere the pipeline can find them.

    The card body warns about this, but a warning is not a gate. This sweep is: any research card
    still pending that names a sandbox path is blocked with an explanation, so the failure is
    visible on the board instead of silently producing a lost run.

    Returns ``[(card_id, ok, message), ...]``.
    """
    workspace = Path(workspace)
    results = []
    seen = set()
    for status in ('ready', 'running', 'todo'):
        listing = _kanban_json(['hermes', 'kanban', '--board', BOARD, 'list',
                                '--status', status, '--json'], runner)
        if isinstance(listing, list):
            rows = listing
        elif isinstance(listing, dict):
            rows = listing.get('tasks')
        else:
            continue
        if not isinstance(rows, list):
            continue
        for row in rows[:limit]:
            if not isinstance(row, dict):
                continue
            card_id = row.get('id')
            path = row.get('workspace_path')
            if not isinstance(card_id, str) or not isinstance(path, str):
                continue
            if card_id in seen:
                continue
            seen.add(card_id)
            case_dir = Path(path)
            # A sandbox path is checked FIRST: it cannot be resolved against the host workspace,
            # so the usual "is this a case dir we own" filter would silently skip it -- which is
            # exactly the bug this guard exists to catch.
            if path.startswith('/workspace'):
                _kanban_json(['hermes', 'kanban', '--board', BOARD, 'block', card_id,
                              f'research workspace invalid: {path!r} is a sandbox path; the '
                              f'dispatcher needs the host path (e.g. '
                              f'{workspace}/cases/{case_dir.name})'], runner)
                results.append((card_id, False,
                                f'workspace {path!r} is a sandbox path; the dispatcher needs the '
                                f'host path (e.g. {workspace}/cases/{case_dir.name})'))
                continue
            # Only research cards this pipeline owns.
            if case_dir.parent != workspace / 'cases' or not case_dir.name.startswith('research-'):
                continue
            problem = None
            if not case_dir.is_dir():
                problem = f'workspace {path!r} does not exist on the host'
            if problem:
                _kanban_json(['hermes', 'kanban', '--board', BOARD, 'block', card_id,
                              f'research workspace invalid: {problem}'], runner)
                results.append((card_id, False, problem))
            else:
                results.append((card_id, True, f'workspace ok: {path}'))
    return results


# A program can pay well and still pay nothing for application logic in its own code: Elastic moved
# its product rows out of scope on 2026-09-21 and its only source-shaped eligible row is SLSA build
# integrity. The cash screen cannot see that, so a source case got built there and died unpayable.
SOURCE_COVERED = 'covered'
SOURCE_SUPPLY_ONLY = 'supply-only'
SOURCE_NOT_NAMED = 'not-named'
SOURCE_NOT_PAYING = 'not-paying'
SOURCE_UNVERIFIED = 'unverified'
APP_LOGIC_CACHE_TTL_S = 7 * 24 * 3600
APP_LOGIC_SCREEN_LIMIT = 20


def classify_source_payability(info):
    """(state, reason) for whether a program pays for application logic in its own source.

    Four states, because two would lie in both directions. ``covered`` is the only state a source
    case can stand on. ``supply-only`` is the Elastic shape: an eligible source row exists but it is
    SLSA build integrity, so a logic finding there cannot pay. ``not-named`` means the structured
    scopes name no source at all -- unproven, not disproven, since a program may cover repositories
    in its policy text without a structured row; treating that as payable is how the wrong case gets
    built, and treating it as impossible starves the lane. ``not-paying`` means no bounties.
    """
    handle = info.get('handle') or 'program'
    if info.get('offers_bounties') is False:
        return SOURCE_NOT_PAYING, f'{handle} does not offer bounties'
    rows = [r for r in info.get('rows') or [] if r.get('eligible_for_bounty') is True]
    if not rows:
        return SOURCE_NOT_PAYING, f'{handle} has no bounty-eligible asset row'

    def blob(row):
        return ' '.join(str(row.get(k) or '') for k in ('asset_identifier', 'asset_type')).lower()

    source_rows = [r for r in rows if re.search(r'source|code|supply|package|github', blob(r))]
    if not source_rows:
        kinds = sorted({str(r.get('asset_type')) for r in rows})
        return SOURCE_NOT_NAMED, f'{handle} structured scopes name no source row (eligible: {kinds})'
    supply_only = all(h1_scope.SUPPLY_ONLY.search(
        str(r.get('instruction') or r.get('asset_identifier') or ''))
        for r in source_rows)
    if supply_only:
        return SOURCE_SUPPLY_ONLY, (f'{handle} covers source only under its SLSA supply-chain row '
                                    f'({source_rows[0].get("asset_identifier")!r}); '
                                    f'build/dependency integrity, not application logic')
    return SOURCE_COVERED, f'{handle} covers source via {source_rows[0].get("asset_identifier")!r}'


def app_logic_verdicts(handles, workspace=WORKSPACE, ttl=APP_LOGIC_CACHE_TTL_S, lookup=None):
    """{handle: {'state': str, 'reason': str}} -- how payability of a source case looks here.

    ``program_discovery`` answers "does this program pay at all". It cannot answer "does it pay for
    an application-logic finding in its source", and that gap is what let the Elastic case get built.

    A failed lookup is ``unverified`` and is never cached: a transient error must be retried next
    tick, not pinned for a week. ``lookup`` is injectable so tests never reach the network.
    """
    if lookup is None:
        sys.path.insert(0, str(Path(__file__).resolve().parent / 'scripts'))
        import h1_scope

        def lookup(handle):
            return classify_source_payability(h1_scope.program(handle))

    cache_path = Path(workspace) / 'state' / 'app-logic-eligibility.json'
    try:
        cache = json.loads(cache_path.read_text(encoding='utf-8'))
        if not isinstance(cache, dict):
            cache = {}
    except (OSError, ValueError):
        cache = {}

    now = time.time()
    out = {}
    changed = False
    for handle in handles:
        record = cache.get(handle)
        if (isinstance(record, dict) and record.get('state')
                and now - float(record.get('checked_at') or 0) < ttl):
            out[handle] = {'state': record['state'], 'reason': record.get('reason', '')}
            continue
        try:
            state, why = lookup(handle)
        except Exception as exc:  # noqa: BLE001 -- a failed screen must not stop the tick
            # Not cached: a transient failure should be retried next tick, not pinned for a week.
            out[handle] = {'state': SOURCE_UNVERIFIED, 'reason': f'screen error: {type(exc).__name__}'}
            continue
        state = state if state in (SOURCE_COVERED, SOURCE_SUPPLY_ONLY, SOURCE_NOT_NAMED,
                                   SOURCE_NOT_PAYING) else SOURCE_UNVERIFIED
        record = {'state': state, 'reason': str(why), 'checked_at': now}
        cache[handle] = record
        changed = True
        out[handle] = {'state': state, 'reason': record['reason']}

    if changed:
        try:
            cache_path.parent.mkdir(parents=True, exist_ok=True)
            cache_path.write_text(json.dumps(cache, indent=1), encoding='utf-8')
        except OSError:
            pass
    return out


def annotate_app_logic(ranked, verdicts):
    """Copy of ``ranked`` with the app-logic verdict attached. Order is untouched.

    Attached rather than filtered: the ranking rule owns selection order, and dropping rows here
    would hide programs from the Scout that a live-surface case may still legitimately use.
    """
    out = []
    for row in ranked:
        if not isinstance(row, dict):
            continue
        entry = dict(row)
        verdict = verdicts.get(str(row.get('handle') or '')) or {}
        state = verdict.get('state') or SOURCE_UNVERIFIED
        entry['source_payability'] = state
        entry['app_logic_source_eligible'] = (True if state == SOURCE_COVERED
                                              else False if state == SOURCE_SUPPLY_ONLY
                                              else None)
        entry['app_logic_reason'] = verdict.get('reason', '')
        out.append(entry)
    return out


def discover_programs(case_dir, workspace=WORKSPACE, limit=600, letters=None):
    """Enumerate the public directory and pre-screen it, writing a shortlist into the case dir.

    The Scout used to be told that ``offers_bounties`` means cash. It does not: Nextcloud reports
    true while its policy suspends payment. Screening runs here, on the host, so the Scout starts
    from programs that demonstrably pay, and the full rejection reasons are on disk for the run to
    record.

    Returns ``(shortlist_path, eligible, rejected, errors)``; ``shortlist_path`` is None when
    discovery could not run at all.
    """
    case_dir = Path(case_dir)
    try:
        import program_discovery
    except ImportError:
        return None, [], [], ['program_discovery import failed']
    sys.path.insert(0, str(Path(__file__).resolve().parent / 'scripts'))
    try:
        import program_discovery
    except ImportError:
        return None, [], [], ['program_discovery unavailable']

    socket_path = os.environ.get('HERMES_SCOUT_PROXY_SOCKET',
                                 str(workspace / 'state/scout-proxy/run/proxy.sock'))

    def fetch(url):
        import scope_client
        old = os.environ.get('HERMES_SCOPE_PROXY_SOCKET')
        os.environ['HERMES_SCOPE_PROXY_SOCKET'] = socket_path
        try:
            status, _headers, body = scope_client.get(url)
        finally:
            if old is None:
                os.environ.pop('HERMES_SCOPE_PROXY_SOCKET', None)
            else:
                os.environ['HERMES_SCOPE_PROXY_SOCKET'] = old
        return body.decode('utf-8', 'replace')

    # The handle list changes rarely, so it is cached too: re-reading 26 shards every hour costs
    # minutes for no new information.
    handles_cache = workspace / 'state' / 'program_handles.json'
    handles = []
    if handles_cache.is_file():
        try:
            handles = json.loads(handles_cache.read_text(encoding='utf-8'))
        except (OSError, ValueError):
            handles = []
    errors = []
    if not handles:
        handles, errors = program_discovery.enumerate_handles(
            fetch, letters=letters or 'abcdefghijklmnopqrstuvwxyz')
        if handles:
            handles_cache.parent.mkdir(parents=True, exist_ok=True)
            handles_cache.write_text(json.dumps(handles), encoding='utf-8')
    if not handles:
        return None, [], [], errors or ['no handles enumerated']

    # Screening is incremental: a full sweep is ~13 hours at the enforced 1 rps floor, so each
    # tick screens a bounded batch and the cache accumulates across runs.
    cache_path = workspace / 'state' / 'program_cache.json'
    cache = program_discovery.load_cache(cache_path)
    newly = program_discovery.screen_batch(handles, fetch, cache, batch=limit, workers=8)
    program_discovery.save_cache(cache_path, cache)

    # A stable ranked list means the same program tops it every hour, so the Scout re-selects it and
    # the pipeline spins on one vendor. Vercel was picked on nine of twelve consecutive ticks this
    # way, producing nine zero-finding runs. Deprioritise anything already researched recently.
    ranked = program_discovery.shortlist_from_cache(
        cache, recent=recently_researched(workspace))
    # Second screen, host side: a source audit is only worth building on a program that pays for
    # application logic in its own code. Bounded to the top slice of source-carrying programs so a
    # tick pays for a handful of uncached lookups and then reuses them for a week.
    source_candidates = [r['handle'] for r in ranked
                         if isinstance(r, dict) and r.get('has_source')][:APP_LOGIC_SCREEN_LIMIT]
    app_logic = app_logic_verdicts(source_candidates, workspace)
    ranked = annotate_app_logic(ranked, app_logic)
    rejected = [{'handle': h, 'reason': e.get('reason', '')}
                for h, e in cache.items() if not e.get('eligible')]

    shortlist = case_dir / 'program_shortlist.json'
    # The first 200 rejections in cache order are mostly programs whose HackerOne page returned
    # no submission_state -- unparseable records, not screened ones. Showing only those made the
    # shortlist look like no policy screening had happened, and a Scout correctly refused to
    # build on a premise it could see was false. Publish aggregate counts plus a sample weighted
    # toward the policy decisions, which are the ones a Scout needs to reason about.
    import collections

    def _reason_kind(reason):
        text = reason.split(':', 1)[1].strip() if ':' in reason else reason
        for needle, kind in (
            ('submission_state', 'not-open'),
            ('rejects submissions', 'rejecting'),
            ('offers_bounties', 'no-bounty-flag'),
            ('policy disclaims cash', 'policy-disclaims-cash'),
            ('resolved_report_count', 'no-payout-history'),
            ('fetch/parse failed', 'unparseable'),
        ):
            if needle in text:
                return kind
        return 'other'

    summary = collections.Counter(_reason_kind(r.get('reason', '')) for r in rejected)
    policy_rejections = [r for r in rejected
                         if _reason_kind(r.get('reason', '')) in ('policy-disclaims-cash', 'no-bounty-flag')]
    other_rejections = [r for r in rejected
                        if _reason_kind(r.get('reason', '')) in ('not-open', 'unparseable', 'rejecting')]
    sample = policy_rejections[:60] + other_rejections[:40]

    shortlist.write_text(json.dumps({
        'enumerated': len(handles),
        'screened_total': len(cache),
        'screened_this_tick': newly,
        'eligible': ranked,
        'app_logic_screened': len(app_logic),
        'app_logic_note': ('source_payability is the host screen for whether the program pays for '
                           'an application-logic finding in its own source: covered / supply-only '
                           '(build integrity only -- cannot pay for logic) / not-named (structured '
                           'scopes name no source; unproven) / unverified (lookup failed). '
                           'app_logic_source_eligible is true only for covered and false only for '
                           'supply-only; null is not a pass.'),
        'rejected_total': len(rejected),
        'rejected_by_reason': dict(summary.most_common()),
        'rejected': sample,
        'rejected_note': ('rejected lists a sample weighted toward policy decisions, not the '
                          'first N in cache order; rejected_by_reason carries the full counts. '
                          'not-open/unparseable means the HackerOne page returned no usable '
                          'record -- that is not a policy judgement.'),
        'errors': errors,
    }, indent=2), encoding='utf-8')
    return shortlist, ranked, rejected, errors


def ensure_research_workspaces(workspace=WORKSPACE):
    """Create research case dirs that a Scout run named but could not create itself.

    The Scout's sandbox binds only its own case directory, so ``mkdir`` on a sibling research
    path fails with a read-only filesystem. A run that found a qualifying program then blocked
    with "cannot create the mandated HOST research workspace" -- correct behaviour, but the tick
    can do it on the host. Returns the paths created.
    """
    workspace = Path(workspace)
    cases = workspace / 'cases'
    if not cases.is_dir():
        return []
    created = []
    for case_dir in sorted((p for p in cases.iterdir()
                            if p.is_dir() and p.name.startswith('scout-')),
                           key=lambda p: p.stat().st_mtime, reverse=True)[:12]:
        handoff = case_dir / 'handoff.json'
        if not handoff.is_file():
            continue
        try:
            data = json.loads(handoff.read_text(encoding='utf-8'))
        except (OSError, ValueError):
            continue
        targets = []
        for key in ('research_workspace', 'research_case', 'research_dir',
                    'research_case_dir'):
            value = data.get(key)
            if isinstance(value, str) and value.strip():
                targets.append(value.strip())
        selected = data.get('selected') or {}
        if isinstance(selected, dict):
            for key in ('research_workspace', 'research_case_dir'):
                value = selected.get(key)
                if isinstance(value, str) and value.strip():
                    targets.append(value.strip())
        for target in targets:
            target = target[4:] if target.startswith('dir:') else target
            path = Path(target)
            if not path.is_absolute():
                path = workspace / path
            if path.is_dir():
                continue
            try:
                path.mkdir(parents=True, exist_ok=True)
                created.append(str(path))
            except OSError:
                pass
    return created


def ensure_research_helpers(workspace=WORKSPACE):
    """Install the egress helper into every research case dir that lacks it.

    ``fetch.py`` imports ``scope_client``, but only Scout case dirs used to receive both. Every
    researcher run therefore hit ``ModuleNotFoundError`` and hand-wrote its own client, burning
    minutes of a 90-minute budget on plumbing. This sweep is idempotent and runs each tick.
    """
    workspace = Path(workspace)
    cases = workspace / 'cases'
    if not cases.is_dir():
        return []
    fixed = []
    for case_dir in cases.iterdir():
        if not case_dir.is_dir() or not case_dir.name.startswith('research-'):
            continue
        if (case_dir / 'scope_client.py').is_file():
            continue
        installed = install_fetch_helper(case_dir, workspace)
        if installed:
            fixed.append((case_dir.name, installed))
    return fixed


def relay_lead_settlement(workspace=WORKSPACE, runner=subprocess.run, limit=10):
    """Copy a Scout run's lead_settlement.md into the research case dir the run created.

    The Scout's sandbox binds ONLY its own case directory, so it physically cannot write into a
    sibling research directory -- the instruction to do so is unsatisfiable, and a Scout that
    reported it "can't write there" was correct. The tick runs on the host, so it can do the copy
    after the fact. Without this the researcher re-derives work the Scout already settled.

    Returns ``[(card_id, copied, message), ...]``.
    """
    workspace = Path(workspace)
    results = []
    cases = workspace / 'cases'
    if not cases.is_dir():
        return results
    for case_dir in sorted((p for p in cases.iterdir()
                            if p.is_dir() and p.name.startswith('scout-')),
                           key=lambda p: p.stat().st_mtime, reverse=True)[:limit]:
        settlement = case_dir / 'lead_settlement.md'
        if not settlement.is_file():
            continue
        handoff = case_dir / 'handoff.json'
        if not handoff.is_file():
            continue
        try:
            data = json.loads(handoff.read_text(encoding='utf-8'))
        except (OSError, ValueError):
            continue
        # Find the research case dir this run named, if any.
        targets = []
        for key in ('research_workspace', 'research_case', 'research_dir'):
            value = data.get(key)
            if isinstance(value, str) and value.strip():
                targets.append(value.strip())
        for card in data.get('research_cards') or []:
            if isinstance(card, dict):
                value = card.get('workspace') or card.get('workspace_path')
                if isinstance(value, str) and value.strip():
                    targets.append(value.strip())
        for target in targets:
            target = target[4:] if target.startswith('dir:') else target
            dest_dir = Path(target)
            if not dest_dir.is_absolute():
                dest_dir = workspace / dest_dir
            if not dest_dir.is_dir():
                results.append((case_dir.name, False, f'target {dest_dir} does not exist'))
                continue
            # A research card's workspace gets fetch.py from the Scout but not scope_client.py,
            # which fetch.py imports -- so every researcher run hit ModuleNotFoundError and
            # hand-wrote its own client. Install both.
            try:
                install_fetch_helper(dest_dir, workspace)
            except Exception:  # noqa: BLE001 - a copy failure must not stop the relay
                pass
            dest = dest_dir / 'lead_settlement.md'
            import shutil
            try:
                if dest.is_file() and dest.read_bytes() == settlement.read_bytes():
                    results.append((case_dir.name, True, f'already present in {dest_dir.name}'))
                    continue
                shutil.copyfile(settlement, dest)
                results.append((case_dir.name, True, f'copied to {dest_dir.name}'))
            except OSError as exc:
                results.append((case_dir.name, False, f'copy failed: {exc}'))
    return results


def enforce_handoffs(workspace=WORKSPACE, runner=subprocess.run, limit=10):
    """Verify recently finished Scout cards and BLOCK the ones with no valid handoff.

    A Scout run that selected a program but left no ``handoff.json`` is a failed run. This pass
    makes that visible instead of leaving the card looking successful.

    Note the limit of what the kernel allows: a card that has already reached ``done`` cannot be
    moved back (``kanban block`` refuses it), so this sweep can only act on cards that are still
    ``ready`` or ``running``. The real gate is :func:`gate_next_card`, which refuses to promote a
    new card while the previous run's handoff is missing.

    Returns ``[(card_id, ok, message), ...]`` for the cards examined.
    """
    workspace = Path(workspace)
    results = []
    for status in ('ready', 'running'):
        listing = _kanban_json(['hermes', 'kanban', '--board', BOARD, 'list',
                                '--status', status, '--json'], runner)
        # `list --json` emits a bare array; accept an object with a `tasks` key too, so a future
        # CLI shape change does not silently disable enforcement.
        if isinstance(listing, list):
            rows = listing
        elif isinstance(listing, dict):
            rows = listing.get('tasks')
        else:
            continue
        if not isinstance(rows, list):
            continue
        for row in rows[:limit]:
            if not isinstance(row, dict):
                continue
            card_id = row.get('id')
            path = row.get('workspace_path')
            if not isinstance(card_id, str) or not isinstance(path, str):
                continue
            case_dir = Path(path)
            # Only cards this script created, in a case directory it owns.
            if case_dir.parent != workspace / 'cases' or not case_dir.name.startswith('scout-'):
                continue
            # A card that has not run yet has no handoff by definition. Blocking it here raced
            # the tick's own output: enforce_handoffs runs before the new card is created, sees
            # the fresh `ready` card, finds no handoff.json, and blocks the run it was about to
            # dispatch. Only judge a card that has actually been claimed.
            if row.get('status') == 'ready' and not (case_dir / 'handoff.json').exists():
                continue
            ok, message = scout_handoff.verify_or_explain(case_dir, case_dir.name)
            if not ok:
                _kanban_json(['hermes', 'kanban', '--board', BOARD, 'block', card_id,
                              f'handoff contract not met: {message}'], runner)
            else:
                # The run is valid: give the researcher its own scope for this case. The scope
                # belongs in the RESEARCH directory the handoff names, not in the scout case dir
                # -- the researcher reads its own workspace, and publishing into the scout dir
                # left the live proxy on the previous program's scope.
                research_dir = _research_dir_from(case_dir, workspace)
                publish_researcher_scope(research_dir or case_dir, workspace)
            results.append((card_id, ok, message))
    return results


def _research_dir_from(scout_case_dir, workspace):
    """The research case directory a scout handoff names, or ``None`` when it names none."""
    handoff = Path(scout_case_dir) / 'handoff.json'
    if not handoff.is_file():
        return None
    try:
        data = json.loads(handoff.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return None
    selected = data.get('selected')
    if not isinstance(selected, dict):
        return None
    for key in ('research_case_dir', 'research_workspace'):
        named = selected.get(key)
        if isinstance(named, str) and named.strip():
            cleaned = named.strip()
            if cleaned.startswith('dir:'):
                cleaned = cleaned[4:]
            path = Path(cleaned)
            if not path.is_absolute():
                path = Path(workspace) / path
            return path
    return None


# Block kinds a retry cannot clear: the board is waiting on a human or on a change to the world
# (a case directory that was never mounted, a grant that was never given). Re-running one of
# these burns a worker run and blocks again -- that loop spent two reviewer runs proving the same
# unmounted case was still unmounted.
NON_RETRYABLE_BLOCKS = ('capability', 'needs_input')

# Failure text that means the dispatch path broke rather than the card: a provider with no
# credentials, an owner that was draining, a worker that died at spawn. Those are worth exactly
# one retry once the same profile has completed a later run. Without this rule a card blocked by
# a credentials blip sits on the board forever, because a recorded error is otherwise treated as
# "a human must read it" and nothing ever clears it.
INFRA_FAILURE_MARKERS = (
    'managed worker lost', 'managed_worker_failed', 'worker lost',
    'kanban owner refused', 'kanban execution unknown', 'claim refused',
    'runtime_draining', 'no usable credentials', 'missing_api_key',
)


def _block_kinds(card_ids, workspace=WORKSPACE):
    """{card_id: block_kind} straight from the board database.

    ``kanban list --json`` and ``kanban show --json`` both omit the typed block reason, so the
    reaper cannot otherwise tell an unmounted case (retrying is pointless) from a transient
    failure (retrying is exactly right). A failed lookup returns {} and the reaper falls back to
    its old behaviour rather than refusing to recover anything.
    """
    ids = [c for c in card_ids if isinstance(c, str) and c]
    if not ids:
        return {}
    try:
        import sqlite3
        try:
            import handoff_guard
            path = handoff_guard.dedicated_db_path(BOARD)
        except Exception:  # noqa: BLE001 - the board layout is stable; the hint is not critical
            path = Path(os.environ.get('HERMES_KANBAN_HOME', str(Path.home() / '.hermes'))) / 'kanban' / 'boards' / BOARD / 'kanban.db'
        con = sqlite3.connect(f'file:{path}?mode=ro', uri=True)
        try:
            marks = ','.join('?' * len(ids))
            rows = con.execute(
                f'SELECT id, block_kind FROM tasks WHERE id IN ({marks})', ids).fetchall()
        finally:
            con.close()
    except Exception:  # noqa: BLE001 - a missing hint must never stop recovery
        return {}
    return {row[0]: (row[1] or '') for row in rows}


def _completions_by_assignee(runner=subprocess.run):
    """{profile: newest completed_at} across the finished cards on the board."""
    listing = _kanban_json(['hermes', 'kanban', '--board', BOARD, 'list',
                            '--status', 'done', '--json'], runner)
    rows = listing if isinstance(listing, list) else (
        listing.get('tasks') if isinstance(listing, dict) else None)
    newest = {}
    if not isinstance(rows, list):
        return newest
    for row in rows:
        if not isinstance(row, dict):
            continue
        who = row.get('assignee')
        try:
            when = float(row.get('completed_at'))
        except (TypeError, ValueError):
            continue
        if isinstance(who, str) and when > newest.get(who, 0.0):
            newest[who] = when
    return newest


# A run still heartbeating this recently proves its profile can start a worker right now.
LIVE_HEARTBEAT_S = 600

# How many crashed runs a card may accumulate before the reaper stops freeing it. Three attempts is
# the dispatcher's own give-up budget; past that the failure is the card, not the plumbing.
MAX_INFRA_RETRIES = 3


def _live_profiles(workspace=WORKSPACE):
    """Profiles with an open run whose heartbeat is fresh -- the dispatch path works for them.

    A completed card is not the only evidence that an outage is over: a profile can be mid-run on
    a later card and obviously working. Without this, a card blocked by a dispatch failure waits
    for the *next* completion even though the profile has been running fine for an hour.
    """
    try:
        import sqlite3
        try:
            import handoff_guard
            path = handoff_guard.dedicated_db_path(BOARD)
        except Exception:  # noqa: BLE001 - same fallback as _block_kinds
            path = Path(os.environ.get('HERMES_KANBAN_HOME', str(Path.home() / '.hermes'))) / 'kanban' / 'boards' / BOARD / 'kanban.db'
        con = sqlite3.connect(f'file:{path}?mode=ro', uri=True)
        try:
            rows = con.execute(
                'SELECT profile, last_heartbeat_at FROM task_runs WHERE ended_at IS NULL').fetchall()
        finally:
            con.close()
    except Exception:  # noqa: BLE001 - no evidence is not the same as a crash
        return set()
    import time as _time
    now = _time.time()
    live = set()
    for profile, heartbeat in rows:
        try:
            fresh = heartbeat is not None and (now - float(heartbeat)) < LIVE_HEARTBEAT_S
        except (TypeError, ValueError):
            fresh = False
        if fresh and isinstance(profile, str):
            live.add(profile)
    return live


def _crash_counts(card_ids, workspace=WORKSPACE):
    """{card_id: number of crashed runs} so the reaper cannot retry a card forever.

    An infrastructure block is retried once the profile looks healthy again, but a card whose
    dispatch fails every single time is not recovering -- it is broken (a stale claim, an unmount,
    an owner that will not admit it). Without a cap the reaper freed such a card every hour and the
    dispatcher crashed it twice, for eighteen hours, on one Sorare card.
    """
    ids = [c for c in card_ids if isinstance(c, str) and c]
    if not ids:
        return {}
    try:
        import sqlite3
        try:
            import handoff_guard
            path = handoff_guard.dedicated_db_path(BOARD)
        except Exception:  # noqa: BLE001
            path = Path(os.environ.get('HERMES_KANBAN_HOME', str(Path.home() / '.hermes'))) / 'kanban' / 'boards' / BOARD / 'kanban.db'
        con = sqlite3.connect(f'file:{path}?mode=ro', uri=True)
        try:
            marks = ','.join('?' * len(ids))
            rows = con.execute(
                f"SELECT task_id, COUNT(*) FROM task_runs "
                f"WHERE status='crashed' AND task_id IN ({marks}) GROUP BY task_id", ids).fetchall()
        finally:
            con.close()
    except Exception:  # noqa: BLE001 - no counter means no cap; the age/recurrence rules still apply
        return {}
    return {row[0]: int(row[1]) for row in rows}


def reap_stale_blocks(workspace=WORKSPACE, runner=subprocess.run, stale_after_s=3600, limit=10):
    """Unblock cards whose block reason no longer applies, so one failure cannot halt the chain.

    ``gate_next_card`` is deliberately fail-closed: a Scout run that leaves no valid handoff stops
    the automation. That is right for one run and wrong for the pipeline, because nothing ever
    clears the block -- one transient failure (a capability probe, a killed worker, a scope race)
    leaves a card blocked forever and every later tick refuses to promote.

    Three rules, in order:

    * a ``capability``/``needs_input`` block is never reaped: the fix is outside the card (mount
      the case, grant the scope), so retrying only costs a run and re-blocks;
    * a card with a recorded error is left alone unless the error is an infrastructure failure
      AND there is evidence the outage is over: the same profile has completed a later card, or
      it is running later work right now (a fresh heartbeat);
    * otherwise a card blocked longer than ``stale_after_s`` with no recorded error is freed, and
      a card that keeps re-blocking is left for a human.

    Returns ``[(card_id, reason)]`` for what it freed.
    """
    import time as _time
    workspace = Path(workspace)
    listing = _kanban_json(['hermes', 'kanban', '--board', BOARD, 'list',
                            '--status', 'blocked', '--json'], runner)
    rows = listing if isinstance(listing, list) else (
        listing.get('tasks') if isinstance(listing, dict) else None)
    if not isinstance(rows, list):
        return []
    now = _time.time()
    ids = [r.get('id') for r in rows if isinstance(r, dict)]
    kinds = _block_kinds(ids, workspace)
    crashes = _crash_counts(ids, workspace)
    completions = None
    live = None
    freed = []
    for row in rows[:limit]:
        if not isinstance(row, dict):
            continue
        card_id = row.get('id')
        if not isinstance(card_id, str):
            continue
        # A typed block that needs the world to change: a human's call, not a timer's.
        if kinds.get(card_id) in NON_RETRYABLE_BLOCKS:
            continue
        # Do not reap the same card forever: a card re-blocked this many times is genuinely stuck.
        try:
            recurrences = int(row.get('block_recurrences') or 0)
        except (TypeError, ValueError):
            recurrences = 0
        if recurrences >= 3:
            continue
        created = row.get('created_at')
        try:
            age = now - float(created)
        except (TypeError, ValueError):
            age = None
        if age is None or age < stale_after_s:
            continue
        reason = f'blocked {int(age // 60)}m with no recorded error'
        error = str(row.get('last_failure_error') or '').lower()
        if error:
            if not any(marker in ' '.join(error.split()) for marker in INFRA_FAILURE_MARKERS):
                continue  # a content failure: a human should read it, not have it retried
            if crashes.get(card_id, 0) >= MAX_INFRA_RETRIES:
                continue  # it has crashed this many times: a human must look, not the timer
            try:
                since = float(row.get('started_at'))
            except (TypeError, ValueError):
                continue
            if completions is None:
                completions = _completions_by_assignee(runner)
            assignee = row.get('assignee')
            recovered = (completions.get(assignee) or 0.0) > since
            if not recovered:
                if live is None:
                    live = _live_profiles(workspace)
                recovered = assignee in live
            if not recovered:
                continue  # nothing of that profile's has run since: the outage may still stand
            reason = f'infrastructure failure, {assignee} has run later work since'
        done = runner(['hermes', 'kanban', '--board', BOARD, 'unblock', card_id],
                      capture_output=True, text=True, timeout=60)
        if getattr(done, 'returncode', 1) == 0:
            freed.append((card_id, reason))
    for card_id, why in freed:
        print(f'reaped stale block {card_id}: {why}')
    return freed


# How far back "already worked" reaches. One day, so a program becomes available again on the next
# cycle rather than being blacklisted forever.
RECENT_HOURS = 24


def recently_researched(workspace=WORKSPACE, hours=RECENT_HOURS):
    """How many research runs each program has absorbed recently, as ``{handle: count}``.

    Counts handoffs, not distinct programs, so nine Vervel ticks count as nine. Read from the Scout
    handoffs rather than the case directory names: ``research-vercel-ai-…`` does not decompose into a
    handle reliably (Vercel ships many SDKs under one program), but the handoff records
    ``selected.program`` exactly.
    """
    cutoff = datetime.now(timezone.utc).timestamp() - hours * 3600
    counts = {}
    for handoff in Path(workspace).glob('cases/scout-*/handoff.json'):
        try:
            if handoff.stat().st_mtime < cutoff:
                continue
            data = json.loads(handoff.read_text(encoding='utf-8'))
        except (OSError, ValueError):
            continue
        selected = data.get('selected') or {}
        program = selected.get('program')
        if isinstance(program, str) and program.strip():
            key = program.strip().lower()
            counts[key] = counts.get(key, 0) + 1
    return counts


def gate_review_verdict(workspace=WORKSPACE, runner=subprocess.run, limit=10):
    """True when the most recently reviewed case carries a real review verdict.

    The mirror of :func:`gate_next_card`, one stage later. A reviewer that marks its card
    ``done`` without recording PASS or REJECT has not reviewed anything, and the board would
    otherwise read "reviewed" to everyone downstream. Cards already ``done`` cannot be moved
    back, so the gate sits in front of promotion instead: no submitter card is created for a
    case whose review has no verdict.

    Cards are only gated when they name a case directory under ``cases/``; a card with no case
    to check is not a review of anything and is skipped.
    """
    workspace = Path(workspace)
    listing = _kanban_json(['hermes', 'kanban', '--board', BOARD, 'list', '--status', 'done',
                            '--json', '--sort', 'completed-desc'], runner)
    if isinstance(listing, list):
        rows = listing
    elif isinstance(listing, dict):
        rows = listing.get('tasks')
    else:
        return False  # cannot read the board: refuse rather than promote blind
    if not isinstance(rows, list):
        return False
    for row in rows[:limit]:
        if not isinstance(row, dict):
            continue
        if row.get('assignee') != 'bounty-reviewer':
            continue
        path = row.get('workspace_path')
        if not isinstance(path, str):
            continue
        case_dir = Path(path)
        if case_dir.parent != workspace / 'cases':
            continue
        ok, _message = review_guard.verify_or_explain(case_dir, case_dir.name)
        return ok
    return True  # no completed review to gate on


def gate_next_card(workspace=WORKSPACE, runner=subprocess.run, limit=10):
    """True when the most recent Scout run produced a valid handoff.

    This is the structural gate: the tick will not promote a new card while the previous run is
    unaccounted for. A missing handoff stops the automation rather than letting it march on and
    pile up unverifiable runs.

    A run still in flight (``running``) is not a failure -- it simply has not finished, so the
    gate opens and the tick proceeds.
    """
    workspace = Path(workspace)
    listing = _kanban_json(['hermes', 'kanban', '--board', BOARD, 'list', '--status', 'done',
                            '--json', '--sort', 'completed-desc'], runner)
    if isinstance(listing, list):
        rows = listing
    elif isinstance(listing, dict):
        rows = listing.get('tasks')
    else:
        # Cannot read the board: refuse rather than promote blind.
        return False
    if not isinstance(rows, list):
        return False
    for row in rows[:limit]:
        if not isinstance(row, dict):
            continue
        path = row.get('workspace_path')
        if not isinstance(path, str):
            continue
        case_dir = Path(path)
        if case_dir.parent != workspace / 'cases' or not case_dir.name.startswith('scout-'):
            continue
        # Only the most recent Scout run is gated on.
        return scout_handoff.verify_or_explain(case_dir, case_dir.name)[0]
    return True  # no previous Scout run to gate on


def tick(when, workspace=WORKSPACE, runner=subprocess.run, dispatchable=None):
    """Return (outcome, card_id), or ('locked', None) if another tick is active.

    ``dispatchable=None`` reads the owner's flag file; an explicit bool overrides it (tests).
    """
    if dispatchable is None:
        dispatchable = dispatch_enabled()
    state_dir = Path(workspace) / 'state'
    state_dir.mkdir(parents=True, exist_ok=True)
    with open(state_dir / 'scout_tick.lock', 'a+') as lock:
        if not _try_lock(lock):
            return 'locked', None
        # Enforce the handoff contract on runs that have already finished, before creating the
        # next card. A run that produced no handoff is blocked, not silently accepted.
        enforced = enforce_handoffs(workspace, runner)
        # The Scout cannot write into a sibling research dir (its sandbox binds only its own
        # case dir), so relay its settlement file to the researcher on the host.
        relay_lead_settlement(workspace, runner)
        # Research dirs need the egress client too; without it every run rebuilds it by hand.
        ensure_research_helpers(workspace)
        # A research card naming a sandbox path would lose the researcher's work; block it now.
        check_research_workspaces(workspace, runner)
        # A Scout cannot block a card it does not own; the tick can, so duplicates it created
        # before checking researcher history never dispatch.
        block_orphan_research_cards(workspace, runner)
        # The live researcher scope is one file; publish it for the card about to run, or it
        # inherits the previous program's scope and 403s everything.
        publish_active_research_scope(workspace, runner)
        # Pre-create research case dirs the Scout named in a previous run. The Scout's sandbox
        # binds only its own case dir, so it cannot mkdir a sibling research dir -- it correctly
        # blocked rather than pretending. The tick runs on the host and can create them.
        ensure_research_workspaces(workspace)
        # Structural gate: if the previous run left no valid handoff, this card is created
        # blocked even when dispatch is enabled. Automation stops on an unaccounted run instead
        # of marching on and piling up unverifiable ones.
        gated = gate_next_card(workspace, runner)
        effective_dispatchable = dispatchable and gated
        # The card names its own case directory, so it must exist before the card is created.
        case_dir = scout_workspace(when, workspace)
        case_dir.mkdir(parents=True, exist_ok=True)
        # Pre-screen the public directory on the host so the Scout starts from programs that
        # demonstrably pay cash, not from offers_bounties (which lies).
        try:
            discover_programs(case_dir, workspace)
        except Exception as exc:  # noqa: BLE001 - discovery must never stop the tick
            (case_dir / 'program_shortlist.json').write_text(
                json.dumps({'error': f'{type(exc).__name__}: {exc}'}), encoding='utf-8')
        # A previous run may have left a stdlib-shadowing module behind; it would crash this
        # worker at startup. Rename rather than delete so the evidence survives.
        for name in shadowing_modules(case_dir):
            try:
                (case_dir / f'{name}.py').rename(case_dir / f'{name}.py.shadowed')
            except OSError:
                pass
        install_fetch_helper(case_dir, workspace)
        # Idempotency is keyed by UTC hour, which is right for "one card per hour" -- but the
        # key alone cannot tell a card that is still pending from one that already finished. A
        # manual run earlier in the hour would otherwise consume the slot and the scheduled run
        # would silently reuse a completed card, never executing. Check the existing card's
        # status first; only reuse it when it has not finished.
        existing = _card_for_case(case_dir, runner)
        # Carry open leads and settled programs from previous runs.
        # Prepend them BEFORE the ~11.5 KB static BODY (and also persist full copies in case_dir)
        # so OMH / Kanban readback truncation (~2-5 KB) can never hide them from the Scout.
        leads, lead_program = open_leads(workspace)
        settled = settled_programs(workspace)
        bypass_block, bypass_program, bypass_candidate = fix_bypass_candidate(workspace)
        header_parts = []
        continuation_text = ''
        if bypass_block:
            continuation_text = bypass_block
            header_parts.append(
                'FULL CONTINUATION: read `continuation.md` in this case dir if this body is '
                'truncated.\n\n' + bypass_block
            )
        elif leads:
            lead_header = (
                f'CONTINUE PROGRAM `{lead_program}` (https://hackerone.com/{lead_program}). '
                f'Do not pick a different program this run.\n\n'
                if lead_program else ''
            )
            continuation_text = lead_header + leads
            header_parts.append(
                'FULL CONTINUATION: read `continuation.md` in this case dir if this body is '
                'truncated.\n\n' + continuation_text
            )
        if continuation_text:
            fd, tmp = tempfile.mkstemp(dir=case_dir, prefix='.cont-')
            try:
                with os.fdopen(fd, 'w', encoding='utf-8') as handle:
                    handle.write(continuation_text + '\n')
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(tmp, case_dir / 'continuation.md')
            except BaseException:
                Path(tmp).unlink(missing_ok=True)
                raise
        if settled:
            sorted_settled = sorted(settled)
            write_state(case_dir / 'settled_programs.json', {'settled': sorted_settled})
            listed = ', '.join(sorted_settled[:25])
            header_parts.append(
                'ALREADY SETTLED (full list in `settled_programs.json`) — do NOT select these '
                'programs; every hypothesis was closed in a previous run and re-selecting them '
                'wastes a full research cycle: ' + listed + '.'
            )
        body = ('\n\n'.join(header_parts) + '\n\n' + BODY) if header_parts else BODY
        if existing is not None and existing.get('status') in ('done', 'archived'):
            effective_dispatchable = dispatchable and gated
            packet = _run(build_command(when, workspace, effective_dispatchable,
                                        key_suffix='-rerun', body=body), runner)
        else:
            effective_dispatchable = dispatchable and gated
            packet = _run(build_command(when, workspace, effective_dispatchable, body=body), runner)
        if not isinstance(packet, dict) or not isinstance(packet.get('id'), str) or not packet['id']:
            raise ValueError('Hermes returned no card id')
        outcome, card_id = 'created-or-reused', packet['id']
        if bypass_block:
            consume_fix_bypass(bypass_candidate, card_id, workspace)
        write_state(state_dir / 'scout_tick.json',
                    {'key': tick_key(when), 'outcome': outcome, 'card_id': card_id,
                     'status': 'ready' if effective_dispatchable else 'blocked',
                     'gate_open': gated,
                     'enforced': [{'card_id': c, 'ok': ok, 'message': m} for c, ok, m in enforced],
                     'at': when.astimezone(timezone.utc).isoformat()})
        return outcome, card_id


def main():
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--workspace', type=Path, default=WORKSPACE, help='shared workspace (default: ~/bounty-workspace)')
    parser.add_argument('--dispatchable', action='store_true', default=None,
                        help='create a READY card the dispatcher will run. Defaults to the owner '
                             'flag file state/scout_dispatch.enabled.')
    parser.add_argument('--blocked', action='store_true',
                        help='force a blocked card even when the flag file enables dispatch')
    parser.add_argument('--no-dispatch', action='store_true',
                        help='create the card but do not spawn workers for any ready cards')
    args = parser.parse_args()
    dispatchable = args.dispatchable
    if args.blocked:
        dispatchable = False
    try:
        tick(datetime.now(timezone.utc), args.workspace.resolve(), dispatchable=dispatchable)
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        print(f'Cannot create Scout card: {exc}', file=sys.stderr)
        return 1
    # Nothing in the pipeline promoted a ready card to running: dispatch_in_gateway is false, so
    # cards piled up as `ready` and only executed when someone ran `kanban dispatch` by hand.
    # Dispatch here, at the end of the tick, so an unattended hourly run actually spawns workers.
    if not args.no_dispatch:
        # Free cards a transient failure blocked, or one bad run halts every later tick.
        reap_stale_blocks(args.workspace.resolve())
        # Research cards blocked on a capability limit have no other lifecycle: supersede the dead
        # ones, retire the stale ones, and report the rest once so the owner sees what to decide.
        try:
            parked = record_grantless_selections()
            if parked:
                print(f'parked selections without a grant: {", ".join(parked)}')
            report = stuck_research.triage(apply=True)
            if report['superseded'] or report['stale'] or report['needs-owner']:
                print(stuck_research.summary(report))
        except Exception:  # noqa: BLE001 - triage must never fail a tick
            pass
        # A research card created during this tick starts immediately, so its scope must be
        # published now rather than on the next tick -- otherwise it runs against the previous
        # program's scope and blocks with "no egress".
        publish_latest_research_scope(args.workspace.resolve())
        # One proxy per running research case: a scope names one program, so concurrent runs
        # against different programs cannot share a single global scope file.
        sync_case_proxies(args.workspace.resolve())
        spawn_ready_cards()
    return 0


def sync_case_proxies(workspace=WORKSPACE, runner=subprocess.run):
    """Start a scope proxy per running research case and stop the ones no longer needed."""
    try:
        import researcher_proxies
    except ImportError:
        return []
    try:
        listing = _kanban_json(['hermes', 'kanban', '--board', BOARD, 'list',
                                '--status', 'running', '--json'], runner)
        rows = listing if isinstance(listing, list) else (
            listing.get('tasks') if isinstance(listing, dict) else None)
        if not isinstance(rows, list):
            return []
        running = []
        for row in rows:
            if not isinstance(row, dict):
                continue
            path = row.get('workspace_path')
            if isinstance(path, str) and Path(path).name.startswith('research-'):
                running.append(Path(path).name)
        results = researcher_proxies.sync(running, workspace=workspace)
        for ok, message in results:
            print(('proxy ok: ' if ok else 'proxy fail: ') + message)
        return results
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        print(f'proxy sync failed: {exc}', file=sys.stderr)
        return []


def publish_latest_research_scope(workspace=WORKSPACE, runner=subprocess.run):
    """Publish the researcher scope for the newest research card on the board. Never raises.

    The tick publishes a scope at its START, from the previous run's handoff. A card created and
    dispatched in the same tick therefore had no scope of its own and inherited the previous
    program's, which denies every host it needs. Publishing after the card exists closes that race.
    """
    try:
        listing = _kanban_json(['hermes', 'kanban', '--board', BOARD, 'list',
                                '--status', 'running', '--json'], runner)
        rows = listing if isinstance(listing, list) else (
            listing.get('tasks') if isinstance(listing, dict) else None)
        if not isinstance(rows, list):
            return None
        for row in rows:
            if not isinstance(row, dict):
                continue
            path = row.get('workspace_path')
            if not isinstance(path, str):
                continue
            case_dir = Path(path)
            if not case_dir.name.startswith('research-'):
                continue
            ok, message = publish_researcher_scope(case_dir, workspace)
            if ok:
                print(f'researcher scope -> {case_dir.name}')
                return case_dir.name
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        print(f'scope publish failed: {exc}', file=sys.stderr)
    return None


def spawn_ready_cards(workspace=WORKSPACE, runner=subprocess.run, limit=3):
    """Spawn workers for ready cards, provisioning each research case's proxy first.

    Dispatch is the last host-side moment before a worker starts, so it is where the proxy
    precondition must be guaranteed: a sandboxed researcher cannot start its own proxy, and a
    tick-end sync misses a card the Scout created during its own run. ``dispatch_with_scopes.py``
    publishes scopes and starts proxies, then dispatches. Never raises.
    """
    script = Path(workspace) / 'dispatch_with_scopes.py'
    if not script.is_file():
        script = _HERE / 'dispatch_with_scopes.py'
    argv = ([sys.executable, str(script), '--max', str(limit)] if script.is_file()
            else ['hermes', 'kanban', '--board', BOARD, 'dispatch', '--max', str(limit), '--json'])
    try:
        done = runner(argv, capture_output=True, text=True, timeout=300)
    except (OSError, subprocess.SubprocessError) as exc:
        print(f'dispatch failed: {exc}', file=sys.stderr)
        return []
    if getattr(done, 'returncode', 1) != 0:
        print(f'dispatch exited {done.returncode}: {(done.stderr or "").strip()[:300]}',
              file=sys.stderr)
        return []
    ids = []
    for line in (done.stdout or '').splitlines():
        if line.startswith('dispatched '):
            ids.append(line.split(' ', 1)[1].strip())
        elif line.startswith(('  proxy ok', '  proxy fail', '  scope FAIL', 'provisioning')):
            print(line)
    return ids


if __name__ == '__main__':
    sys.exit(main())
