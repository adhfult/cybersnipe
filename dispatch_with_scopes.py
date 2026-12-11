#!/usr/bin/env python3
"""Dispatch ready cards, provisioning each research case's scope proxy first.

Why a wrapper
-------------
A research worker is sandboxed and cannot start a host process, so its scope proxy must exist
before it runs. The tick used to sync proxies at its END, which meant a card created by the Scout
during its own run started with no proxy at all and could reach nothing -- the GitLab run wrote
nine files and then blocked on "no egress".

Dispatch is the last moment before a worker starts, and it is host-side, so it is the correct
place to guarantee the precondition. This wrapper:

  1. finds every card about to run,
  2. publishes each research case's scope from its Scout handoff,
  3. starts one proxy per case (and stops proxies for cases no longer running),
  4. then dispatches.

It is idempotent and safe to run on every tick. Nothing here decides what is in scope; it only
makes sure the proxy a card needs is already listening when its worker starts.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

_HERE = Path(__file__).resolve().parent
WORKSPACE = Path(os.environ.get('BOUNTY_WORKSPACE', str(Path.home() / 'bounty-workspace')))
BOARD = 'bug-bounty'

# Hard ceiling on simultaneous workers across the whole board. Chosen for this hardware: 3.8 GB
# total, and five concurrent researchers already leave under 1 GB free. Raise only after measuring.
MAX_CONCURRENT_WORKERS = 4
SCRIPTS = _HERE / 'scripts' if (_HERE / 'scripts').is_dir() else WORKSPACE / 'scripts'

for _p in (str(SCRIPTS), str(_HERE), str(WORKSPACE)):
    if _p not in sys.path:
        sys.path.insert(0, _p)


def kanban_json(argv, timeout=120):
    try:
        done = subprocess.run(['hermes', 'kanban', '--board', BOARD, *argv],
                              capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None
    if done.returncode != 0:
        return None
    try:
        return json.loads(done.stdout or 'null')
    except ValueError:
        return None


def rows_for(status):
    payload = kanban_json(['list', '--status', status, '--json'])
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        return payload.get('tasks') or []
    return []


def research_case_names(rows):
    names = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        path = row.get('workspace_path')
        if isinstance(path, str) and Path(path).name.startswith('research-'):
            names.append(Path(path).name)
    return names


def script_handoff(name: str, workspace=None):
    """A handoff for cases that scripts created, so they can get a scope at all.

    The miner, the class sweep and the promoter create research cards directly; none writes a
    handoff.json, and `publish_researcher_scope` needs one to derive a scope. Those cases therefore
    ran with no scope file at all -- silently, because the failure was only a printed line. The
    worst outcome in this pipeline is not a crash, it is a worker that reads nothing and reports
    "no findings", which is indistinguishable from a real negative.

    The synthetic handoff is built from live eligibility data, so a case cannot be scoped for a
    program that does not pay, and it is source-only: no active-testing grant is implied.
    """
    import active_testing_grant
    import source_programs
    ws = Path(workspace) if workspace else WORKSPACE
    handle = _resolve_program(name)
    if not handle:
        # Cases named after a program with a live grant but no eligible repos still need a scope;
        # the grant supplies the origins, so resolve the handle from the grant files instead.
        grants = ws / 'state' / 'active-testing'
        for path in sorted(grants.glob('*.json')) if grants.is_dir() else []:
            if path.stem.lower() in name.lower():
                handle = path.stem.lower()
                break
    if not handle:
        return None
    data = {}
    try:
        data = source_programs.cached(max_age=10 ** 9) or {}
    except Exception:  # noqa: BLE001
        data = {}
    repos = []
    for program in data.get('programs') or []:
        if str(program.get('handle') or '').lower() == handle.lower():
            repos = list(program.get('repos') or [])
            break
    if not repos and not active_testing_grant.has_grant(handle, workspace=ws):
        return None
    assets = [{'url': f'https://github.com/{repo}', 'ref': 'HEAD'} for repo in repos[:20]]
    selected = {
        'program': handle,
        'url': f'https://hackerone.com/{handle}',
        'policy_url': f'https://hackerone.com/{handle}/policy_scopes',
        'cash_paying': True,
        'bounty_eligible': True,
        'source_assets': assets,
    }
    if repos:
        selected['source_repository'] = f'https://github.com/{repos[0]}'
    return {
        'verified_at': __import__('datetime').datetime.now(__import__('datetime').timezone.utc)
                              .isoformat(timespec='seconds'),
        'selected': selected,
        'source': 'script-created case (synthetic handoff)',
    }


def provision(names):
    """Publish a scope and start a proxy for each research case. Returns (ok, failed) counts."""
    import bounty_scout_tick as tick
    import researcher_proxies

    ok = failed = 0
    for name in names:
        case_dir = WORKSPACE / 'cases' / name
        published, message = tick.publish_researcher_scope(case_dir, WORKSPACE)
        if not published and 'no handoff' in str(message):
            handoff = script_handoff(name, WORKSPACE)
            if handoff:
                try:
                    import researcher_scope
                    researcher_scope.write_researcher_scope(
                        case_dir, handoff, workspace=WORKSPACE)
                    published, message = True, 'scope derived from a synthetic handoff'
                except Exception as exc:  # noqa: BLE001
                    message = f'{message}; synthetic scope failed: {exc}'
        if not published:
            print(f'  scope FAIL {name}: {message}', file=sys.stderr)
            failed += 1
            continue
        started, message = researcher_proxies.ensure_proxy(case_dir)
        if started:
            print(f'  proxy ok {name}')
            ok += 1
        else:
            print(f'  proxy FAIL {name}: {message}', file=sys.stderr)
            failed += 1
    return ok, failed


def block_unseconded_submitters():
    """A submitter card needs a fresh cross-family second opinion on the PASS it relies on.

    The Elastic report passed one review and was still unpayable; a wrong PASS is the expensive
    failure mode. Two cheap opinions from a different family, recorded in second-opinion.md, are the
    cheapest check we have. Blocked as needs_input with the exact command, never skipped silently.
    """
    import second_opinion
    gated = []
    for row in rows_for('ready'):
        if not isinstance(row, dict) or row.get('assignee') != 'bounty-submitter':
            continue
        task_id, workspace = str(row.get('id') or ''), row.get('workspace_path')
        if not task_id or not isinstance(workspace, str):
            continue
        case = Path(workspace)
        if not case.is_dir():
            continue
        ok, reason = second_opinion.is_fresh(case)
        if ok:
            continue
        try:
            subprocess.run(['hermes', 'kanban', '--board', BOARD, 'block', task_id,
                            '--kind', 'needs_input',
                            f'submission gated: {reason}. Run: python3 scripts/second_opinion.py {case}'],
                           capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.SubprocessError):
            continue
        print(f'  second-opinion GATED {task_id}: {reason}')
        gated.append(task_id)
    return gated


def block_ineligible_assets_live():
    """Ask HackerOne itself whether the asset is bounty-eligible, instead of inferring from a mirror.

    The mirror keeps instruction text we have parsed; the live table carries `eligible_for_bounty`
    per row, which is the field that decides payment. Both are consulted: the live answer blocks a
    case outright, and a network failure falls back to `block_unlisted_assets` rather than passing it.
    """
    import h1_scope
    gated = []
    for row in rows_for('ready') + rows_for('running'):
        if not isinstance(row, dict) or not str(row.get('assignee') or '').startswith('bounty-'):
            continue
        workspace = row.get('workspace_path')
        if not isinstance(workspace, str):
            continue
        case = Path(workspace)
        # Trust the case's own scope record first: the case name is a slug (research-better-auth-...)
        # and sniffing it produced `Team does not exist` on a card whose real program is vercel.
        program = ''
        try:
            program = str(json.loads((case / 'researcher-scope.json').read_text(encoding='utf-8'))
                          .get('program_name') or '').strip()
        except (OSError, ValueError):
            program = ''
        program = program or _resolve_program(case.name)
        if not program:
            continue
        try:
            scope = json.loads((case / 'researcher-scope.json').read_text(encoding='utf-8'))
        except (OSError, ValueError):
            scope = {}
        if not (scope.get('source_assets') or 'source' in str(row.get('title') or '').lower()):
            continue
        hint = ' '.join(str(scope.get('source_assets') or '').split())[:120] or case.name
        try:
            ok, why = h1_scope.eligibility(program, hint=hint, app_logic=True)
        except h1_scope.H1Error as exc:
            print(f'  eligibility UNKNOWN for {row.get("id")}: {exc}')
            continue
        if ok:
            continue
        task_id = str(row.get('id') or '')
        try:
            subprocess.run(['hermes', 'kanban', '--board', BOARD, 'block', task_id,
                            '--kind', 'needs_input', f'asset not bounty-eligible: {why}'],
                           capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.SubprocessError):
            continue
        print(f'  eligibility GATED {task_id}: {why}')
        gated.append(task_id)
    return gated


# Skills a role must actually have loaded. Creation-time flags are the primary path, but a worker
# that forgot them would silently run without its gates, so the dispatcher fills the gap before spawn.
# A review card with no runtime cap can run until the box reboots: nothing bounds a worker that loops.
DEFAULT_ROLE_RUNTIME_S = 3600
REQUIRED_SKILLS = {
    'bounty-reviewer': ('sdlc-review', 'triage-validation'),
    'bounty-submitter': ('evidence-hygiene', 'report-writing'),
}


def merge_skills(current, required) -> list[str]:
    """Existing skill list with the required names appended, order preserved, duplicates dropped."""
    if isinstance(current, str):
        raw = current.strip()
        try:
            current = json.loads(raw) if raw else []
        except ValueError:
            current = [p.strip() for p in raw.replace(',', ' ').split() if p.strip()]
    out = [str(s) for s in (current or []) if str(s).strip()]
    for need in required:
        if need not in out:
            out.append(need)
    return out


def _board_db() -> Path:
    base = Path(os.environ.get('HERMES_KANBAN_HOME', str(Path.home() / '.hermes')))
    return base / 'kanban' / 'boards' / BOARD / 'kanban.db'


def ensure_role_skills():
    """Fill the skills column on ready reviewer/submitter cards that are missing their gates."""
    import sqlite3
    path = _board_db()
    changed = []
    try:
        con = sqlite3.connect(path, timeout=15)
    except sqlite3.Error as exc:
        print(f'  skills ATTACH skipped: {exc}')
        return changed
    try:
        with con:  # one transaction: the dispatcher may be reading this board
            rows = con.execute(
                "SELECT id, assignee, skills, max_runtime_seconds FROM tasks WHERE status = 'ready' "
                "AND assignee IN (%s)" % ','.join('?' * len(REQUIRED_SKILLS)),
                tuple(REQUIRED_SKILLS)).fetchall()
            for task_id, assignee, skills, cap in rows:
                if cap is None:
                    con.execute('UPDATE tasks SET max_runtime_seconds = ? WHERE id = ?',
                                (DEFAULT_ROLE_RUNTIME_S, task_id))
                    print(f'  runtime CAP {task_id} ({assignee}): {DEFAULT_ROLE_RUNTIME_S}s')
                merged = merge_skills(skills, REQUIRED_SKILLS[assignee])
                before = merge_skills(skills, ())
                if merged == before:
                    continue
                con.execute('UPDATE tasks SET skills = ? WHERE id = ?', (json.dumps(merged), task_id))
                added = [s for s in merged if s not in before]
                print(f'  skills ATTACHED {task_id} ({assignee}): +{", ".join(added)}')
                changed.append(task_id)
            # Researchers are created by scripts, which sometimes omit a cap; an uncapped run is a
            # stuck run waiting to happen.
            for task_id, cap in con.execute(
                    "SELECT id, max_runtime_seconds FROM tasks WHERE status = 'ready' "
                    "AND assignee LIKE 'bounty%' AND max_runtime_seconds IS NULL").fetchall():
                con.execute('UPDATE tasks SET max_runtime_seconds = ? WHERE id = ?',
                            (DEFAULT_ROLE_RUNTIME_S, task_id))
                print(f'  runtime CAP {task_id}: {DEFAULT_ROLE_RUNTIME_S}s')
        # read back so a silent failure cannot pass for success
        for task_id in changed:
            stored = con.execute('SELECT skills FROM tasks WHERE id = ?', (task_id,)).fetchone()
            if not stored or not stored[0]:
                print(f'  skills ATTACH unverified for {task_id}')
    except sqlite3.Error as exc:
        print(f'  skills ATTACH failed: {exc}')
    finally:
        con.close()
    return changed


def block_ungated_submitters():
    """Block any ready submitter card whose case has no review verdict.

    The reviewer that finished without a verdict could not be moved back from ``done``, so the
    check lands here instead: dispatch is the last host-side moment before a worker starts, and a
    submitter is the one stage whose output leaves the building. Blocking is deliberate -- it is
    visible on the board and in the digest, where silently skipping would not be.
    """
    import review_guard

    blocked = []
    for row in rows_for('ready'):
        if not isinstance(row, dict) or row.get('assignee') != 'bounty-submitter':
            continue
        task_id = str(row.get('id') or '')
        path = row.get('workspace_path')
        if not task_id or not isinstance(path, str):
            continue
        case_dir = Path(path)
        if case_dir.parent != WORKSPACE / 'cases':
            continue
        ok, message = review_guard.verify_or_explain(case_dir, case_dir.name)
        if ok:
            continue
        try:
            subprocess.run(
                ['hermes', 'kanban', '--board', BOARD, 'block', task_id,
                 '--kind', 'dependency', f'submission gated: {message}'],
                capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.SubprocessError):
            pass
        print(f'  submission GATED {task_id}: {message}')
        blocked.append(task_id)
    return blocked


def block_unmountable_reviews():
    """Block a ready reviewer card whose case is not mounted, before it burns a run on nothing.

    A reviewer reads one directory -- the case -- and has no egress and no other input, so a card
    created without ``--workspace dir:<case>`` starts in an empty scratch dir, can only report
    that it cannot see the case, and blocks. Nothing then changes, so the stale-block reaper
    frees it an hour later and the same run happens again; two Chainlink reviews were spent
    proving an unmounted case was still unmounted. Blocking here is visible on the board and in
    the digest, and the reason carries the exact fix.
    """
    gated = []
    for row in rows_for('ready'):
        if not isinstance(row, dict) or row.get('assignee') != 'bounty-reviewer':
            continue
        task_id = str(row.get('id') or '')
        if not task_id:
            continue
        kind = str(row.get('workspace_kind') or '')
        path = row.get('workspace_path')
        if kind == 'dir' and isinstance(path, str) and Path(path).is_dir():
            continue
        reason = (f'review has no case directory mounted: workspace_kind={kind!r} '
                  f'path={path!r}. Recreate the card with --workspace '
                  f'dir:{WORKSPACE}/cases/<case>, then unblock -- a reviewer cannot review a '
                  f'case it cannot read.')
        try:
            subprocess.run(
                ['hermes', 'kanban', '--board', BOARD, 'block', task_id,
                 '--kind', 'capability', reason],
                capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.SubprocessError):
            continue
        print(f'  review GATED {task_id}: {reason}')
        gated.append(task_id)
    return gated


def _research_concluded(case_dir: Path) -> bool:
    """True when the case records a conclusion a reviewer can actually work from.

    A verdict.md is the usual form, but a run that produced a full finding packet recorded a
    stronger conclusion than any prose verdict: finding/finding.json (or finding.json) carries the
    claim, the class, the confidence and the duplicate check. Demanding verdict.md alone blocked a
    complete packet from review, which is the opposite of the intent.
    """
    for name in ('verdict.md', 'finding/finding.json', 'finding.json', 'ledger.md'):
        candidate = case_dir / name
        if not candidate.exists():
            continue
        if name == 'ledger.md':
            # A ledger records the whole run, so it only counts if it states an outcome.
            try:
                text = candidate.read_text(encoding='utf-8', errors='replace')[:4000].lower()
            except OSError:
                continue
            if any(token in text for token in ('verdict', 'zero finding', 'no finding',
                                               'confirmed', 'submittable')):
                return True
            continue
        return True
    return False


def block_ungated_reviews():
    """Block ready reviewer cards whose case has no research verdict.

    Twenty of twenty-nine research cases finished with their conclusion only in a ledger, so the
    digest, the reviewer and the owner all had to guess what the run decided. A review of a case
    with no verdict is reviewing a claim nobody wrote down, so it is blocked rather than started.
    """
    blocked = []
    for row in rows_for('ready'):
        if not isinstance(row, dict) or row.get('assignee') != 'bounty-reviewer':
            continue
        task_id = str(row.get('id') or '')
        path = row.get('workspace_path')
        if not task_id or not isinstance(path, str):
            continue
        case_dir = Path(path)
        if case_dir.parent != WORKSPACE / 'cases':
            continue
        if _research_concluded(case_dir):
            continue
        try:
            subprocess.run(
                ['hermes', 'kanban', '--board', BOARD, 'block', task_id, '--kind', 'dependency',
                 'research produced no verdict.md, so there is no claim to review'],
                capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.SubprocessError):
            pass
        print(f'  review GATED {task_id}: no verdict.md in {case_dir.name}')
        blocked.append(task_id)
    return blocked


def block_unscoped_research():
    """Block a ready research card whose case still has no published scope.

    Running blind is worse than not running: the worker falls back to the global proxy, is denied
    the source it was sent to read, and reports "zero findings" -- which reads as a negative result
    rather than an infrastructure failure. The eve run lost an hour this way and still concluded
    cleanly. Blocking makes the failure visible and keeps the case intact for a retry.
    """
    blocked = []
    for row in rows_for('ready'):
        if not isinstance(row, dict) or row.get('assignee') != 'bounty-researcher':
            continue
        task_id = str(row.get('id') or '')
        path = row.get('workspace_path')
        if not task_id or not isinstance(path, str):
            continue
        case_dir = Path(path)
        if case_dir.parent != WORKSPACE / 'cases':
            continue
        if (case_dir / 'researcher-scope.json').exists():
            continue
        try:
            subprocess.run(
                ['hermes', 'kanban', '--board', BOARD, 'block', task_id, '--kind', 'dependency',
                 'no researcher-scope.json for this case, so the run would be denied source access'],
                capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.SubprocessError):
            pass
        print(f'  research GATED {task_id}: no scope in {case_dir.name}')
        blocked.append(task_id)
    return blocked


def running_count():
    """How many workers are already running on the board."""
    return len(rows_for('running'))


H1_MIRROR = WORKSPACE / 'state' / 'h1_targets.json'
MIRROR_SOURCE = 'https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/hackerone_data.json'


def _mirror_targets(program):
    """(in_scope, out_of_scope) rows for a program from the cached daily mirror, or (None, None)."""
    try:
        data = json.loads(H1_MIRROR.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return None, None
    for entry in data if isinstance(data, list) else []:
        if str(entry.get('handle') or '').lower() != str(program).lower():
            continue
        targets = entry.get('targets') or {}
        return targets.get('in_scope') or [], targets.get('out_of_scope') or []
    return None, None


def _mirror_handles():
    """Every program handle in the cached mirror; used to resolve a case name to its program."""
    try:
        data = json.loads(H1_MIRROR.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return set()
    return {str(e.get('handle') or '').lower() for e in data if isinstance(e, dict) and e.get('handle')}


def _resolve_program(case_name, handles=None):
    """The program handle a case name belongs to, matched against known handles (longest wins).

    ``research-acme-thing-20260101T00`` is the program ``acme`` plus a slug and a stamp; matching on
    the raw name treats the slug as part of the handle, which silently mis-resolves every gate.
    Script-promoted cases named ``research-class-<owner>-<repo>-<stamp>`` also map back to their
    owning program via ``source-programs.json`` when the slug is a repo rather than a handle.
    """
    handles = handles if handles is not None else (_mirror_handles() or None)
    slug = re.sub(r'-\d{8}T\d+.*$', '', str(case_name)[len('research-'):]).strip('-') \
        if str(case_name).startswith('research-') else ''
    if not slug:
        return ''
    candidates = [slug]
    if slug.startswith('class-'):
        candidates.insert(0, slug[len('class-'):])
    if handles:
        for cand in candidates:
            matches = [h for h in handles if cand == h or cand.startswith(h + '-')]
            if matches:
                return max(matches, key=len)
    # Match repo slugs from source-programs.json (e.g. research-class-better-auth-better-auth -> vercel).
    try:
        import source_programs
        data = source_programs.cached(max_age=10 ** 9) or {}
        for prog in data.get('programs') or []:
            handle = str(prog.get('handle') or '').lower()
            if not handle:
                continue
            for repo in prog.get('repos') or []:
                repo_slug = re.sub(r'[^A-Za-z0-9_.-]+', '-', str(repo)).lower()
                if any(cand == repo_slug or cand.startswith(repo_slug + '-') for cand in candidates):
                    return handle
    except Exception:  # noqa: BLE001
        pass
    return candidates[0]


def block_unlisted_assets():
    """Block ready research work whose program has no explicit in-scope asset for its code.

    The Elastic lesson: a finished, reviewed, packaged report for `elastic/connectors` when the
    HackerOne table enumerates only wildcards plus credentials/supply-chain/subdomain rows and lists
    the product apps out of scope. The work was real; the payout was never there. Rule: a source-only
    case needs a source-shaped in-scope row, and a program absent from the table is not work.
    """
    gated = []
    for row in rows_for('ready'):
        if not isinstance(row, dict):
            continue
        task_id, workspace = str(row.get('id') or ''), row.get('workspace_path')
        if not task_id or not isinstance(workspace, str):
            continue
        program = _resolve_program(Path(workspace).name)
        if not program:
            continue
        case = Path(workspace)
        try:
            scope = json.loads((case / 'researcher-scope.json').read_text(encoding='utf-8'))
        except (OSError, ValueError):
            scope = {}
        source_case = bool(scope.get('source_assets')) or 'source' in str(row.get('title') or '').lower()
        in_scope, _out = _mirror_targets(program)
        if in_scope is None:
            reason = (f'program {program!r} is not in the scope mirror — cannot show it pays for '
                      f'this asset. Refresh the mirror or drop the target.')
        elif in_scope:
            source_rows = [a for a in in_scope
                           if (str(a.get('asset_type')).upper() == 'SOURCE_CODE'
                               and a.get('eligible_for_bounty') is not False)
                           or (str(a.get('asset_type')).upper() == 'OTHER'
                               and re.search(r'github|source|supply|package', str(a.get('instruction') or ''), re.I))]
            # A live-target case is covered by any in-scope row; only a source-only case needs a
            # source-shaped row, or the payout argument collapses (the Elastic lesson).
            # The generic "Software Supply Chain" row is SLSA-shaped: source/build/dependency/
            # package integrity, not application logic. Elastic's report died on exactly this
            # distinction, so an app-logic case needs more than that row.
            supply_only = source_rows and all(
                str(a.get('asset_type')).upper() != 'SOURCE_CODE'
                and re.search(r'slsa|supply chain|dependency confusion|workflow', str(a.get('instruction') or ''), re.I)
                and not re.search(r'source code|code review|application', str(a.get('instruction') or ''), re.I)
                for a in source_rows)
            app_logic = re.search(r'connector|app|application|logic|handler|acl|dls|authz', str(row.get('title') or ''), re.I)
            if supply_only and app_logic:
                reason = (f'program {program!r} covers source only under its SLSA supply-chain row '
                          f'(build/dependency/package integrity), not application logic — the '
                          f'Elastic pattern: real bug, unpayable asset.')
                try:
                    subprocess.run(['hermes', 'kanban', '--board', BOARD, 'block', task_id,
                                    '--kind', 'needs_input', reason],
                                   capture_output=True, text=True, timeout=60)
                except (OSError, subprocess.SubprocessError):
                    continue
                print(f'  scope GATED {task_id}: {reason}')
                gated.append(task_id)
                continue
            if not source_rows and source_case:
                kinds = sorted({str(a.get('asset_type')) for a in in_scope})
                reason = (f'program {program!r} has no in-scope row that covers source code '
                          f'(rows: {kinds}); a source-only case cannot be shown to pay here.')
            else:
                continue
        try:
            subprocess.run(['hermes', 'kanban', '--board', BOARD, 'block', task_id,
                            '--kind', 'needs_input', reason],
                           capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.SubprocessError):
            continue
        print(f'  scope GATED {task_id}: {reason}')
        gated.append(task_id)
    return gated


LIVE_SURFACE_PATTERNS = re.compile(
    r'unauthenticated\s+(get|head|get/head)|live surface|live-surface|probe .{0,30}\bhosts?\b'
    r'|\bget/head\b|\bhttps?://|\borigin\b|\boauth\b|\begress\b|anonymous\s+(get|route|walk)', re.I)


def _has_live_active_grant(scope: dict, now=None) -> bool:
    """True only when scope carries a live, non-expired grant with usable targets.

    Unauthenticated GET/HEAD-only grants (no authenticated session and no mutating methods) are
    part of the retired 0/46 live-surface lane and return False so they stay gated.
    """
    if not isinstance(scope, dict) or scope.get('allow_active_testing') is not True:
        return False
    from datetime import datetime, timezone
    now = now or datetime.now(timezone.utc)
    expiry = scope.get('grant_expires_at')
    if expiry:
        try:
            stamp = datetime.fromisoformat(str(expiry).replace('Z', '+00:00'))
            if stamp.tzinfo is None:
                stamp = stamp.replace(tzinfo=timezone.utc)
            if now >= stamp:
                return False
        except ValueError:
            return False
    assets = scope.get('eligible_http_assets')
    hosts = scope.get('in_scope')
    if not assets and not hosts:
        return False
    if isinstance(assets, list) and assets and not scope.get('authenticated_session'):
        read_only = {'GET', 'HEAD', 'OPTIONS'}
        all_readonly = all(
            set(str(m).upper() for m in (a.get('methods') or ['GET', 'HEAD'])) <= read_only
            for a in assets if isinstance(a, dict)
        )
        if all_readonly:
            return False
    return True


def block_retired_live_surface():
    """Block the retired lane: unauthenticated probing of live hosts with no grant and no session.

    46 completed live-surface runs produced zero findings -- the surfaces are hardened and the
    sandbox has no authenticated session, so the lane cannot reach what pays. It comes back only
    when a program grants active testing and an account exists.
    """
    gated = []
    for row in rows_for('ready'):
        if not isinstance(row, dict):
            continue
        task_id, workspace = str(row.get('id') or ''), row.get('workspace_path')
        if not task_id or not isinstance(workspace, str):
            continue
        case = Path(workspace)
        if not case.name.startswith('research-'):
            continue
        try:
            scope = json.loads((case / 'researcher-scope.json').read_text(encoding='utf-8'))
        except (OSError, ValueError):
            scope = {}
        if _has_live_active_grant(scope):
            continue
        text = ' '.join(str(row.get(k) or '') for k in ('title', 'body'))
        if not LIVE_SURFACE_PATTERNS.search(text):
            continue
        reason = ('retired lane: unauthenticated live-surface probing with no active-testing grant '
                  'and no authenticated session. 46 such runs produced zero findings. Re-scope this '
                  'card to source review or close it.')
        try:
            subprocess.run(['hermes', 'kanban', '--board', BOARD, 'block', task_id,
                            '--kind', 'needs_input', reason],
                           capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.SubprocessError):
            continue
        print(f'  lane GATED {task_id}: {reason}')
        gated.append(task_id)
    return gated


def program_for_case(case_name: str, cache=None) -> str:
    """The program handle a case directory names: ``research-<program>[-<stamp>]``.

    Program handles contain dashes themselves ("elastic", "braze", "hackerone" style handles such as
    "ridewithvia"), and case names append a slug ("research-elastic-acl-failopen-20261117T07"), so
    when a cache is supplied the longest cache key that prefixes the case name wins. Without one the
    slug stays in place, which is only used for diagnostics.
    """
    if not isinstance(case_name, str) or not case_name.startswith('research-'):
        return ''
    rest = re.sub(r'-\d{8}T\d+.*$', '', case_name[len('research-'):]).strip('-')
    if isinstance(cache, dict) and cache:
        matches = [k for k in cache if rest == k or rest.startswith(k + '-')]
        if matches:
            return max(matches, key=len)
    return rest


def block_nonpaying_work(cache_path=None):
    """Block ready work whose program the scout's own screen marked as not paying.

    The owner's rule is that the pipeline does not do anything which cannot pay, so a card heading
    for a non-paying program must not consume a worker run. It *blocks* (visible on the board, kind
    ``needs_input``) rather than skipping silently: the screen has been wrong before -- Elastic was
    marked non-paying by a phrase match that missed the article in "are not eligible for a bounty" --
    and a human has to be able to see and override it. A program with no cache entry is left alone;
    unknown is not unpaid.
    """
    path = Path(cache_path) if cache_path else WORKSPACE / 'state' / 'program_cache.json'
    try:
        cache = json.loads(Path(path).read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return []
    if not isinstance(cache, dict):
        return []
    verified_source_handles = set()
    try:
        import source_programs
        sp_data = source_programs.cached(max_age=10 ** 9) or {}
        verified_source_handles = {
            str(p.get('handle') or '').lower()
            for p in (sp_data.get('programs') or [])
            if isinstance(p, dict) and p.get('handle') and (p.get('repos') or [])
        }
    except Exception:  # noqa: BLE001
        verified_source_handles = set()
    gated = []
    for row in rows_for('ready'):
        if not isinstance(row, dict):
            continue
        task_id = str(row.get('id') or '')
        workspace = row.get('workspace_path')
        if not task_id or not isinstance(workspace, str):
            continue
        program = program_for_case(Path(workspace).name, cache)
        if not program:
            continue
        if program.lower() in verified_source_handles:
            continue
        entry = cache.get(program)
        if not isinstance(entry, dict) or entry.get('eligible') is not False:
            continue
        reason = (f'program {program!r} is screened as non-paying '
                  f'({str(entry.get("reason") or "no reason recorded")[:140]}). '
                  f'The pipeline does not work for free: verify the screen, then unblock.')
        try:
            subprocess.run(
                ['hermes', 'kanban', '--board', BOARD, 'block', task_id,
                 '--kind', 'needs_input', reason],
                capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.SubprocessError):
            continue
        print(f'  payment GATED {task_id}: {reason}')
        gated.append(task_id)
    return gated


def main(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--max', type=int, default=3, help='cap spawns this pass')
    ap.add_argument('--dry-run', action='store_true')
    args = ap.parse_args(argv)

    import researcher_proxies

    # Cards already running keep their proxies; cards about to run need one first.
    # Publish for BOTH sets: a card the Scout created mid-run can be promoted by the gateway before
    # this wrapper ever sees it as "ready", and a running worker with no scope silently degrades to
    # the global proxy -- which carries whichever program was published last, so every GitHub read
    # is denied and the run concludes "zero findings" from source it could not open.
    running = research_case_names(rows_for('running'))
    ready = research_case_names(rows_for('ready'))
    pending = [n for n in ready if n not in running]

    if pending:
        print(f'provisioning {len(pending)} research case(s) before dispatch')
        provision(pending)
    # A worker already running with no scope is reading nothing; try to fix it in place.
    unscoped_running = [n for n in running if not (WORKSPACE / 'cases' / n / 'researcher-scope.json').exists()]
    if unscoped_running:
        print(f'provisioning {len(unscoped_running)} running case(s) that had no scope')
        provision(unscoped_running)

    # Keep proxies for everything that is (or is about to be) running; reap the rest.
    keep = running + pending
    stopped = researcher_proxies.reap_orphans(set(keep), workspace=WORKSPACE)
    for name in stopped:
        print(f'  proxy reaped {name}')

    # A submitter all but leaves the building, so it must not start on an unreviewed case.
    block_ungated_submitters()
    block_unseconded_submitters()
    block_ineligible_assets_live()
    ensure_role_skills()
    block_ungated_reviews()
    block_unscoped_research()
    # A reviewer with no case mounted has nothing to read: gate it before it spends a run.
    block_unmountable_reviews()
    # No work for free: a card heading to a program the screen calls non-paying waits for a human.
    block_nonpaying_work()
    # No work that cannot be paid for: the asset must be an in-scope row that covers source.
    block_unlisted_assets()
    # The live-surface lane is retired until a program grants active testing and an account exists.
    block_retired_live_surface()

    if args.dry_run:
        print('dry run: not dispatching')
        return 0

    # Concurrency ceiling. `dispatch --max N` means "spawn up to N this call" and knows nothing about
    # what is already in flight, so an hourly tick would happily add three more workers on top of
    # four running ones. On this box (3.8 GB, ~1 GB free with five workers) that is how you get an
    # OOM that takes every in-flight run down at once -- losing hours of work to save a few minutes
    # of queueing. Workers are expensive and nothing here is latency-critical.
    already = running_count()
    room = max(0, MAX_CONCURRENT_WORKERS - already)
    spawn_cap = min(args.max, room)
    if spawn_cap <= 0:
        print(f'{already} workers already running (ceiling {MAX_CONCURRENT_WORKERS}); '
              f'not dispatching')
        return 0

    argv = ['hermes', 'kanban', '--board', BOARD, 'dispatch', '--max', str(spawn_cap), '--json']
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=180)
    except (OSError, subprocess.SubprocessError) as exc:
        print(f'dispatch failed: {exc}', file=sys.stderr)
        return 1
    if done.returncode != 0:
        print(f'dispatch exited {done.returncode}: {(done.stderr or "").strip()[:300]}',
              file=sys.stderr)
        return 1
    try:
        payload = json.loads(done.stdout or '{}')
    except ValueError:
        return 0
    for entry in payload.get('spawned') or []:
        if isinstance(entry, dict) and entry.get('task_id'):
            print(f'dispatched {entry["task_id"]}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
