"""A plain-language pipeline update for Photon.

The owner does not want a dashboard on his phone; he wants someone telling him how the hunt is
going. So this reads like a short message from a person: which of the four steps is happening,
how long it has been at it, what is stuck, and whether anything has actually turned up.

It stays quiet unless something real changed, with a slow heartbeat, so the phone does not buzz
for nothing -- but a stall cannot pass unnoticed either. The change signature is built from the
raw facts, not the wording, so a re-rounded "about 40 minutes" does not count as news.
"""
from __future__ import annotations

import json
import os
import sys
import time
from datetime import datetime
from pathlib import Path

WORKSPACE = Path(os.environ.get('BOUNTY_WORKSPACE', str(Path.home() / 'bounty-workspace')))
STATE = WORKSPACE / 'state' / 'phone_status.json'
BOARD = 'bug-bounty'

# Always send. The owner asked for an hourly progress message and would rather see "nothing has
# changed" on a schedule than infer it from silence -- silence is indistinguishable from the
# pipeline being broken, which is exactly how a six-hour import failure went unnoticed.
ALWAYS_SEND = True

STAGE = {
    'bounty-scout': 'finding a target',
    'bounty-researcher': 'researching',
    'bounty-reviewer': 'double-checking',
    'bounty-submitter': 'sending the report',
}
DOING = {
    'bounty-scout': 'It is going through bug bounty programs, looking for one worth the effort.',
    'bounty-researcher': "It is reading that program's code, hunting for a real bug.",
    'bounty-reviewer': 'It is re-checking the finding to be sure it is not a false alarm.',
    'bounty-submitter': 'It is putting the report together.',
}
# A noun for the stage, so a stuck run can be named without the sentence turning to mush
# ("one finding a target run is stuck" is not English).
NOUN = {
    'bounty-scout': 'target-hunting',
    'bounty-researcher': 'research',
    'bounty-reviewer': 'checking',
    'bounty-submitter': 'sending',
}


def _board_db():
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import handoff_guard
    return handoff_guard.dedicated_db_path(BOARD)


def _age(started) -> str:
    """How long, said the way a person says it."""
    seconds = None
    if isinstance(started, (int, float)):
        seconds = time.time() - float(started)
    elif isinstance(started, str) and started.strip():
        # started_at arrives as a unix timestamp in some rows and an ISO string in others; the
        # old float() alone turned the ISO case into "a while", which is what the owner was
        # reading on the phone.
        try:
            seconds = time.time() - float(started)
        except ValueError:
            try:
                stamp = datetime.fromisoformat(started.replace('Z', '+00:00'))
                seconds = (datetime.now(stamp.tzinfo) - stamp).total_seconds()
            except ValueError:
                seconds = None
    if seconds is None:
        return 'a while'
    minutes = max(0.0, seconds) / 60
    if minutes < 2:
        return 'just started'
    if minutes < 55:
        return f'about {minutes:.0f} minutes'
    hours = minutes / 60
    if hours < 1.5:
        return 'about an hour'
    return f'about {hours:.0f} hours'


def _reason(detail) -> str:
    """A short, human reason, never an error dump."""
    text = ' '.join(str(detail or '').split())
    lowered = text.lower()
    if 'claim refused' in lowered or 'owner refused' in lowered:
        return 'it could not get started at all'
    if 'scope proxy' in lowered:
        return 'it was refused access to the site it needed'
    if 'no network egress' in lowered:
        return 'it had no internet access'
    if 'budget' in lowered:
        return 'it ran out of allowance'
    if 'quota' in lowered or '401' in lowered:
        return 'the AI provider turned it away'
    if not text:
        return 'no reason was written down'
    return text[:70].rstrip()


def _parked() -> dict:
    """Cases the owner deliberately parked: real work, not submitted, not to be advertised.

    Without this the digest kept saying a parked case "did turn up a real bug worth reporting" every
    hour, which reads as though a submission were imminent.
    """
    try:
        data = json.loads((WORKSPACE / 'state' / 'parked_cases.json').read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _case_summary(case):
    """The newest conclusion file for a case, as (path, text). verdict.md or ledger.md.

    Twenty of twenty-nine research cases wrote only a ledger, so looking for verdict.md alone made
    the digest fall back to whichever stale verdict was newest and report a program the pipeline had
    long since left.
    """
    candidates = []
    for name in ('verdict.md', 'ledger.md'):
        path = case / name
        if path.exists():
            try:
                candidates.append((path.stat().st_mtime, path))
            except OSError:
                continue
    if not candidates:
        return None, ''
    _stamp, path = max(candidates, key=lambda item: item[0])
    try:
        return path, path.read_text(encoding='utf-8', errors='replace')
    except OSError:
        return path, ''


BOARD_DB = Path(os.environ.get('HERMES_KANBAN_HOME', str(Path.home() / '.hermes'))) / 'kanban' / 'boards' / BOARD / 'kanban.db'
RECENT_H = 6


def _board_activity() -> dict[str, float]:
    """{case name: last card activity} from the board, which is the real record of work.

    File mtime is not: a ledger gets touched by any worker passing through, so ranking by mtime kept
    reporting "the last bit of research, on Udemy 1127" for a day after that work had finished. The
    digest is supposed to describe what ran recently, so it asks the board when each case last had a
    card created or finished.
    """
    try:
        import sqlite3
        con = sqlite3.connect(f'file:{BOARD_DB}?mode=ro', uri=True)
        rows = con.execute(
            "SELECT workspace_path, MAX(COALESCE(completed_at, started_at, created_at)) "
            "FROM tasks WHERE workspace_path IS NOT NULL GROUP BY workspace_path").fetchall()
        con.close()
    except Exception:  # noqa: BLE001
        return {}
    out = {}
    for path, stamp in rows:
        name = str(path or '').rstrip('/').split('/')[-1]
        if name:
            out[name] = max(out.get(name, 0.0), float(stamp or 0))
    return out


def _outcome():
    """What the last finished piece of research concluded: (kind, sentence)."""
    found = []
    for case in WORKSPACE.glob('cases/research-*'):
        path, text = _case_summary(case)
        if path is None or not text.strip():
            continue
        try:
            found.append((path.stat().st_mtime, case, text))
        except OSError:
            continue
    if not found:
        return None, None
    activity = _board_activity()
    now = time.time()
    # Only cases the board touched recently count as "the last bit of research".
    fresh = []
    for stamp, case, text in found:
        last = activity.get(case.name, 0.0) or stamp
        if now - last <= RECENT_H * 3600:
            fresh.append((max(stamp, last), case, text))
    if not fresh:
        return None, None
    _mtime, case, raw = max(fresh, key=lambda item: item[0])
    program = case.name.replace('research-', '', 1).replace('-', ' ').title()
    parked = _parked()
    if case.name in parked:
        why = parked[case.name] if isinstance(parked[case.name], str) else 'parked by the owner'
        return 'parked', f'The last one, on {program}, is parked and not being submitted. {why}'
    text = raw[:1400].lower()
    if 'zero findings' in text or 'zero reportable findings' in text:
        return 'empty', f'The last bit of research, on {program}, found nothing worth filing.'
    if 'nothing is submittable' in text or 'nothing submittable' in text:
        return 'empty', (f'The last bit of research, on {program}, came up empty. '
                         f'Nothing worth reporting there.')
    if 'submittable candidate' in text or 'confirmed at source level' in text:
        return 'found', (f'The last bit of research, on {program}, did turn up a real bug worth '
                         f'reporting. It still needs checking before it goes anywhere.')
    return 'running', f'The last bit of research, on {program}, has no clear conclusion recorded.'


def collect():
    import sqlite3

    con = sqlite3.connect(f'file:{_board_db()}?mode=ro', uri=True)
    try:
        counts = dict(con.execute('SELECT status, COUNT(*) FROM tasks GROUP BY status'))
        live = list(con.execute(
            "SELECT id, title, assignee, status, started_at, worker_started_at, "
            "consecutive_failures, last_failure_error "
            "FROM tasks WHERE status IN ('running','ready','blocked') "
            "ORDER BY CASE status WHEN 'running' THEN 0 WHEN 'ready' THEN 1 ELSE 2 END, "
            "COALESCE(started_at, created_at) DESC"))
        submitted = con.execute(
            "SELECT COUNT(*) FROM tasks WHERE assignee='bounty-submitter' AND status='done'"
        ).fetchone()[0]
    finally:
        con.close()
    return counts, live, submitted


def build():
    """Return (message, change_signature)."""
    counts, live, submitted = collect()
    running = [t for t in live if t[3] == 'running']
    ready = [t for t in live if t[3] == 'ready']
    blocked = [t for t in live if t[3] == 'blocked']
    kind, outcome = _outcome()

    parts = ['Quick update on the bug hunt.']

    if running:
        task = running[0]
        # started_at is the clock. worker_started_at looks like a timestamp but is a worker/session
        # identity ("<uuid>:0|<pid>"), so preferring it made every running card read "a while in".
        parts.append(f'It is {STAGE.get(task[2], "working")} right now, '
                     f'{_age(task[4])} in. {DOING.get(task[2], "")}'.strip())
    else:
        parts.append('Nothing is running this minute. It is between runs, waiting for the next '
                     'hourly start.')

    if ready:
        parts.append(f'{len(ready)} more {"is" if len(ready) == 1 else "are"} lined up to start.')

    if blocked:
        task = blocked[0]
        tries = task[6] or 0
        attempt = f'{tries} times' if tries > 1 else 'once'
        line = (f'One {NOUN.get(task[2], "run")} run is stuck: it tried {attempt} and '
                f'{_reason(task[7])}.')
        if len(blocked) > 1:
            extra = len(blocked) - 1
            line += f' There {"is" if extra == 1 else "are"} {extra} more like it.'
        parts.append(line)

    done = counts.get('done', 0)
    if submitted:
        parts.append(f'So far {done} steps have finished and {submitted} '
                     f'report{"s" if submitted != 1 else ""} went in.')
    else:
        parts.append(f'So far {done} steps have finished and nothing has been sent in.')

    if outcome:
        parts.append(outcome)

    signature = json.dumps({
        'running': [t[0] for t in running],
        'ready': len(ready),
        'blocked': [(t[0], t[6]) for t in blocked],
        'done': done,
        'submitted': submitted,
        'outcome': kind,
    }, sort_keys=True)
    return '\n\n'.join(parts), signature


def main() -> int:
    try:
        text, signature = build()
    except Exception as exc:  # a broken reader must not go silent
        print(f'Could not read the bug hunt status just now ({type(exc).__name__}).')
        return 0

    try:
        state = json.loads(STATE.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        state = {}

    now = time.time()
    unchanged = state.get('fingerprint') == signature
    if unchanged and not ALWAYS_SEND:
        return 0

    print(text)
    STATE.parent.mkdir(parents=True, exist_ok=True)
    STATE.write_text(json.dumps({'fingerprint': signature, 'sent_at': now},
                                indent=2), encoding='utf-8')
    return 0


if __name__ == '__main__':
    sys.exit(main())
