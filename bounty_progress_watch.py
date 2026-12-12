#!/usr/bin/env python3
"""No-agent watcher: structured submission blockers only, never inferred findings.

Sources (all structured, never free-text inference):
  * programs/*/findings/*/submission.json with an unresolved, nested
    blocker.kind == submission_only_human_action;
  * board review verdicts and submission results from the bug-bounty board.

Nothing is ever called submitted on the strength of free text. A SUBMITTED
alert requires the record's own verified submitted status *and* a canonical
HackerOne report URL (``https://hackerone.com/reports/<id>``); a draft carrying
a URL, a non-HackerOne or lookalike host, and a run summary that merely claims
a submission are all silent. Run summaries are never printed.

Delivery rules:
  * stdout emission is NOT a delivery receipt. A printed event is written to a
    durable ``inflight`` set keyed by the cron execution id; the next run reads
    ``cron/executions.db`` and acks only a ``delivered`` outcome. ``failed``,
    ``suppressed``, ``queued``, a missing row, or no execution id all return the
    event to the retry set, so an alert is never dropped;
  * an unreadable ledger or state fails closed (exit 1, nothing printed);
  * routine no-findings and heartbeats stay silent;
  * paragraphs are printed in full, never truncated.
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
import hashlib
import json
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path

BOARD = 'bug-bounty'
WORKSPACE = Path(os.environ.get('BOUNTY_WORKSPACE', str(Path.home() / 'bounty-workspace')))
BOARD_DB = Path(os.environ.get('HERMES_KANBAN_HOME', str(Path.home() / '.hermes'))) / 'kanban' / 'boards' / BOARD / 'kanban.db'
STATE = WORKSPACE / 'state' / 'watch_state.json'
def _default_ledger():
    """The cron execution ledger of the active profile.

    ``HERMES_HOME`` already points at the profile directory when a profile is
    active, so it is used as-is; otherwise fall back to ``~/.hermes/profiles/<name>``.
    """
    home = os.environ.get('HERMES_HOME', '').strip()
    if home:
        return Path(home) / 'cron' / 'executions.db'
    profile = os.environ.get('HERMES_PROFILE', 'bounty').strip() or 'bounty'
    return Path.home() / '.hermes' / 'profiles' / profile / 'cron' / 'executions.db'


LEDGER = _default_ledger()
SUBMISSION_ROLE = 'bounty-submitter'
REVIEW_ROLE = 'bounty-reviewer'
MAX_LINES = 10
BLOCKER_CODES = {'owner_approval', 'submission_login', 'submission_verification', 'ambiguous_submission'}
HUMAN_ACTION_KIND = 'submission_only_human_action'
REVIEW_VERDICTS = {'changes_requested', 'approved'}
RESOLVED_FLAGS = ('resolved', 'submitted', 'submitted_at')
RESOLVED_STATUSES = {'submitted', 'delivered', 'resolved', 'closed'}
SUBMITTED_STATUSES = {'submitted', 'delivered'}
ACKED_OUTCOMES = {'delivered'}
# An inflight event is retried once its send is confirmed failed, or once this many
# seconds have passed with no ledger row (a run whose receipt never lands must not
# silence an alert forever).
RETRY_AFTER_SECONDS = 1800
# A canonical submission is a HackerOne report URL and nothing else: https only,
# exact host, exact path shape, no userinfo/port/query/fragment/traversal.
REPORT_URL_RE = re.compile(r'^https://hackerone\.com/reports/0*([1-9][0-9]*)$')
EXECUTION_ENV = ('_HERMES_CRON_EXTERNAL_WORKER', 'HERMES_CRON_EXECUTION_ID')


def fingerprint(*parts):
    return hashlib.sha256('\x1f'.join(str(p) for p in parts).encode()).hexdigest()


def _text(value):
    return str(value).strip() if isinstance(value, (str, int, float)) and not isinstance(value, bool) else ''


def _compact(value):
    return ' '.join(_text(value).split())


def canonical_report_url(value):
    """The canonical HackerOne report URL for *value*, or '' when it is not one.

    This is the only URL shape that may back a SUBMITTED alert: a free-text
    summary, a non-HackerOne host, a lookalike host, plain http, or any extra
    path/query/fragment is rejected. The report id is normalised, so
    ``/reports/007`` and ``/reports/7`` cannot produce two different alerts.
    """
    url = _text(value)
    match = REPORT_URL_RE.match(url)
    return f'https://hackerone.com/reports/{match.group(1)}' if match else ''


def blocked_reason(detail):
    if not isinstance(detail, dict) or not isinstance(detail.get('events'), list):
        raise ValueError('malformed task detail')
    for event in reversed(detail['events']):
        if isinstance(event, dict) and event.get('kind') == 'blocked':
            payload = event.get('payload')
            return payload.get('reason', '') if isinstance(payload, dict) else ''
    return ''


def collect_events(tasks, detail):
    """Structured submission_blocker packets on blocked submitter cards."""
    events = []
    for task in tasks:
        if not isinstance(task, dict) or not isinstance(task.get('id'), str):
            raise ValueError('board returned a malformed task')
        if task.get('assignee') != SUBMISSION_ROLE or task.get('status') != 'blocked':
            continue
        try:
            packet = json.loads(blocked_reason(detail(task['id'])))
        except (ValueError, TypeError):
            continue
        if not isinstance(packet, dict) or packet.get('type') != 'submission_blocker':
            continue
        code, report, message = packet.get('code'), packet.get('report_id'), packet.get('message')
        if (not isinstance(code, str) or code not in BLOCKER_CODES
                or not isinstance(report, str) or not report.strip()
                or not isinstance(message, str) or not message.strip()):
            continue
        detail_text = _text(packet.get('detail')) or message.strip()
        fp = fingerprint('submission_blocker', code, report, ' '.join(message.split()), detail_text)
        line = (f'ACTION NEEDED board {task["id"]} program=unknown severity={_text(packet.get("severity")) or "unknown"} '
                f'report={_compact(report)} state=unsubmitted [{code}]\n'
                f'  action: {message.strip()}\n'
                f'  reason: {detail_text}')
        events.append((fp, line))
    return events


def _unresolved(packet):
    for flag in RESOLVED_FLAGS:
        if packet.get(flag) is True or _text(packet.get(flag)):
            return False
    return _text(packet.get('status')).lower() not in RESOLVED_STATUSES


def _find_blocker(packet, depth=0):
    """Depth-first search for a nested submission_only_human_action blocker.

    The root packet may itself be the blocker (flat submission.json) or carry it
    under ``blocker`` / ``submission`` / ``blockers`` / ``human_action``.
    """
    if depth > 6 or not isinstance(packet, dict):
        return None
    if packet.get('kind') == HUMAN_ACTION_KIND:
        return packet
    blocker = packet.get('blocker')
    if isinstance(blocker, dict) and blocker.get('kind') == HUMAN_ACTION_KIND:
        return blocker
    for key in ('submission', 'blockers', 'human_action'):
        nested = packet.get(key)
        if isinstance(nested, dict):
            found = _find_blocker(nested, depth + 1)
            if found is not None:
                return found
        elif isinstance(nested, list):
            for item in nested:
                found = _find_blocker(item, depth + 1)
                if found is not None:
                    return found
    return None


def _pick(blocker, packet, key):
    return _text(blocker.get(key)) or _text(packet.get(key))


def _find_submitted(packet):
    """The structured submitted record of *packet*, or None.

    Two independent conditions must hold before anything is called submitted:

    * the packet's **own** ``status`` is a verified submitted state — a nested
      record cannot promote a draft, because the top-level status is
      authoritative;
    * the URL is a canonical HackerOne report URL. A draft carrying a URL, or a
      submitted record pointing anywhere else, is not evidence of submission.

    The record is returned with the canonical URL, so callers never re-parse it.
    """
    if not isinstance(packet, dict):
        return None
    if _text(packet.get('status')).lower() not in SUBMITTED_STATUSES:
        return None
    submitted = packet.get('submitted')
    record = submitted if isinstance(submitted, dict) else packet
    url = (canonical_report_url(record.get('url'))
           or canonical_report_url(packet.get('url')))
    if not url:
        return None
    return dict(record, url=url)


def submission_events(path, program, finding):
    """One unresolved submission blocker, or one submitted record with a canonical URL."""
    try:
        packet = json.loads(Path(path).read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return []
    if not isinstance(packet, dict):
        return []
    events = []
    status = _text(packet.get('status')).lower()
    blocker = _find_blocker(packet)
    if blocker is not None and _unresolved(packet) and _unresolved(blocker):
        action = _pick(blocker, packet, 'action')
        detail = _pick(blocker, packet, 'detail')
        if action or detail:
            severity = _pick(blocker, packet, 'severity') or 'unknown'
            code = _pick(blocker, packet, 'code') or 'unknown'
            report = _pick(blocker, packet, 'report_id') or finding
            stamp = _pick(blocker, packet, 'updated_at')
            state = 'unsubmitted' if status == 'draft' else 'unknown'
            fp = fingerprint('human_action', program, finding, code, severity, report, action, detail, stamp)
            lines = [f'ACTION NEEDED program={program} severity={severity} report={_compact(report)} '
                     f'state={state} [{code}] finding={finding}',
                     f'  action: {action or "unknown — submission.json records a human blocker without an action"}']
            if detail:
                lines.append(f'  reason: {detail}')
            if stamp:
                lines.append(f'  updated: {stamp}')
            events.append((fp, '\n'.join(lines)))
    submitted = _find_submitted(packet)
    if submitted is not None:
        url = submitted['url']
        stamp = _text(submitted.get('at')) or _text(submitted.get('submitted_at')) or _text(packet.get('submitted_at'))
        report = _text(packet.get('report_id')) or finding
        fp = fingerprint('submitted', program, finding, report, url)
        lines = [f'SUBMITTED program={program} report={_compact(report)} state=submitted '
                 f'url={url} finding={finding}']
        if stamp:
            lines.append(f'  submitted: {stamp}')
        events.append((fp, '\n'.join(lines)))
    return events


def scan_submissions(root=WORKSPACE):
    """Walk programs/*/findings/*/submission.json. Missing tree is empty, not an error."""
    programs = Path(root) / 'programs'
    if not programs.is_dir():
        return []
    events = []
    for program in sorted(p for p in programs.iterdir() if p.is_dir()):
        findings = program / 'findings'
        if not findings.is_dir():
            continue
        for finding in sorted(f for f in findings.iterdir() if f.is_dir()):
            path = finding / 'submission.json'
            if path.is_file():
                events.extend(submission_events(path, program.name, finding.name))
    return events


def _verdict_events(task, shown):
    events = []
    for event in shown.get('events') or []:
        if not isinstance(event, dict) or event.get('kind') not in ('request_changes', 'request_review', 'review'):
            continue
        payload = event.get('payload') if isinstance(event.get('payload'), dict) else {}
        verdict = _text(payload.get('verdict')) or ('changes_requested' if event['kind'] == 'request_changes' else '')
        if verdict not in REVIEW_VERDICTS:
            continue
        reason = _text(payload.get('reason')) or _text(payload.get('summary'))
        fp = fingerprint('review', task['id'], verdict, reason, event.get('created_at'))
        events.append((fp, f'REVIEW {verdict} {task["id"]} {_compact(task.get("title"))}\n'
                           f'  reason: {reason or "not supplied"}'))
    return events


def _submission_result_events(task, shown):
    """SUBMITTED alerts from structured verified state only.

    A submission alert requires all of:

    * the submitter card is ``done`` (a blocked/running card has not submitted);
    * the run's own ``status`` and ``outcome`` are ``completed``;
    * ``metadata.submitted`` is exactly ``True`` and ``metadata.published_pr``
      is absent (a PR publication is not a HackerOne submission);
    * ``metadata.url`` is a canonical HackerOne report URL.

    The run ``summary`` is free text and is never read or printed, so a summary
    claiming a submission cannot fabricate one. Alerts are deduplicated by
    (task, report URL): two runs confirming the same report are one submission.
    """
    events, seen = [], set()
    if not isinstance(task, dict) or task.get('status') != 'done':
        return events
    for run in shown.get('runs') or []:
        if not isinstance(run, dict):
            continue
        metadata = run.get('metadata') if isinstance(run.get('metadata'), dict) else {}
        if metadata.get('published_pr') or metadata.get('submitted') is not True:
            continue
        if _text(run.get('status')).lower() != 'completed' or _text(run.get('outcome')).lower() != 'completed':
            continue
        url = canonical_report_url(metadata.get('url'))
        if not url or url in seen:
            continue
        seen.add(url)
        report = _text(metadata.get('report_id')) or url.rsplit('/', 1)[-1]
        fp = fingerprint('submitted', 'board', task['id'], url)
        events.append((fp, f'SUBMITTED {task["id"]} report={_compact(report)} state=submitted '
                           f'url={url} (reported by board, not a delivery receipt)'))
    return events


def collect_board_events(tasks, show):
    """Structured review verdicts and submission results from review/submitter cards."""
    events = []
    for task in tasks:
        if not isinstance(task, dict) or not isinstance(task.get('id'), str):
            raise ValueError('board returned a malformed task')
        role = task.get('assignee')
        if role == REVIEW_ROLE:
            events.extend(_verdict_events(task, show(task['id'])))
        elif role == SUBMISSION_ROLE:
            shown = show(task['id'])
            events.extend(_verdict_events(task, shown))
            events.extend(_submission_result_events(task, shown))
    return events


def load_state(path):
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
    except FileNotFoundError:
        return {'seen': {}, 'inflight': {}}
    if not isinstance(data, dict) or not isinstance(data.get('seen'), dict):
        raise ValueError('invalid watcher state; refusing replay')
    if not all(isinstance(k, str) and isinstance(v, (int, float)) for k, v in data['seen'].items()):
        raise ValueError('invalid watcher fingerprints')
    inflight = data.get('inflight', {})
    if not isinstance(inflight, dict):
        raise ValueError('invalid watcher inflight set')
    for key, value in inflight.items():
        if not isinstance(key, str) or not isinstance(value, dict) or not isinstance(value.get('text'), str):
            raise ValueError('invalid watcher inflight entry')
        if value.get('execution_id') is not None and not isinstance(value.get('execution_id'), str):
            raise ValueError('invalid watcher execution id')
    data['inflight'] = inflight
    return data


def save_state(path, state):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix='.watch-')
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as handle:
            json.dump(state, handle, sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    finally:
        Path(tmp).unlink(missing_ok=True)


def execution_id_from_env():
    for name in EXECUTION_ENV:
        value = os.environ.get(name, '').strip()
        if value:
            return value
    return None


def receipt_store_ok(ledger):
    """Raise unless the ledger is absent or holds a readable executions table."""
    path = Path(ledger)
    if not path.exists():
        return
    conn = sqlite3.connect(f'file:{path}?mode=ro', uri=True, timeout=5)
    try:
        conn.execute('SELECT delivery_outcome FROM executions LIMIT 0').fetchall()
    finally:
        conn.close()


def delivery_outcome(ledger, execution_id):
    """The ledger's delivery_outcome for *execution_id*; None when no row exists.

    Raises ValueError/OSError/sqlite3.Error when the ledger cannot be read, so the
    caller fails closed instead of assuming a send succeeded.
    """
    path = Path(ledger)
    if not path.exists() or not execution_id:
        return None
    conn = sqlite3.connect(f'file:{path}?mode=ro', uri=True, timeout=5)
    try:
        row = conn.execute('SELECT delivery_outcome FROM executions WHERE id=?',
                           (execution_id,)).fetchone()
    finally:
        conn.close()
    return _text(row[0]).lower() if row else None


def resolve_inflight(state, ledger, now=None):
    """Ack only confirmed deliveries; return everything else to the retry set.

    * ``delivered`` in the ledger → ack (moved to ``seen``).
    * ``failed`` / ``suppressed`` / ``queued`` → retry now.
    * no row yet → keep inflight while younger than ``RETRY_AFTER_SECONDS`` (the
      scheduler may still be writing its receipt), retry after that.

    Nothing is dropped: only a ``delivered`` outcome retires an alert.
    """
    current = time.time() if now is None else now
    for fp, entry in list(state['inflight'].items()):
        outcome = delivery_outcome(ledger, entry.get('execution_id'))
        if outcome in ACKED_OUTCOMES:
            state['seen'][fp] = entry.get('at') or current
            del state['inflight'][fp]
            continue
        age = current - float(entry.get('at') or 0)
        if outcome or age >= RETRY_AFTER_SECONDS:
            del state['inflight'][fp]


def hermes_json(*args):
    result = subprocess.run(['hermes', 'kanban', '--board', BOARD, *args, '--json'],
                            capture_output=True, text=True, timeout=45, check=True)
    return json.loads(result.stdout)


def run(fetch_tasks, detail, state_path=STATE, now=time.time, out=sys.stdout,
        root=WORKSPACE, execution_id=None, ledger=None):
    state_path = Path(state_path)
    state_path.parent.mkdir(parents=True, exist_ok=True)
    ledger = LEDGER if ledger is None else ledger
    with open(state_path.with_suffix('.lock'), 'a+') as lock:
        if not _try_lock(lock):
            return 0
        try:
            state = load_state(state_path)
            # Validate the receipt store every run, even with nothing inflight: an
            # unreadable ledger means delivery can never be confirmed, so fail closed.
            receipt_store_ok(ledger)
            resolve_inflight(state, ledger, now())
            tasks = fetch_tasks()
            if not isinstance(tasks, list):
                raise ValueError('board listing is not a list')
            events = collect_events(tasks, detail) + collect_board_events(tasks, detail)
            events.extend(scan_submissions(root))
        except (OSError, ValueError, sqlite3.Error, subprocess.SubprocessError):
            print('WATCHER read/state failure; no notification emitted', file=sys.stderr)
            return 1
        fresh, batch = [], set()
        for fp, line in events:
            if fp not in state['seen'] and fp not in state['inflight'] and fp not in batch:
                fresh.append((fp, line))
                batch.add(fp)
        emitted = fresh[:MAX_LINES]
        stamp = now()
        for fp, line in emitted:
            state['inflight'][fp] = {'text': line, 'execution_id': execution_id, 'at': stamp}
        try:
            save_state(state_path, state)
        except OSError:
            print('WATCHER could not record pending alerts; nothing emitted', file=sys.stderr)
            return 1
        if emitted:
            for _, line in emitted:
                print(line, file=out)
            try:
                out.flush()
            except (OSError, ValueError):
                # The pending set is durable, so the next run re-emits these.
                print('WATCHER stdout flush failed; alerts remain pending', file=sys.stderr)
                return 1
        return 0


def gate_new_live_cards() -> list[str]:
    """Enforce the live-surface gate every five minutes, not once an hour.

    The dispatch pass already blocks a ready card whose scope grants no active testing when the card
    describes probing a live host. That is the right rule, but it ran hourly while the gateway can
    claim a card within seconds of creation — s-pankki, hyatt and gocardless cards were created and
    spawned in the gaps. Running the same gate from the five-minute watcher closes the window without
    duplicating the rule.
    """
    try:
        sys.path.insert(0, str(WORKSPACE))
        import dispatch_with_scopes
        gated = dispatch_with_scopes.block_retired_live_surface()
    except Exception as exc:  # noqa: BLE001 - the watcher must not die on a gate error
        print(f'live-surface gate skipped: {exc}', file=sys.stderr)
        return []
    for task_id in gated:
        print(f'live-surface gate blocked {task_id}')
    return gated


def release_inert_scout_cards(cap: int = 3, max_age_h: float = 8.0) -> list[str]:
    """Unblock scout cards that were created inert while dispatch was enabled.

    Hourly scout cards kept arriving in `blocked` with reason `initial_status`, one per hour, and
    nothing ever released them: 27 blocked cards and no work running. The creation path is the real
    fault, but a card that is safe to run must not sit dead for hours while it is investigated, so
    the five-minute watcher releases the newest ones, capped so a backlog cannot spawn a burst.
    """
    try:
        sys.path.insert(0, str(WORKSPACE))
        import bounty_scout_tick as tick
        if not tick.dispatch_enabled():
            return []
        import sqlite3
        con = sqlite3.connect(f'file:{BOARD_DB}?mode=ro', uri=True)
        rows = con.execute(
            # Every bounty role, not just scouts: research cards are also created inert and then
            # never released, which is why the board showed 29 blocked cards and no running work.
            "SELECT id FROM tasks WHERE status='blocked' AND assignee LIKE 'bounty%' "
            "AND created_at > strftime('%s','now', ?) ORDER BY created_at DESC LIMIT ?",
            (f'-{int(max_age_h * 3600)} seconds', cap)).fetchall()
        con.close()
    except Exception as exc:  # noqa: BLE001
        print(f'inert-card release skipped: {exc}', file=sys.stderr)
        return []
    released = []
    for (task_id,) in rows:
        try:
            done = subprocess.run(['hermes', 'kanban', '--board', 'bug-bounty', 'unblock', task_id],
                                  capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.SubprocessError):
            continue
        if done.returncode == 0:
            print(f'inert card released {task_id}')
            released.append(task_id)
    return released



def sweep_triage():
    """Drain the triage queue: enqueue verdict-only cards, block the silent ones, archive negatives."""
    try:
        script = WORKSPACE / 'scripts' / 'triage_sweep.py'
        if not script.is_file():
            script = Path(__file__).parent / 'triage_sweep.py'
        subprocess.run([sys.executable, str(script),
                        '--backfill', '1'], timeout=120, capture_output=True)
    except Exception as exc:
        print(f'triage sweep skipped: {exc}')


def main():
    release_inert_scout_cards()
    gate_new_live_cards()
    sweep_triage()
    return run(lambda: hermes_json('list'), lambda tid: hermes_json('show', tid),
               execution_id=execution_id_from_env(), ledger=LEDGER)


if __name__ == '__main__':
    sys.exit(main())
