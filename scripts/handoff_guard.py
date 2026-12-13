"""Fail-closed Scout -> Researcher -> Reviewer handoff contract.

Every check here is a denial unless the evidence proves the gate is met. Nothing
in this module contacts a target, submits a report, or creates a live card: it
reads an isolated Kanban board (HERMES_KANBAN_HOME / HERMES_KANBAN_DB) and
validates packets on disk.

Gates, in pipeline order:
  1. board        - the dedicated board only, bound to the actual connection
  2. workspace    - absolute `dir:` workspace, the shared workspace root
  3. lineage      - Scout -> Researcher -> Reviewer parent/child edges present
  4. idempotency  - stable, role-scoped key so retries reuse the same card
  5. cash         - verified cash eligibility (scope_guard.cash_eligible)
  6. synthetic    - synthetic/test cases must be inactive (never dispatchable)
  7. review       - independent, non-author review that passed
  8. pipeline     - pipeline_guard.validate() passes on the packet
  9. submission   - specific owner approval before any public report submission

Board binding is the load-bearing part. Hermes resolves a board DB from
`HERMES_KANBAN_DB`, then the explicit `board=` argument, then the current-board
context. Inside a dispatched worker or a delegated descendant the env pin
deliberately outranks `board=`, so a caller that merely *validated* the label
could read `default` while believing it read `bug-bounty`. `open_board` therefore
opens the connection and proves, from the connection itself, that it is the
dedicated board's file.
"""
import argparse
import json
import os
import re
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pipeline_guard  # noqa: E402
import scope_guard  # noqa: E402

DEDICATED_BOARD = 'bug-bounty'
SHARED_WORKSPACE = Path(os.environ.get('BOUNTY_WORKSPACE', str(Path.home() / 'bounty-workspace')))
ROLES = ('scout', 'researcher', 'reviewer')
# The profile that owns each role's card. A card assigned to any other profile
# (or to none) is not that role's work, so the handoff denies.
ASSIGNEES = {'scout': 'bounty-scout', 'researcher': 'bounty', 'reviewer': 'bounty-reviewer'}
TERMINAL_STATUSES = ('done', 'archived')
SYNTHETIC_PREFIX = 'synthetic-'
MAX_REVIEW_AGE = timedelta(hours=24)
# Scope freshness is owned by scope_guard so every gate shares one window.
MAX_SCOPE_AGE = scope_guard.MAX_SCOPE_AGE
# A card that is dispatchable could be picked up by the dispatcher and act on a
# real target. Synthetic cases must never be in one of these states.
DISPATCHABLE = ('ready', 'running')
KEY = re.compile(r'^(?P<role>[a-z]+):(?P<case>[A-Za-z0-9][A-Za-z0-9._-]{0,127})$')
CASE_ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}')
# Environment variables that can redirect which board DB a connection opens.
KANBAN_ENV = ('HERMES_KANBAN_DB', 'HERMES_KANBAN_BOARD', 'HERMES_KANBAN_TASK',
              'HERMES_KANBAN_HOME', 'HERMES_DELEGATED_CHILD_CONTEXT')
DEFAULT_HERMES_AGENT_DIR = str(Path.home() / '.hermes' / 'hermes-agent')


class HandoffDenied(ValueError):
    """The handoff is refused. Callers must stop, not reroute."""


def nonempty(value):
    return isinstance(value, str) and bool(value.strip())


def deny(message):
    raise HandoffDenied(message)


# --- kanban layer ---------------------------------------------------------

def _ensure_src_on_path():
    src = Path(__file__).resolve().parents[1] / 'src'
    if src.is_dir():
        text = str(src)
        if text not in sys.path:
            sys.path.insert(0, text)


def load_kanban():
    """Return ``(kanban_db, connect)`` from Hermes, or fall back to ``board_store``.

    ``hermes_bootstrap`` is deliberately NOT imported: it takes dependency
    leases and can write under the installation, so a read-only install could
    not run the offline suite. When Hermes ``kanban_db`` cannot be imported
    (e.g. stock Python without ``ruamel.yaml``), falls back seamlessly to the
    decoupled SQLite store in ``bounty_hunter.security.board_store``.
    """
    agent_dir = os.environ.get('HERMES_AGENT_DIR', DEFAULT_HERMES_AGENT_DIR)
    if agent_dir not in sys.path:
        sys.path.insert(0, agent_dir)
    try:
        from hermes_cli import kanban_db
        from hermes_cli.kanban_db_connect import connect
        return kanban_db, connect
    except ImportError:
        _ensure_src_on_path()
        from bounty_hunter.security import board_store
        return board_store, board_store.connect


# --- 1. board -------------------------------------------------------------

def check_board(board):
    """Only the dedicated board is acceptable; `default` and any other slug deny.

    This validates the *label*. It never proves which database a connection
    opened -- use `open_board` for that.
    """
    if not isinstance(board, str) or not nonempty(board):
        deny('board must be a nonempty string')
    if board != DEDICATED_BOARD:
        deny(f'handoffs require the dedicated board {DEDICATED_BOARD!r}, not {board!r}')
    return board


def dedicated_db_path(board=DEDICATED_BOARD):
    """Absolute path of the dedicated board's DB, ignoring redirecting env pins.

    ``HERMES_KANBAN_DB`` is dropped for the duration of the resolution because it
    is exactly the pin that can point a "bug-bounty" request at another file.
    """
    check_board(board)
    kanban_db, _ = load_kanban()
    saved = os.environ.pop('HERMES_KANBAN_DB', None)
    try:
        return Path(kanban_db.kanban_db_path(board=board)).expanduser().resolve()
    finally:
        if saved is not None:
            os.environ['HERMES_KANBAN_DB'] = saved


def bound_db_path(conn):
    """The DB file an open connection is *actually* using, per SQLite itself."""
    try:
        rows = conn.execute('PRAGMA database_list').fetchall()
    except sqlite3.Error as exc:
        deny(f'cannot inspect the board connection: {exc}')
    for row in rows:
        name, file = row[1], row[2]
        if name == 'main':
            if not nonempty(file):
                deny('board connection has no on-disk database; refusing an in-memory board')
            return Path(file).expanduser().resolve()
    deny('board connection exposes no main database')


def check_bound(conn, board=DEDICATED_BOARD):
    """Refuse a connection that is not the dedicated board's database.

    This is the binding check: it compares the connection's real file with the
    dedicated board path, so a worker env pin, a descendant fence, or an
    ambient current-board setting cannot smuggle another board in.
    """
    expected = dedicated_db_path(board)
    actual = bound_db_path(conn)
    if actual != expected:
        deny(f'connection is not bound to the dedicated board {board!r}: '
             f'opened {str(actual)!r}, expected {str(expected)!r}')
    return actual


def open_board(board=DEDICATED_BOARD):
    """Open the dedicated board and prove the connection is that board.

    Refuses before connecting when the label is wrong and when the board does
    not exist (a missing board is never created here -- creation is an explicit
    owner action, and a silent empty board would read as "no handoff").

    The binding decision is made from the connection itself, never from the
    request: inside a dispatched worker or a delegated descendant the env pin
    outranks ``board=``, so a process pinned to the dedicated board is accepted
    and one pinned elsewhere is denied as unbound.
    """
    check_board(board)
    if not _board_exists(board):
        deny(f'dedicated board {board!r} does not exist; it must be created explicitly')
    _, connect = load_kanban()
    try:
        conn = connect(board=board)
    except (OSError, sqlite3.Error, ValueError) as exc:
        deny(f'cannot open the dedicated board {board!r}: {exc}')
    try:
        check_bound(conn, board)
    except BaseException:
        conn.close()
        raise
    return conn


def _board_exists(board):
    try:
        kanban_db, _ = load_kanban()
        return bool(kanban_db.board_exists(board))
    except (OSError, ValueError, sqlite3.Error):
        return False


# --- 2. workspace ---------------------------------------------------------

def check_workspace(workspace_kind, workspace_path, root=SHARED_WORKSPACE):
    """Absolute `dir:` workspace under the shared root; scratch/relative denies."""
    if workspace_kind != 'dir':
        deny(f'workspace must be a persistent dir workspace, not {workspace_kind!r}')
    if not nonempty(workspace_path):
        deny('workspace_path must be a nonempty absolute path')
    path = Path(workspace_path)
    if not path.is_absolute():
        deny(f'workspace_path must be absolute, not {workspace_path!r}')
    if '..' in path.parts:
        deny(f'workspace_path must not contain dot segments: {workspace_path!r}')
    try:
        path.relative_to(Path(root))
    except ValueError:
        deny(f'workspace_path must stay under the shared workspace {root}: {workspace_path!r}')
    return path


# --- 4. idempotency -------------------------------------------------------

def idempotency_key(role, case_id):
    """Stable key: same role + case always maps to the same card, so retries reuse it."""
    if role not in ROLES:
        deny(f'unknown role {role!r}')
    if not nonempty(case_id) or not CASE_ID.fullmatch(case_id):
        deny(f'case id must be a safe identifier, not {case_id!r}')
    return f'{role}:{case_id}'


def check_key(role, case_id, key):
    """The card's stored key must equal the derived key, or a retry forks a new card."""
    expected = idempotency_key(role, case_id)
    if key != expected:
        deny(f'idempotency key must be {expected!r}, not {key!r}')
    return key


def parse_key(key):
    match = KEY.fullmatch(key or '')
    if not match or match.group('role') not in ROLES:
        deny(f'malformed handoff idempotency key: {key!r}')
    return match.group('role'), match.group('case')


# --- 6. synthetic cases ---------------------------------------------------

def is_synthetic(case_id):
    return isinstance(case_id, str) and case_id.startswith(SYNTHETIC_PREFIX)


def check_inactive_synthetic(case_id, statuses):
    """A synthetic case must be inactive: no card of its lineage may be dispatchable."""
    if not is_synthetic(case_id):
        return False
    if not isinstance(statuses, (list, tuple)) or not statuses:
        deny(f'synthetic case {case_id} has no cards to prove inactivity')
    live = [s for s in statuses if s in DISPATCHABLE]
    if live:
        deny(f'synthetic case {case_id} is active ({live[0]}); it must stay inactive')
    return True


# --- 5. cash eligibility --------------------------------------------------

def check_cash(scope, now=None, max_age=MAX_SCOPE_AGE):
    """Verified cash-paying program with policy evidence; delegates to scope_guard.

    Two shapes are accepted:

    * active HTTP testing -- ``allow_active_testing: true`` with exact
      ``eligible_http_assets``;
    * source-only -- ``allow_active_testing: false``, ``in_scope: []``, no HTTP
      assets, and at least one pinned, explicitly bounty-eligible source asset.

    A source-only scope is *not* a weaker gate: it still needs the cash gates,
    an active program, and verified eligibility for every source it names.

    Both shapes must carry a timezone-aware ``verified_at`` no older than
    ``max_age`` (24h by default). A stale verification denies because the
    program may have paused or changed its payout since it was recorded.
    """
    if not isinstance(scope, dict):
        deny('scope must be an object')
    try:
        scope_guard.validate_scope(scope)
        scope_guard.check_fresh(scope, now=now, max_age=max_age)
        if scope.get('allow_active_testing') is True:
            scope_guard.cash_eligible(scope)
            scope_guard.eligible_assets(scope)
        else:
            _check_source_only(scope)
    except HandoffDenied:
        raise
    except (ValueError, TypeError) as exc:
        deny(f'cash eligibility not verified: {exc}')
    if scope.get('status') != 'active':
        deny(f"program status is {scope.get('status')!r}, not active")
    if scope.get('cash_bounty_verified') is not True:
        deny('cash_bounty_verified must be true')
    return True


def _check_source_only(scope):
    """Source-only scope: no HTTP testing, verified bounty-eligible pinned sources."""
    if scope.get('allow_active_testing') is not False:
        deny('allow_active_testing must be exactly false for a source-only scope')
    if scope.get('in_scope') != []:
        deny('source-only scope must not authorize in-scope HTTP hostnames')
    if scope.get('out_of_scope', []) != []:
        deny('source-only scope must not carry HTTP out-of-scope hostnames')
    assets = scope.get('eligible_http_assets', [])
    if assets not in ([], None):
        deny('source-only scope must not authorize HTTP assets')
    # cash_eligible() rejects a missing eligible_http_assets key outright; a
    # source-only scope has nothing HTTP-testable, so an absent list means the
    # same as an empty one and is supplied here rather than exempting the gate.
    probe = dict(scope, eligible_http_assets=[])
    scope_guard.cash_eligible(probe)
    sources = scope.get('source_assets')
    if not isinstance(sources, list) or not sources:
        deny('source-only scope requires at least one pinned source asset')
    for item in sources:
        if not isinstance(item, dict):
            deny('each source asset must be an object')
        if item.get('bounty_eligible') is not True:
            deny(f"source asset {item.get('url')!r} is not explicitly bounty-eligible")
        if not nonempty(item.get('ref')) or not item['ref'].strip():
            deny(f"source asset {item.get('url')!r} is not pinned to a ref")


# --- 7. independent review ------------------------------------------------

def parse_time(value, label):
    if not nonempty(value):
        deny(f'{label} must be a nonempty ISO-8601 timestamp')
    text = value.strip()
    try:
        stamp = datetime.fromisoformat(text[:-1] + '+00:00' if text.endswith('Z') else text)
    except ValueError as exc:
        raise HandoffDenied(f'{label} is not an ISO-8601 timestamp') from exc
    if stamp.tzinfo is None:
        deny(f'{label} must carry a timezone')
    return stamp


def check_review(review, case_id, author, now=None, max_age=MAX_REVIEW_AGE):
    """Review must be independent of the researcher and passed, recently."""
    if not isinstance(review, dict):
        deny('review record is missing')
    if review.get('verdict') != 'pass':
        deny('review verdict is not pass')
    if review.get('case_id') != case_id:
        deny('review is for a different case')
    reviewer = review.get('reviewer')
    if not nonempty(reviewer):
        deny('review.reviewer must name the reviewing profile')
    if reviewer == author:
        deny(f'review is not independent: {reviewer} authored the work')
    if reviewer != ASSIGNEES['reviewer']:
        deny(f"review must come from {ASSIGNEES['reviewer']!r}, not {reviewer!r}")
    if review.get('independent') is not True:
        deny('review.independent must be true')
    for key in ('independent_reproduction', 'scope_confirmed', 'duplicate_check_confirmed', 'evidence_confirmed'):
        if review.get(key) is not True:
            deny(f'review.{key} must be true')
    if not nonempty(review.get('notes')):
        deny('review notes are required')
    reviewed = parse_time(review.get('reviewed_at'), 'review.reviewed_at')
    age = (now or datetime.now(timezone.utc)) - reviewed
    if age < timedelta(0) or age > max_age:
        deny(f'review is stale or in the future (age {age}); re-review before submission')
    return reviewer


# --- 8. pipeline_guard ----------------------------------------------------

def check_pipeline(case_dir, finding_dir, now=None):
    """Delegate the packet gate to the existing pipeline_guard; any denial denies."""
    try:
        return pipeline_guard.validate(Path(case_dir), Path(finding_dir), now=now)
    except (pipeline_guard.InvalidPacket, OSError, ValueError) as exc:
        deny(f'pipeline_guard denied the packet: {exc}')


# --- 9. submission approval -----------------------------------------------

def check_submission_approval(approval, case_id, finding_id, now=None):
    """Owner approval must name this exact case and finding, and be recent.

    A blanket or reused approval is refused: approval is per public report.
    """
    if not isinstance(approval, dict):
        deny('submission requires a specific owner approval record')
    if approval.get('approver') != 'owner':
        deny('submission approval must come from the owner')
    if approval.get('case_id') != case_id or approval.get('finding_id') != finding_id:
        deny('approval does not name this exact case and finding')
    if approval.get('action') != 'submit-public-report':
        deny('approval must authorize submit-public-report')
    if approval.get('approved') is not True:
        deny('approval.approved must be true')
    if not nonempty(approval.get('approval_id')):
        deny('approval must carry a unique approval_id')
    if approval.get('consumed') is True:
        deny('approval was already consumed by a prior submission')
    if not nonempty(approval.get('scope_hash')):
        deny('approval must pin the scope_hash it was granted against')
    approved = parse_time(approval.get('approved_at'), 'approval.approved_at')
    age = (now or datetime.now(timezone.utc)) - approved
    if age < timedelta(0) or age > MAX_REVIEW_AGE:
        deny(f'approval is stale or in the future (age {age}); ask the owner again')
    return approval['approval_id']


# --- board lineage --------------------------------------------------------

def load_cards(conn):
    """Read every card on the isolated board as plain dicts (no writes)."""
    rows = conn.execute(
        'SELECT id, title, status, assignee, workspace_kind, workspace_path, '
        'idempotency_key FROM tasks'
    ).fetchall()
    return [dict(row) for row in rows]


def load_links(conn):
    rows = conn.execute('SELECT parent_id, child_id FROM task_links').fetchall()
    return [(row['parent_id'], row['child_id']) for row in rows]


def same_case(key_case, case_id):
    """Exact case identity.

    A forked key (`<case>-retry`) is NOT a different case: it is a second card
    for the same role and must be caught as a duplicate. Conversely
    `case-extra` is its own case and must never be confused with `case`.
    """
    return key_case == case_id


def _independent_cases(parsed):
    """Case ids on the board that stand on their own, not as a fork of another.

    A case is independent when it is named by an exact key. A longer id is only
    independent when it is *not* a suffix of another case that is itself present:
    `case-extra` alongside `case` is its own case, while a lone
    `case-retry` card is a fork of `case`.
    """
    exact = {key_case for _, _, key_case in parsed}
    return {
        key_case for key_case in exact
        if not any(key_case != other and key_case.startswith(other + '-') for other in exact)
    }


def _belongs_to_case(card, key_case, case_id, other_cases, links, members):
    """Whether a card with a longer key is a retry fork of ``case_id``.

    Key shape alone cannot tell `case-retry` from `case-extra`, so the board's
    own evidence decides. A longer key is a fork of ``case_id`` when it is not an
    independent case AND at least one of these holds:

    * it is linked into this case's lineage (the forked card was wired in);
    * it shares this case's workspace (it is work on the same case directory);
    * no card of this case exists under the exact key yet (a lone fork).

    A card whose workspace names the longer id, or that is linked to another
    case's cards, belongs to that other case and is ignored here.
    """
    if key_case == case_id:
        return False
    if not key_case.startswith(case_id + '-'):
        return False
    if key_case in other_cases:
        return False
    workspace = card.get('workspace_path')
    if nonempty(workspace):
        try:
            name = Path(workspace).name
        except (TypeError, ValueError):
            name = ''
        # The card's workspace names the longer id: it is that case's work.
        if name == key_case:
            return False
    if _linked_to(card['id'], [other['id'] for other in members], links):
        return True
    if not members:
        return True
    return any(nonempty(workspace) and workspace == other.get('workspace_path') for other in members)


def _linked_to(card_id, member_ids, links):
    """True when ``card_id`` has a parent/child edge to any card in ``member_ids``."""
    others = set(member_ids) - {card_id}
    return any((card_id, other) in links or (other, card_id) in links for other in others)

def lineage(cards, links, case_id):
    """Return {role: card} for the case, refusing missing/duplicate/ambiguous roles.

    Any card whose key names this role and this case (including a forked key) is
    part of the lineage, so a second card for a role cannot hide behind a new key.
    The parent/child edges must be exactly the pipeline's, with no stray parent
    on any role: a shortcut edge or a foreign parent denies.
    """
    if not nonempty(case_id) or not CASE_ID.fullmatch(case_id):
        deny(f'case id must be a safe identifier, not {case_id!r}')
    by_id = {card['id']: card for card in cards}
    parsed = []
    for card in cards:
        key = card.get('idempotency_key')
        if not key:
            continue
        try:
            parsed.append((card, *parse_key(key)))
        except HandoffDenied:
            continue
    # Cases that exist on this board in their own right. A longer key naming one
    # of them is that case; any other longer key is a fork of this case.
    other_cases = _independent_cases(parsed) - {case_id}
    exact = [item for item in parsed if item[2] == case_id]
    found = {}
    for card, role, _ in exact:
        if role in found:
            deny(f'case {case_id} has more than one {role} card; lineage is ambiguous')
        found[role] = card
    members = list(found.values())
    for card, role, key_case in parsed:
        if key_case == case_id:
            continue
        if not _belongs_to_case(card, key_case, case_id, other_cases, links, members):
            continue
        if role in found:
            deny(f'case {case_id} has more than one {role} card; lineage is ambiguous')
        found[role] = card
    missing = [role for role in ROLES if role not in found]
    if missing:
        deny(f'case {case_id} is missing handoff card(s): {", ".join(missing)}')
    for role, card in found.items():
        if card['id'] not in by_id:
            deny(f'{role} card {card["id"]} is not on this board')
    edges = set(links)
    for parent, child in (('scout', 'researcher'), ('researcher', 'reviewer')):
        if (found[parent]['id'], found[child]['id']) not in edges:
            deny(f'case {case_id} lacks the {parent} -> {child} parent/child link')
    # No card in the lineage may have any other parent: a shortcut edge, a
    # foreign-case parent, or a back edge all mean the chain is not the pipeline.
    ids = {card['id']: role for role, card in found.items()}
    expected_parent = {'researcher': found['scout']['id'], 'reviewer': found['researcher']['id']}
    for parent_id, child_id in links:
        if child_id not in ids:
            continue
        role = ids[child_id]
        if role == 'scout':
            deny(f'case {case_id} scout card has an unexpected parent ({parent_id})')
        if parent_id != expected_parent[role]:
            deny(f'case {case_id} {role} card has an unexpected parent ({parent_id})')
    return found


def check_handoff(conn, case_id, author, now=None):
    """Validate the whole durable handoff for one case on the dedicated board."""
    check_bound(conn, DEDICATED_BOARD)
    cards = load_cards(conn)
    links = load_links(conn)
    found = lineage(cards, links, case_id)
    for role, card in found.items():
        check_key(role, case_id, card['idempotency_key'])
        if card.get('assignee') != ASSIGNEES[role]:
            deny(f'{role} card has assignee {card.get("assignee")!r}, '
                 f'not {ASSIGNEES[role]!r}')
        check_workspace(card['workspace_kind'], card['workspace_path'])
    if author == ASSIGNEES['reviewer']:
        deny(f'review is not independent: {author} is the reviewer for this case')
    check_inactive_synthetic(case_id, [card['status'] for card in found.values()])
    if found['reviewer']['status'] not in TERMINAL_STATUSES:
        deny(f'reviewer card is {found["reviewer"]["status"]}, not done')
    return found


def submit_gate(case_dir, finding_dir, review, approval, case_id, author, now=None):
    """Everything a public report submission needs. Any failure denies."""
    scope_path = Path(case_dir) / 'scope.json'
    try:
        scope = json.loads(scope_path.read_text(encoding='utf-8'))
    except (OSError, ValueError) as exc:
        deny(f'cannot read scope.json: {exc}')
    check_cash(scope, now=now)
    finding_id = check_pipeline(case_dir, finding_dir, now=now)
    check_review(review, case_id, author, now=now)
    if not isinstance(approval, dict):
        deny('submission requires a specific owner approval record')
    if approval.get('scope_hash') != scope_hash(scope):
        deny('approval scope_hash does not match the current scope')
    return finding_id, check_submission_approval(approval, case_id, finding_id, now=now)


def scope_hash(scope):
    """Stable digest of the scope that an approval is bound to."""
    import hashlib
    payload = json.dumps(scope, sort_keys=True, separators=(',', ':')).encode('utf-8')
    return hashlib.sha256(payload).hexdigest()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--board', required=True)
    parser.add_argument('--case-id', required=True)
    parser.add_argument('--author', required=True)
    parser.add_argument('--workspace', type=Path, default=SHARED_WORKSPACE)
    args = parser.parse_args(argv)
    try:
        check_board(args.board)
        conn = open_board(args.board)
        try:
            found = check_handoff(conn, args.case_id, args.author)
        finally:
            conn.close()
    except (HandoffDenied, OSError, ValueError, ImportError, sqlite3.Error) as exc:
        print(f'DENIED: {exc}', file=sys.stderr)
        return 1
    print('Handoff checks passed: ' + ', '.join(f'{k}={v["id"]}' for k, v in sorted(found.items())))
    print('Independent review and specific owner approval are still required before submission.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
