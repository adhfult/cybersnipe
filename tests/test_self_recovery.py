"""Tests for self-recovery: stale block reaping and scope publication at dispatch time.

The pipeline is fail-closed by design, which is right for one run and wrong for a chain: nothing
cleared a block, so one transient failure halted every later tick. These tests pin the recovery
rules, especially the ones that must NOT fire -- a card with a real error, or one that keeps
re-blocking, stays blocked for a human.
"""
import json
import subprocess
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parents[1]))
import bounty_scout_tick as tick


def completed(payload, returncode=0):
    return subprocess.CompletedProcess(
        args=['hermes'], returncode=returncode,
        stdout=json.dumps(payload) if not isinstance(payload, str) else payload, stderr='')


def blocked_card(card_id='t_x', age_s=7200, error=None, recurrences=0, assignee=None,
                 started_s=None):
    card = {'id': card_id, 'status': 'blocked', 'created_at': time.time() - age_s, 'blocked_at': time.time() - age_s,
            'last_failure_error': error, 'block_recurrences': recurrences}
    if assignee is not None:
        card['assignee'] = assignee
    if started_s is not None:
        card['started_at'] = started_s
    return card


class ReapStaleBlocksTests(unittest.TestCase):
    def _run(self, cards, unblock_rc=0, kinds=None, completions=None, live=None, crashes=None):
        calls = []

        def runner(argv, **kwargs):
            calls.append(argv)
            if 'unblock' in argv:
                return completed('', returncode=unblock_rc)
            return completed(cards)

        with mock.patch.object(tick, '_block_kinds', return_value=kinds if kinds is not None else {
                c['id']: '' if c['last_failure_error'] else 'initial_status' for c in cards}), \
             mock.patch.object(tick, '_completions_by_assignee',
                               return_value=completions or {}), \
             mock.patch.object(tick, '_live_profiles', return_value=live or set()), \
             mock.patch.object(tick, '_crash_counts', return_value=crashes or {}):
            freed = tick.reap_stale_blocks(runner=runner)
        return freed, calls

    def test_reaps_old_block_with_no_error(self):
        freed, calls = self._run([blocked_card()])
        self.assertEqual([f[0] for f in freed], ['t_x'])
        self.assertTrue(any('unblock' in c for c in calls))

    def test_keeps_a_card_with_a_recorded_error(self):
        # A recorded error is a real failure; a human should read it, not have it silently freed.
        freed, calls = self._run([blocked_card(error='worker crashed')])
        self.assertEqual(freed, [])
        self.assertFalse(any('unblock' in c for c in calls))

    def test_creation_age_never_overrides_an_unknown_or_recent_hold(self):
        for value in (None, time.time(), 'nan', '-inf'):
            card = blocked_card()
            card['blocked_at'] = value
            self.assertEqual(self._run([card])[0], [])
        for kinds in ({}, {'t_x': ''}, {'t_x': 'owner_hold'}):
            self.assertEqual(self._run([blocked_card()], kinds=kinds)[0], [])

    def test_keeps_a_recent_block(self):
        freed, _ = self._run([blocked_card(age_s=60)])
        self.assertEqual(freed, [])

    def test_keeps_a_card_that_keeps_reblocking(self):
        # Reaped three times already: it is genuinely stuck, not transiently blocked.
        freed, _ = self._run([blocked_card(recurrences=3)])
        self.assertEqual(freed, [])

    def test_unblock_failure_is_not_reported_as_freed(self):
        freed, _ = self._run([blocked_card()], unblock_rc=1)
        self.assertEqual(freed, [])

    def test_unreadable_board_is_not_an_error(self):
        runner = mock.Mock(return_value=completed('not json'))
        self.assertEqual(tick.reap_stale_blocks(runner=runner), [])

    def test_missing_binary_does_not_raise(self):
        runner = mock.Mock(side_effect=OSError('no hermes'))
        self.assertEqual(tick.reap_stale_blocks(runner=runner), [])

    def test_never_reaps_a_capability_block(self):
        # The case is unmounted: the fix is outside the card, so a retry can only re-block. This
        # is the loop that spent two reviewer runs on an unmounted Chainlink case.
        card = blocked_card(assignee='bounty-reviewer', started_s=time.time() - 4000)
        freed, calls = self._run([card], kinds={'t_x': 'capability'})
        self.assertEqual(freed, [])
        self.assertFalse(any('unblock' in c for c in calls))

    def test_never_reaps_a_needs_input_block(self):
        freed, _ = self._run([blocked_card()], kinds={'t_x': 'needs_input'})
        self.assertEqual(freed, [])

    def test_reaps_an_infrastructure_failure_once_the_profile_recovered(self):
        # A credentials/owner blip parks the card; a later successful run by the same profile is
        # the evidence that retrying is safe now.
        started = time.time() - 4000
        card = blocked_card(error='pid 1 exited with code 1 [managed worker lost: '
                                  'managed_worker_failed] Kanban owner refused: '
                                  'Kanban execution unknown; retained by owner',
                            assignee='bounty-scout', started_s=started)
        freed, _ = self._run([card], completions={'bounty-scout': started + 600})
        self.assertEqual([f[0] for f in freed], ['t_x'])

    def test_keeps_an_infrastructure_failure_with_no_later_success(self):
        started = time.time() - 4000
        card = blocked_card(error='managed worker lost: managed_worker_failed',
                            assignee='bounty-scout', started_s=started)
        freed, _ = self._run([card], completions={'bounty-scout': started - 600})
        self.assertEqual(freed, [])

    def test_keeps_a_content_failure_even_after_a_later_success(self):
        # A scope or handoff failure is about the work, not the plumbing: retrying it repeats it.
        started = time.time() - 4000
        card = blocked_card(error='handoff.json missing: no program selected',
                            assignee='bounty-scout', started_s=started)
        freed, _ = self._run([card], completions={'bounty-scout': started + 600})
        self.assertEqual(freed, [])

    def test_reaps_an_infrastructure_failure_while_that_profile_is_running_later_work(self):
        # A later completion is not the only evidence: a profile mid-run with a fresh heartbeat
        # can obviously start a worker, so the retry is safe now.
        started = time.time() - 4000
        card = blocked_card(error='pid 1 exited with code 1 [managed worker lost]',
                            assignee='bounty-researcher', started_s=started)
        freed, _ = self._run([card], live={'bounty-researcher'})
        self.assertEqual([f[0] for f in freed], ['t_x'])

    def test_stops_retrying_after_the_crash_budget(self):
        # A card that crashes on every dispatch is the card, not the plumbing: one Sorare card was
        # freed hourly and crashed 120 times overnight before this cap existed.
        started = time.time() - 4000
        card = blocked_card(error='managed worker lost: managed_worker_failed',
                            assignee='bounty', started_s=started)
        freed, _ = self._run([card], completions={'bounty': started + 600},
                             crashes={'t_x': tick.MAX_INFRA_RETRIES})
        self.assertEqual(freed, [])

    def test_keeps_an_infrastructure_failure_when_that_profile_is_idle(self):
        started = time.time() - 4000
        card = blocked_card(error='managed worker lost: managed_worker_failed',
                            assignee='bounty-researcher', started_s=started)
        freed, _ = self._run([card], live={'bounty-scout'})
        self.assertEqual(freed, [])


class PublishLatestScopeTests(unittest.TestCase):
    def test_publishes_for_a_running_research_card(self):
        cards = [{'id': 't_r', 'status': 'running',
                  'workspace_path': '/var/lib/hermes/bounty-workspace/cases/research-x'}]
        runner = mock.Mock(return_value=completed(cards))
        with mock.patch.object(tick, 'publish_researcher_scope',
                               return_value=(True, 'ok')) as publish:
            name = tick.publish_latest_research_scope(runner=runner)
        self.assertEqual(name, 'research-x')
        publish.assert_called_once()

    def test_ignores_scout_cards(self):
        cards = [{'id': 't_s', 'status': 'running',
                  'workspace_path': '/var/lib/hermes/bounty-workspace/cases/scout-2026-01-01T00'}]
        runner = mock.Mock(return_value=completed(cards))
        with mock.patch.object(tick, 'publish_researcher_scope') as publish:
            self.assertIsNone(tick.publish_latest_research_scope(runner=runner))
        publish.assert_not_called()

    def test_no_running_cards_is_not_an_error(self):
        runner = mock.Mock(return_value=completed([]))
        self.assertIsNone(tick.publish_latest_research_scope(runner=runner))

    def test_missing_binary_does_not_raise(self):
        runner = mock.Mock(side_effect=OSError('no hermes'))
        self.assertIsNone(tick.publish_latest_research_scope(runner=runner))


class GrantCheckTests(unittest.TestCase):
    def test_the_scout_is_told_to_check_the_grant_first(self):
        self.assertIn('GRANT CHECK', tick.BODY)
        self.assertIn('has_grant', tick.BODY)
        self.assertIn('do NOT create a research card', tick.BODY)

    def test_grantless_live_selection_is_parked(self):
        import json as _j, tempfile
        from pathlib import Path as _P
        with tempfile.TemporaryDirectory() as tmp:
            case = _P(tmp) / 'cases' / 'scout-2026-11-21T00'
            case.mkdir(parents=True)
            (case / 'handoff.json').write_text(_j.dumps({
                'selected': {'program': 'hyatt', 'target': 'https://www.hyatt.com — unauthenticated GET/HEAD'},
                'research_case': 'research-hyatt'}))
            with mock.patch('active_testing_grant.has_grant', return_value=False):
                added = tick.record_grantless_selections(workspace=_P(tmp))
            self.assertEqual(added, ['hyatt'])
            parked = _j.loads((_P(tmp) / 'state' / 'parked-selections.json').read_text())
            self.assertIn('hyatt', parked['programs'])

    def test_a_granted_program_is_not_parked(self):
        import json as _j, tempfile
        from pathlib import Path as _P
        with tempfile.TemporaryDirectory() as tmp:
            case = _P(tmp) / 'cases' / 'scout-x'
            case.mkdir(parents=True)
            (case / 'handoff.json').write_text(_j.dumps({
                'selected': {'program': 'portswigger', 'target': 'https://x unauthenticated GET'},
                'research_case': 'research-x'}))
            with mock.patch('active_testing_grant.has_grant', return_value=True):
                self.assertEqual(tick.record_grantless_selections(workspace=_P(tmp)), [])


if __name__ == '__main__':
    unittest.main()
