import copy
import datetime
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / 'scripts'))
import pipeline_guard as guard


class PipelineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.case = Path(self.tmp.name) / 'case'
        self.finding = self.case / 'findings' / 'F1'
        (self.finding / 'evidence').mkdir(parents=True)
        self.scope = dict(status='active', allow_active_testing=True, program_name='Synthetic',
                          program_url='https://hackerone.com/example', policy_url='https://hackerone.com/example',
                          verified_at='2026-01-01T00:00:00Z', in_scope=['*.example.test'],
                          out_of_scope=['private.example.test'], rate_limits={}, notes='synthetic', source_assets=[],
                          cash_paying=True, policy_evidence='synthetic policy', cash_bounty_verified=True,
                          eligible_http_assets=[dict(origin='https://www.example.test', paths=['/'],
                                                     excluded_paths=[], bounty_eligible=True)])
        self.packet = dict(id='F1', title='Synthetic', asset='https://www.example.test/a',
                           scope_entry='*.example.test', summary='synthetic', confirmed_impact='synthetic',
                           reproduction_steps=['synthetic step'], evidence=['evidence/result.txt'],
                           bounty_eligible=True,
                           duplicate_check=dict(status='completed', queries=['synthetic query'],
                                                sources='synthetic source', results='synthetic result'))
        self.review = dict(finding_id='F1', verdict='pass', independent_reproduction=True, scope_confirmed=True,
                           duplicate_check_confirmed=True, evidence_confirmed=True, notes='synthetic review')
        self.write(self.case / 'scope.json', self.scope)
        self.write(self.finding / 'finding.json', self.packet)
        self.write(self.finding / 'review.json', self.review)
        for p in ('evidence/result.txt', 'report.md', 'reproduction.md'):
            (self.finding / p).write_text('synthetic data', encoding='utf-8')

    def write(self, path, obj): path.write_text(json.dumps(obj), encoding='utf-8')
    NOW = datetime.datetime(2026, 1, 1, 12, tzinfo=datetime.timezone.utc)  # fixed clock: 12h after verified_at
    def check(self, now=None): return guard.validate(self.case, self.finding, now=now or self.NOW)

    def test_scope_freshness_fails_closed(self):
        day = datetime.timedelta(days=1)
        self.assertEqual(self.check(self.NOW + day - datetime.timedelta(hours=12)), 'F1')  # exactly 24h old
        with self.assertRaises(guard.InvalidPacket): self.check(self.NOW + day)  # 36h old
        with self.assertRaises(guard.InvalidPacket): self.check(self.NOW - day)  # verified in the future
        for stamp in ('yesterday', '2026-01-01T00:00:00', ''):  # unparsable, no timezone, empty
            self.scope['verified_at'] = stamp; self.write(self.case / 'scope.json', self.scope)
            with self.subTest(stamp=stamp), self.assertRaises(guard.InvalidPacket): self.check()

    def test_missing_or_non_string_verification_is_an_invalid_packet_not_a_crash(self):
        # Regression: a missing verified_at used to raise AttributeError (KeyError/TypeError
        # on .strip()) out of validate(), which callers do not catch as InvalidPacket.
        for stamp in (None, 0, 12345, [], {}):
            self.scope['verified_at'] = stamp; self.write(self.case / 'scope.json', self.scope)
            with self.subTest(stamp=stamp), self.assertRaises(guard.InvalidPacket): self.check()
        del self.scope['verified_at']; self.write(self.case / 'scope.json', self.scope)
        with self.assertRaises(guard.InvalidPacket): self.check()

    def test_stale_scope_message_names_the_problem(self):
        with self.assertRaises(guard.InvalidPacket) as ctx: self.check(self.NOW + datetime.timedelta(days=2))
        self.assertIn('stale', str(ctx.exception))

    def test_scope_window_is_shared_with_scope_guard(self):
        import scope_guard
        self.assertEqual(guard.MAX_SCOPE_AGE, scope_guard.MAX_SCOPE_AGE)
        self.assertEqual(guard.MAX_SCOPE_AGE, datetime.timedelta(hours=24))

    def test_owner_may_tighten_the_window(self):
        with self.assertRaises(guard.InvalidPacket):
            guard.validate(self.case, self.finding, now=self.NOW, max_age=datetime.timedelta(hours=6))

    def test_default_clock_rejects_old_verification(self):
        with self.assertRaises(guard.InvalidPacket): guard.validate(self.case, self.finding)  # real now >> 2026-01-01

    def test_valid_packet_and_draft(self):
        self.assertEqual(self.check(), 'F1')
        self.write(self.finding / 'submission.json', {'status': 'draft'})
        self.assertEqual(self.check(), 'F1')

    def test_submission_states_block_retry(self):
        for status in ('unknown', 'submitted', 'pending', '', None):
            self.write(self.finding / 'submission.json', {'status': status})
            with self.subTest(status=status), self.assertRaises(guard.InvalidPacket): self.check()

    def test_draft_with_submission_attempt_is_blocked(self):
        self.write(self.finding / 'submission.json', {'status': 'draft', 'attempted_at': '2026-01-01T12:00:00Z'})
        with self.assertRaises(guard.InvalidPacket): self.check()

    def test_review_checks_fail_closed(self):
        for key in ('independent_reproduction', 'scope_confirmed', 'duplicate_check_confirmed', 'evidence_confirmed'):
            review = copy.deepcopy(self.review); review[key] = False
            self.write(self.finding / 'review.json', review)
            with self.subTest(key=key), self.assertRaises(guard.InvalidPacket): self.check()
        (self.finding / 'review.json').unlink()
        with self.assertRaises(guard.InvalidPacket): self.check()

    def test_cash_bounty_verified_fails_closed(self):
        for value in (False, None, 'yes', 1):
            scope = copy.deepcopy(self.scope)
            if value is not None:
                scope['cash_bounty_verified'] = value
            else:
                scope.pop('cash_bounty_verified', None)
            self.write(self.case / 'scope.json', scope)
            with self.subTest(value=value), self.assertRaises(guard.InvalidPacket): self.check()
        scope = copy.deepcopy(self.scope); scope['cash_bounty_verified'] = True
        self.write(self.case / 'scope.json', scope)
        self.assertEqual(self.check(), 'F1')

    def test_finding_bounty_eligible_fails_closed(self):
        for value in (False, None, 'yes', 1):
            packet = copy.deepcopy(self.packet)
            if value is not None:
                packet['bounty_eligible'] = value
            else:
                packet.pop('bounty_eligible', None)
            self.write(self.finding / 'finding.json', packet)
            with self.subTest(value=value), self.assertRaises(guard.InvalidPacket): self.check()
        packet = copy.deepcopy(self.packet); packet['bounty_eligible'] = True
        self.write(self.finding / 'finding.json', packet)
        self.assertEqual(self.check(), 'F1')

    def test_duplicate_check_requires_queries_sources_results(self):
        for key in ('queries', 'sources', 'results'):
            packet = copy.deepcopy(self.packet); packet['duplicate_check'][key] = [] if key == 'queries' else ''
            self.write(self.finding / 'finding.json', packet)
            with self.subTest(key=key), self.assertRaises(guard.InvalidPacket): self.check()

    def test_excluded_asset_and_wrong_scope_entry(self):
        for asset, entry in [('https://private.example.test', '*.example.test'),
                             ('https://evil.test', '*.example.test'),
                             ('https://www.example.test', 'evil.test')]:
            packet = copy.deepcopy(self.packet); packet.update(asset=asset, scope_entry=entry)
            self.write(self.finding / 'finding.json', packet)
            with self.subTest(asset=asset), self.assertRaises(guard.InvalidPacket): self.check()

    def test_evidence_escape_missing_and_symlink(self):
        (self.finding / 'evidence' / 'link').symlink_to(self.finding / 'report.md')
        for evidence in (['../report.md'], ['/etc/passwd'], ['evidence/missing'], ['evidence/link']):
            packet = copy.deepcopy(self.packet); packet['evidence'] = evidence
            self.write(self.finding / 'finding.json', packet)
            with self.subTest(evidence=evidence), self.assertRaises(guard.InvalidPacket): self.check()

    def test_inactive_scope_fails(self):
        self.scope['status'] = 'inactive'; self.write(self.case / 'scope.json', self.scope)
        with self.assertRaises(guard.InvalidPacket): self.check()

    def test_source_asset_requires_pinned_ref(self):
        source = 'https://github.com/example/project'
        self.scope.update(allow_active_testing=False, in_scope=[], source_assets=[dict(url=source, ref='')])
        self.packet.update(asset=source, scope_entry=source)
        self.write(self.case / 'scope.json', self.scope); self.write(self.finding / 'finding.json', self.packet)
        with self.assertRaises(guard.InvalidPacket): self.check()

    def test_source_asset_exact_match(self):
        source = 'https://github.com/example/project'
        self.scope.update(allow_active_testing=False, in_scope=[], source_assets=[dict(url=source, ref='abc123')])
        self.packet.update(asset=source, scope_entry=source)
        self.write(self.case / 'scope.json', self.scope); self.write(self.finding / 'finding.json', self.packet)
        self.assertEqual(self.check(), 'F1')
        self.packet['asset'] += '-other'; self.write(self.finding / 'finding.json', self.packet)
        with self.assertRaises(guard.InvalidPacket): self.check()


if __name__ == '__main__': unittest.main()
