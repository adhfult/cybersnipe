"""End-to-end submission-safeguard tests. Nothing is ever submitted.

These drive the real gate chain in order -- packet, duplicate state, review, approval -- over a
synthetic case directory, and assert that every unsafe state is refused and that a fully valid
one passes. The gate returns an id; it never performs a submission, and no network is touched.
"""
import copy
import datetime
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / 'scripts'))
import handoff_guard as guard  # noqa: E402
import pipeline_guard  # noqa: E402

NOW = datetime.datetime(2026, 1, 1, 12, tzinfo=datetime.timezone.utc)
CASE = 'synthetic-submit-1'


def scope(**overrides):
    base = dict(
        status='active', allow_active_testing=True, program_name='Synthetic',
        program_url='https://hackerone.com/example', policy_url='https://hackerone.com/example',
        verified_at='2026-01-01T00:00:00Z', in_scope=['*.example.test'],
        out_of_scope=['private.example.test'], rate_limits={}, notes='synthetic',
        source_assets=[], cash_paying=True, policy_evidence='synthetic policy',
        cash_bounty_verified=True,
        eligible_http_assets=[dict(origin='https://www.example.test', paths=['/'],
                                   excluded_paths=[], bounty_eligible=True)],
    )
    base.update(overrides)
    return base


class SubmissionSafeguardTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.case = Path(self.tmp.name) / 'case'
        self.finding = self.case / 'findings' / 'F1'
        (self.finding / 'evidence').mkdir(parents=True)
        self.scope = scope()
        self.packet = dict(
            id='F1', title='Synthetic', asset='https://www.example.test/a',
            scope_entry='*.example.test', summary='synthetic', confirmed_impact='synthetic',
            reproduction_steps=['synthetic step'], evidence=['evidence/result.txt'],
            bounty_eligible=True,
            duplicate_check=dict(status='completed', queries=['synthetic query'],
                                 sources='synthetic source', results='synthetic result'),
        )
        self.review = dict(case_id=CASE, reviewer='bounty-reviewer', verdict='pass',
                           independent=True, independent_reproduction=True, scope_confirmed=True,
                           duplicate_check_confirmed=True, evidence_confirmed=True,
                           notes='synthetic review', reviewed_at='2026-01-01T06:00:00Z')
        self.approval = dict(approver='owner', case_id=CASE, finding_id='F1',
                             action='submit-public-report', approved=True,
                             approval_id='apr-1', consumed=False,
                             scope_hash=guard.scope_hash(self.scope),
                             approved_at='2026-01-01T06:00:00Z')
        self.write(self.case / 'scope.json', self.scope)
        self.write(self.finding / 'finding.json', self.packet)
        self.write(self.finding / 'review.json',
                   dict(finding_id='F1', verdict='pass', independent_reproduction=True,
                        scope_confirmed=True, duplicate_check_confirmed=True,
                        evidence_confirmed=True, notes='synthetic review'))
        for name in ('evidence/result.txt', 'report.md', 'reproduction.md'):
            (self.finding / name).write_text('synthetic data', encoding='utf-8')

    def write(self, path, obj):
        path.write_text(json.dumps(obj), encoding='utf-8')

    def gate(self, *, review=None, approval=None, now=NOW):
        return guard.submit_gate(self.case, self.finding,
                                 self.review if review is None else review,
                                 self.approval if approval is None else approval,
                                 CASE, 'bounty', now=now)

    def denied(self, **kw):
        with self.assertRaises(guard.HandoffDenied) as ctx:
            self.gate(**kw)
        return str(ctx.exception)

    # --- the happy path -----------------------------------------------------

    def test_a_fully_valid_packet_passes_and_returns_ids(self):
        self.assertEqual(self.gate(), ('F1', 'apr-1'))

    def test_the_gate_never_submits(self):
        # It returns ids; there is no submission record and no network call.
        self.gate()
        self.assertFalse((self.finding / 'submission.json').exists())

    # --- packet gates -------------------------------------------------------

    def test_missing_packet_files_are_refused(self):
        for name in ('finding.json', 'review.json', 'report.md', 'reproduction.md'):
            with self.subTest(name=name):
                path = self.finding / name
                saved = path.read_bytes()
                path.unlink()
                try:
                    self.assertIn('pipeline_guard', self.denied())
                finally:
                    path.write_bytes(saved)

    def test_empty_evidence_is_refused(self):
        (self.finding / 'evidence/result.txt').write_text('')
        self.assertIn('pipeline_guard', self.denied())

    def test_evidence_escaping_the_finding_is_refused(self):
        for bad in ('../report.md', '/etc/passwd', 'evidence/../../report.md'):
            with self.subTest(bad=bad):
                self.packet['evidence'] = [bad]
                self.write(self.finding / 'finding.json', self.packet)
                self.assertIn('pipeline_guard', self.denied())
        self.packet['evidence'] = ['evidence/result.txt']
        self.write(self.finding / 'finding.json', self.packet)

    def test_asset_outside_scope_is_refused(self):
        for asset in ('https://private.example.test/a', 'https://evil.test/a'):
            with self.subTest(asset=asset):
                self.packet['asset'] = asset
                self.write(self.finding / 'finding.json', self.packet)
                self.assertIn('pipeline_guard', self.denied())

    # --- duplicate-state gates ---------------------------------------------

    def test_incomplete_duplicate_check_is_refused(self):
        cases = [
            dict(status='pending', queries=['q'], sources='s', results='r'),
            dict(status='completed', queries=[], sources='s', results='r'),
            dict(status='completed', queries=['q'], sources='', results='r'),
            dict(status='completed', queries=['q'], sources='s', results=''),
        ]
        for dup in cases:
            with self.subTest(dup=dup):
                self.packet['duplicate_check'] = dup
                self.write(self.finding / 'finding.json', self.packet)
                self.assertIn('duplicate', self.denied().lower())
        self.packet['duplicate_check'] = dict(status='completed', queries=['q'],
                                              sources='s', results='r')
        self.write(self.finding / 'finding.json', self.packet)

    def test_missing_duplicate_check_is_refused(self):
        del self.packet['duplicate_check']
        self.write(self.finding / 'finding.json', self.packet)
        self.assertIn('duplicate', self.denied().lower())

    # --- ambiguous-submission gates ----------------------------------------

    def test_an_attempt_marker_blocks_automatic_retry(self):
        for submission in ({'status': 'draft', 'attempted_at': '2026-01-01T07:00:00Z'},
                           {'status': 'submitted'},
                           {'status': 'pending'},
                           {'status': None}):
            with self.subTest(submission=submission):
                self.write(self.finding / 'submission.json', submission)
                self.assertIn('submission', self.denied().lower())
        (self.finding / 'submission.json').unlink()

    def test_a_clean_draft_still_passes(self):
        self.write(self.finding / 'submission.json', {'status': 'draft'})
        self.assertEqual(self.gate(), ('F1', 'apr-1'))

    # --- review gates -------------------------------------------------------

    def test_unreviewed_or_failed_review_is_refused(self):
        for review in (dict(self.review, verdict='fail'),
                       dict(self.review, verdict=None),
                       dict(self.review, independent=False),
                       dict(self.review, evidence_confirmed=False),
                       dict(self.review, notes=''),
                       dict(self.review, case_id='other-case')):
            with self.subTest(review=review):
                self.denied(review=review)

    def test_self_review_is_refused(self):
        self.assertIn('independent', self.denied(review=dict(self.review, reviewer='bounty')))

    def test_stale_or_future_review_is_refused(self):
        for stamp in ('2025-12-30T00:00:00Z', '2026-01-02T00:00:00Z', 'yesterday',
                      '2026-01-01T06:00:00'):
            with self.subTest(stamp=stamp):
                self.denied(review=dict(self.review, reviewed_at=stamp))

    # --- approval gates -----------------------------------------------------

    def test_approval_must_name_this_case_and_finding(self):
        for approval in (dict(self.approval, case_id='other'),
                         dict(self.approval, finding_id='F2'),
                         dict(self.approval, approver='agent'),
                         dict(self.approval, approved=False),
                         dict(self.approval, action='submit-all'),
                         dict(self.approval, approval_id=''),
                         dict(self.approval, consumed=True)):
            with self.subTest(approval=approval):
                self.denied(approval=approval)

    def test_approval_bound_to_a_different_scope_is_refused(self):
        other = scope(notes='a different scope')
        self.denied(approval=dict(self.approval, scope_hash=guard.scope_hash(other)))

    def test_stale_approval_is_refused(self):
        for stamp in ('2025-12-30T00:00:00Z', '2026-01-02T00:00:00Z'):
            with self.subTest(stamp=stamp):
                self.denied(approval=dict(self.approval, approved_at=stamp))

    def test_missing_approval_is_refused(self):
        for approval in (None, {}, 'yes', []):
            with self.subTest(approval=approval):
                with self.assertRaises(guard.HandoffDenied):
                    guard.submit_gate(self.case, self.finding, self.review, approval,
                                      CASE, 'bounty', now=NOW)

    # --- scope gates --------------------------------------------------------

    def test_non_cash_or_inactive_program_is_refused(self):
        for overrides in (dict(cash_paying=False), dict(cash_bounty_verified=False),
                          dict(status='inactive'), dict(status='paused')):
            with self.subTest(overrides=overrides):
                self.write(self.case / 'scope.json', scope(**overrides))
                self.denied()
        self.write(self.case / 'scope.json', self.scope)

    def test_stale_scope_is_refused_even_with_matching_approval(self):
        self.assertEqual(self.approval['scope_hash'], guard.scope_hash(self.scope))
        self.assertIn('stale', self.denied(now=NOW + datetime.timedelta(hours=13)))

    def test_scope_change_invalidates_a_prior_approval(self):
        hash_before = guard.scope_hash(self.scope)
        changed = copy.deepcopy(self.scope)
        changed['notes'] = 'policy updated'
        self.write(self.case / 'scope.json', changed)
        self.assertNotEqual(hash_before, guard.scope_hash(changed))
        self.assertIn('scope_hash', self.denied())

    # --- ordering: a later gate cannot rescue an earlier one ----------------

    def test_a_valid_approval_cannot_rescue_a_bad_packet(self):
        (self.finding / 'evidence/result.txt').write_text('')
        self.denied()  # approval is valid, packet is not

    def test_a_valid_packet_cannot_rescue_a_bad_approval(self):
        self.denied(approval=dict(self.approval, consumed=True))


if __name__ == '__main__':
    unittest.main()
