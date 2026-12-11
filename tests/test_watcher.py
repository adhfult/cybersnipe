import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
import bounty_progress_watch as watch


def submission(report_id='F1', message='Owner approval required for report F1', code='owner_approval'):
    return dict(type='submission_blocker', code=code, report_id=report_id, message=message)


class WatcherTests(unittest.TestCase):
    def task(self, role='bounty-submitter', status='blocked', **kwargs):
        return dict(id='t_synthetic', assignee=role, status=status, **kwargs)

    def detail(self, reason):
        return lambda _: {'events': [{'kind': 'blocked', 'payload': {'reason': reason}}]}

    def test_non_submission_blockers_never_scanned(self):
        def forbidden(_):
            self.fail('must not fetch hunting/review blockers')
        for role in ('bounty', 'bounty-reviewer', 'bounty-scout', 'unrelated'):
            self.assertEqual(watch.collect_events([self.task(role)], forbidden), [])

    def test_arbitrary_block_is_not_human_request(self):
        for reason in ('initial_status', 'dependency unavailable', 'network error', 'login needed'):
            self.assertEqual(watch.collect_events([self.task()], self.detail(reason)), [])

    def test_structured_submission_blocker_only(self):
        events = watch.collect_events([self.task()], self.detail(json.dumps(submission())))
        self.assertEqual(len(events), 1)
        self.assertIn('Owner approval required', events[0][1])
        self.assertNotIn('FINDING', events[0][1])

    def test_completion_text_never_inferred_as_finding(self):
        for role in ('bounty-reviewer', 'bounty-submitter', 'bounty-scout'):
            for text in ('NO_FINDING', 'commissioning completed', 'looks interesting', 'login needed'):
                self.assertEqual(watch.collect_events([self.task(role, 'done', result=text)], lambda _: {}), [])

    def test_dedup_and_empty_stdout(self):
        reason = json.dumps(dict(type='submission_blocker', code='owner_approval',
                                 report_id='F1', message='Owner approval required'))
        with tempfile.TemporaryDirectory() as temp:
            state = Path(temp) / 'watch.json'
            first, second = io.StringIO(), io.StringIO()
            watch.run(lambda: [self.task()], self.detail(reason), state, out=first,
                      execution_id='exec-1', ledger=Path(temp) / 'none.db', now=lambda: 1000.0)
            watch.run(lambda: [self.task()], self.detail(reason), state, out=second,
                      execution_id='exec-2', ledger=Path(temp) / 'none.db', now=lambda: 1001.0)
            self.assertTrue(first.getvalue())
            self.assertEqual(second.getvalue(), '')

    def test_unprinted_events_remain_pending(self):
        tasks = [self.task(id_override=i) for i in range(watch.MAX_LINES + 2)]
        for i, task in enumerate(tasks):
            task['id'] = 't_' + str(i)
        def detail(tid):
            return self.detail(json.dumps(dict(type='submission_blocker', code='owner_approval',
                                               report_id=tid, message='Approval required')))(tid)
        with tempfile.TemporaryDirectory() as temp:
            state = Path(temp) / 'watch.json'
            watch.run(lambda: tasks, detail, state, out=io.StringIO(),
                      execution_id='exec-1', ledger=Path(temp) / 'none.db')
            data = json.loads(state.read_text())
            # Printed events are inflight (not yet acknowledged) ...
            self.assertEqual(len(data['inflight']), watch.MAX_LINES)
            # ... and the overflow is neither printed nor acked, so it stays fresh.
            self.assertEqual(data['seen'], {})
            second = io.StringIO()
            watch.run(lambda: tasks, detail, state, out=second,
                      execution_id='exec-2', ledger=Path(temp) / 'none.db', now=lambda: 1001.0)
            # The overflow was never printed, so it is still the first fresh event.
            self.assertIn('t_10', second.getvalue())
            self.assertNotIn('t_0 ', second.getvalue())

    def test_corrupt_state_fails_closed_without_replay(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'watch.json'
            path.write_text('not json')
            with self.assertRaises(ValueError):
                watch.load_state(path)

    def test_board_read_failure_is_not_success(self):
        def fail(): raise ValueError('synthetic board failure')
        with tempfile.TemporaryDirectory() as temp, contextlib.redirect_stderr(io.StringIO()):
            out = io.StringIO()
            self.assertEqual(watch.run(fail, lambda _: {}, Path(temp) / 'state.json', out=out), 1)
            self.assertEqual(out.getvalue(), '')


class SubmissionFileScanTests(unittest.TestCase):
    """Independent scan of programs/*/findings/*/submission.json."""

    def write(self, root, program, finding, payload, raw=None):
        directory = Path(root) / 'programs' / program / 'findings' / finding
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / 'submission.json'
        path.write_text(raw if raw is not None else json.dumps(payload), encoding='utf-8')
        return path

    def blocker(self, kind='submission_only_human_action', action='Log in to HackerOne and submit report F1',
                detail='Account needs the owner to complete 2FA', severity='high', updated_at='2026-11-12T03:00:00+00:00'):
        return dict(type='submission_blocker', kind=kind, code='submission_login', severity=severity,
                    report_id='F1', action=action, detail=detail, updated_at=updated_at)

    def test_ambiguous_submission_is_not_described_as_unsubmitted(self):
        with tempfile.TemporaryDirectory() as temp:
            self.write(temp, 'acme', 'f1', {'status': 'unknown', 'blocker': self.blocker()})
            line = watch.scan_submissions(temp)[0][1]
            self.assertIn('state=unknown', line)
            self.assertNotIn('state=unsubmitted', line)

    def test_nested_blocker_contract_is_detected(self):
        with tempfile.TemporaryDirectory() as temp:
            self.write(temp, 'acme', 'f1', {'status': 'draft', 'blocker': self.blocker()})
            events = watch.scan_submissions(temp)
            self.assertEqual(len(events), 1)
            self.assertIn('ACTION NEEDED', events[0][1])
            self.assertIn('Log in to HackerOne', events[0][1])

    def test_unresolved_human_action_is_reported_with_program_severity_and_action(self):
        with tempfile.TemporaryDirectory() as temp:
            self.write(temp, 'acme', 'f1', dict(self.blocker(), status='draft'))
            events = watch.scan_submissions(temp)
            self.assertEqual(len(events), 1)
            line = events[0][1]
            for fragment in ('ACTION NEEDED', 'acme', 'high', 'unsubmitted', 'submission_login',
                             'Log in to HackerOne and submit report F1'):
                self.assertIn(fragment, line)

    def test_resolved_or_other_kinds_are_silent(self):
        with tempfile.TemporaryDirectory() as temp:
            self.write(temp, 'acme', 'f1', self.blocker(kind='owner_approval'))
            self.write(temp, 'acme', 'f2', dict(self.blocker(), resolved=True))
            self.write(temp, 'acme', 'f3', dict(self.blocker(), status='submitted'))
            self.write(temp, 'acme', 'f4', dict(self.blocker(), submitted_at='2026-11-12T03:05:00+00:00'))
            self.assertEqual(watch.scan_submissions(temp), [])

    def test_malformed_and_absent_files_do_not_crash_or_invent(self):
        with tempfile.TemporaryDirectory() as temp:
            self.write(temp, 'acme', 'bad', None, raw='{not json')
            self.write(temp, 'acme', 'list', [1, 2, 3])
            self.write(temp, 'acme', 'empty', self.blocker(action='', detail=''))
            self.assertEqual(watch.scan_submissions(temp), [])
            self.assertEqual(watch.scan_submissions(Path(temp) / 'missing'), [])

    def test_paragraphs_are_not_truncated(self):
        long_detail = 'Step one. ' * 200
        with tempfile.TemporaryDirectory() as temp:
            self.write(temp, 'acme', 'f1', self.blocker(detail=long_detail.strip()))
            line = watch.scan_submissions(temp)[0][1]
            self.assertIn(long_detail.strip(), line)

    def test_fingerprint_dedups_identical_but_allows_material_change(self):
        with tempfile.TemporaryDirectory() as temp:
            path = self.write(temp, 'acme', 'f1', self.blocker())
            first = watch.scan_submissions(temp)
            self.assertEqual(watch.scan_submissions(temp), first)
            path.write_text(json.dumps(self.blocker(updated_at='2026-11-12T04:00:00+00:00')))
            second = watch.scan_submissions(temp)
            self.assertNotEqual(first[0][0], second[0][0])
            path.write_text(json.dumps(self.blocker(detail='Owner must now confirm the new bank account')))
            third = watch.scan_submissions(temp)
            self.assertNotEqual(second[0][0], third[0][0])

    def test_unknown_state_when_action_missing_but_kind_present(self):
        with tempfile.TemporaryDirectory() as temp:
            payload = self.blocker(action='', detail='Owner must finish verification on the portal')
            self.write(temp, 'acme', 'f1', payload)
            line = watch.scan_submissions(temp)[0][1]
            self.assertIn('unknown', line)
            self.assertIn('ACTION NEEDED', line)

    def test_deeply_nested_blocker_is_found(self):
        with tempfile.TemporaryDirectory() as temp:
            nested = {'submission': {'blocker': self.blocker()}}
            self.write(temp, 'acme', 'f1', dict(nested, status='draft'))
            events = watch.scan_submissions(temp)
            self.assertEqual(len(events), 1)
            self.assertIn('Log in to HackerOne', events[0][1])

    def test_severity_and_action_fall_back_to_parent(self):
        with tempfile.TemporaryDirectory() as temp:
            payload = {'status': 'draft', 'severity': 'critical',
                       'blocker': {'kind': 'submission_only_human_action',
                                   'action': 'Submit report F1', 'detail': 'Owner 2FA'}}
            self.write(temp, 'acme', 'f1', payload)
            line = watch.scan_submissions(temp)[0][1]
            self.assertIn('severity=critical', line)
            self.assertIn('Submit report F1', line)

    def test_draft_nested_url_cannot_claim_submission(self):
        with tempfile.TemporaryDirectory() as temp:
            self.write(temp, 'acme', 'f1', {'status': 'draft', 'submitted': {'url': 'https://hackerone.com/reports/12345'}})
            self.assertEqual(watch.scan_submissions(temp), [])

    def test_non_hackerone_url_cannot_claim_submission(self):
        with tempfile.TemporaryDirectory() as temp:
            self.write(temp, 'acme', 'f1', {'status': 'submitted', 'submitted': {'url': 'https://evil.example/reports/12345'}})
            self.assertEqual(watch.scan_submissions(temp), [])

    def test_hackerone_lookalike_hosts_are_not_canonical(self):
        # A canonical report URL is https://hackerone.com/reports/<id> and nothing else:
        # no lookalike hosts, no userinfo trick, no plain http, no other path.
        for url in ('https://hackerone.com.evil.example/reports/12345',
                    'https://evil.example/hackerone.com/reports/12345',
                    'https://hackerone.com@evil.example/reports/12345',
                    'https://hackerone.com/reports/12345?next=https://evil.example',
                    'https://hackerone.com/reports/12345/../../evil',
                    'https://hackerone.com/reports/abc',
                    'https://hackerone.com/reports/',
                    'http://hackerone.com/reports/12345',
                    'https://hackerone.com/reports/12345#fragment',
                    'https://hackerone.com/users/12345'):
            with self.subTest(url=url), tempfile.TemporaryDirectory() as temp:
                self.write(temp, 'acme', 'f1', {'status': 'submitted', 'submitted': {'url': url}})
                self.assertEqual(watch.scan_submissions(temp), [])

    def test_canonical_report_url_helper_accepts_only_exact_hackerone_reports(self):
        self.assertEqual(watch.canonical_report_url('https://hackerone.com/reports/12345'),
                         'https://hackerone.com/reports/12345')
        for value in ('', None, 'hackerone.com/reports/12345', 'https://evil.example/reports/1',
                      'https://hackerone.com/reports/0', 'https://hackerone.com/reports/-1',
                      'ftp://hackerone.com/reports/1'):
            with self.subTest(value=value):
                self.assertEqual(watch.canonical_report_url(value), '')

    def test_draft_with_nested_status_submitted_is_still_not_submitted(self):
        # The top-level status is authoritative: a nested record cannot promote a draft.
        with tempfile.TemporaryDirectory() as temp:
            self.write(temp, 'acme', 'f1', {'status': 'draft',
                                            'submission': {'status': 'submitted',
                                                           'url': 'https://hackerone.com/reports/12345'}})
            self.assertEqual(watch.scan_submissions(temp), [])

    def test_real_submission_events_are_submitted_only_with_verified_state_and_url(self):
        with tempfile.TemporaryDirectory() as temp:
            self.write(temp, 'acme', 'f1', {'status': 'submitted',
                                            'submitted': {'url': 'https://hackerone.com/reports/12345'}})
            self.write(temp, 'acme', 'f2', {'status': 'delivered',
                                            'submitted': {'url': 'https://hackerone.com/reports/67890'}})
            self.write(temp, 'acme', 'f3', {'status': 'unknown',
                                            'submitted': {'url': 'https://hackerone.com/reports/1'}})
            events = watch.scan_submissions(temp)
            self.assertEqual(len(events), 2)
            self.assertEqual(sorted(e[1].split()[1] for e in events), ['program=acme', 'program=acme'])
            joined = '\n'.join(e[1] for e in events)
            self.assertIn('https://hackerone.com/reports/12345', joined)
            self.assertIn('https://hackerone.com/reports/67890', joined)
            self.assertNotIn('reports/1 ', joined)

    def test_flat_submitted_url_requires_verified_status(self):
        with tempfile.TemporaryDirectory() as temp:
            self.write(temp, 'acme', 'f1', {'status': 'draft', 'url': 'https://hackerone.com/reports/12345'})
            self.write(temp, 'acme', 'f2', {'status': 'submitted', 'url': 'https://hackerone.com/reports/12345'})
            events = watch.scan_submissions(temp)
            self.assertEqual(len(events), 1)
            self.assertIn('SUBMITTED', events[0][1])
            self.assertIn('finding=f2', events[0][1])

    def test_submitted_canonical_url_is_reported(self):
        with tempfile.TemporaryDirectory() as temp:
            payload = {'status': 'submitted',
                       'submitted': {'url': 'https://hackerone.com/reports/12345',
                                     'at': '2026-11-12T03:05:00+00:00'}}
            self.write(temp, 'acme', 'f1', payload)
            events = watch.scan_submissions(temp)
            self.assertEqual(len(events), 1)
            line = events[0][1]
            self.assertIn('SUBMITTED', line)
            self.assertIn('https://hackerone.com/reports/12345', line)
            self.assertIn('state=submitted', line)

    def test_submitted_without_url_is_silent_not_invented(self):
        with tempfile.TemporaryDirectory() as temp:
            self.write(temp, 'acme', 'f1', {'status': 'submitted'})
            self.assertEqual(watch.scan_submissions(temp), [])

    def test_submitted_url_must_be_http(self):
        with tempfile.TemporaryDirectory() as temp:
            payload = {'status': 'submitted', 'submitted': {'url': 'javascript:alert(1)'}}
            self.write(temp, 'acme', 'f1', payload)
            self.assertEqual(watch.scan_submissions(temp), [])

    def test_submitted_url_fingerprint_is_stable(self):
        with tempfile.TemporaryDirectory() as temp:
            payload = {'status': 'submitted',
                       'submitted': {'url': 'https://hackerone.com/reports/12345'}}
            self.write(temp, 'acme', 'f1', payload)
            first = watch.scan_submissions(temp)
            self.assertEqual(watch.scan_submissions(temp), first)

    def test_draft_without_blocker_is_silent(self):
        with tempfile.TemporaryDirectory() as temp:
            self.write(temp, 'acme', 'f1', {'status': 'draft'})
            self.assertEqual(watch.scan_submissions(temp), [])


class BoardEventTests(unittest.TestCase):
    show_ = None

    def show(self, task, events=(), runs=(), comments=(), metadata=None):
        shown = {'task': task, 'events': list(events), 'runs': list(runs), 'comments': list(comments)}
        if metadata is not None:
            shown['metadata'] = metadata
        return shown

    def verdict(self, verdict='changes_requested', **extra):
        payload = dict(verdict=verdict, reason='Missing duplicate search evidence')
        payload.update(extra)
        return {'kind': 'request_changes', 'payload': payload, 'created_at': 1794455866}

    def submitted_task(self, status='done', **extra):
        return dict(id='t_s3', assignee='bounty-submitter', status=status, title='Submit F3', **extra)

    def test_review_verdict_is_reported_verbatim(self):
        task = dict(id='t_r1', assignee='bounty-reviewer', status='todo', title='Review F1')
        events = watch.collect_board_events(
            [task], lambda _: self.show(task, [self.verdict()]))
        self.assertEqual(len(events), 1)
        self.assertIn('Missing duplicate search evidence', events[0][1])
        self.assertIn('changes_requested', events[0][1])

    def test_submission_result_reported_but_stdout_never_equals_delivery(self):
        task = dict(id='t_s1', assignee='bounty-submitter', status='done', title='Submit F1')
        runs = [dict(id=1, status='completed', outcome='completed',
                     summary='Submitted report 12345 to HackerOne',
                     metadata={'submitted': True, 'url': 'https://hackerone.com/reports/12345'})]
        events = watch.collect_board_events([task], lambda _: self.show(task, runs=runs))
        self.assertEqual(len(events), 1)
        self.assertIn('reported by board', events[0][1])
        self.assertIn('https://hackerone.com/reports/12345', events[0][1])

    def test_submission_alert_never_prints_raw_research_summary(self):
        # A run summary is free text; it must never be echoed, so a summary that
        # merely claims a submission cannot fabricate one.
        task = dict(id='t_s4', assignee='bounty-submitter', status='done', title='Submit F4')
        runs = [dict(id=1, status='completed', outcome='completed',
                     summary='SUBMITTED report 777 — https://hackerone.com/reports/777',
                     metadata={'submitted': True, 'url': 'https://hackerone.com/reports/777'})]
        events = watch.collect_board_events([task], lambda _: self.show(task, runs=runs))
        self.assertEqual(len(events), 1)
        self.assertNotIn('SUBMITTED report 777', events[0][1])
        self.assertNotIn('—', events[0][1])

    def test_summary_claim_without_structured_url_is_silent(self):
        task = dict(id='t_s5', assignee='bounty-submitter', status='done', title='Submit F5')
        runs = [dict(id=1, status='completed', outcome='completed',
                     summary='Submitted report 12345 to HackerOne', metadata={'submitted': True})]
        self.assertEqual(watch.collect_board_events([task], lambda _: self.show(task, runs=runs)), [])

    def test_summary_claim_with_non_canonical_url_is_silent(self):
        task = dict(id='t_s6', assignee='bounty-submitter', status='done', title='Submit F6')
        runs = [dict(id=1, status='completed', outcome='completed',
                     summary='Submitted report 12345 to HackerOne',
                     metadata={'submitted': True, 'url': 'https://evil.example/reports/12345'})]
        self.assertEqual(watch.collect_board_events([task], lambda _: self.show(task, runs=runs)), [])

    def test_unverified_run_status_cannot_claim_submission(self):
        task = dict(id='t_s7', assignee='bounty-submitter', status='done', title='Submit F7')
        for status in ('running', 'failed', 'queued', 'blocked', ''):
            runs = [dict(id=1, status=status, outcome=status,
                         summary='Submitted report 12345 to HackerOne',
                         metadata={'submitted': True, 'url': 'https://hackerone.com/reports/12345'})]
            with self.subTest(status=status):
                self.assertEqual(watch.collect_board_events([task], lambda _: self.show(task, runs=runs)), [])

    def test_blocked_submitter_card_cannot_claim_submission(self):
        task = self.submitted_task(status='blocked')
        runs = [dict(id=1, status='completed', outcome='completed',
                     summary='Submitted report 12345 to HackerOne',
                     metadata={'submitted': True, 'url': 'https://hackerone.com/reports/12345'})]
        self.assertEqual(watch.collect_board_events([task], lambda _: self.show(task, runs=runs)), [])

    def test_structured_metadata_without_summary_is_still_reported(self):
        task = self.submitted_task()
        runs = [dict(id=1, status='completed', outcome='completed',
                     metadata={'submitted': True, 'url': 'https://hackerone.com/reports/4242'})]
        events = watch.collect_board_events([task], lambda _: self.show(task, runs=runs))
        self.assertEqual(len(events), 1)
        self.assertIn('https://hackerone.com/reports/4242', events[0][1])
        self.assertIn('state=submitted', events[0][1])

    def test_published_pr_is_not_a_hackerone_submission(self):
        task = self.submitted_task()
        runs = [dict(id=1, status='completed', outcome='completed',
                     metadata={'submitted': True, 'url': 'https://hackerone.com/reports/4242',
                               'published_pr': 'owner/repo#1'})]
        self.assertEqual(watch.collect_board_events([task], lambda _: self.show(task, runs=runs)), [])

    def test_submission_alert_is_deduplicated_by_structured_identity(self):
        task = self.submitted_task()
        runs = [dict(id=1, status='completed', outcome='completed',
                     metadata={'submitted': True, 'url': 'https://hackerone.com/reports/4242'}),
                dict(id=2, status='completed', outcome='completed',
                     metadata={'submitted': True, 'url': 'https://hackerone.com/reports/4242'})]
        events = watch.collect_board_events([task], lambda _: self.show(task, runs=runs))
        self.assertEqual(len(events), 1)

    def test_routine_completion_and_heartbeats_are_silent(self):
        task = dict(id='t_x', assignee='bounty', status='done', title='Research')
        runs = [dict(id=1, status='completed', outcome='completed', summary='NO_FINDING')]
        events = [{'kind': 'heartbeat', 'payload': {'note': 'alive'}, 'created_at': 1},
                  {'kind': 'completed', 'payload': {'summary': 'NO_FINDING'}, 'created_at': 2}]
        self.assertEqual(watch.collect_board_events([task], lambda _: self.show(task, events, runs)), [])

    def test_unrelated_roles_never_fetched(self):
        def forbidden(_):
            self.fail('must not fetch hunting/scout detail')
        for role in ('bounty', 'bounty-scout', 'unrelated'):
            self.assertEqual(watch.collect_board_events([dict(id='t', assignee=role, status='done')], forbidden), [])

    def test_submission_result_prefers_canonical_url(self):
        task = dict(id='t_s2', assignee='bounty-submitter', status='done', title='Submit F2')
        runs = [dict(id=1, status='completed', outcome='completed',
                     summary='Submitted report 999 to HackerOne',
                     metadata={'submitted': True, 'url': 'https://hackerone.com/reports/999'})]
        events = watch.collect_board_events([task], lambda _: self.show(task, runs=runs))
        self.assertEqual(len(events), 1)
        self.assertIn('https://hackerone.com/reports/999', events[0][1])

    def test_review_verdict_requires_structured_verdict(self):
        task = dict(id='t_r2', assignee='bounty-reviewer', status='todo', title='Review F2')
        events = [{'kind': 'comment', 'payload': {'body': 'approved looks good'}, 'created_at': 1}]
        self.assertEqual(watch.collect_board_events([task], lambda _: self.show(task, events)), [])

    def test_approved_verdict_reported(self):
        task = dict(id='t_r3', assignee='bounty-reviewer', status='todo', title='Review F3')
        events = watch.collect_board_events(
            [task], lambda _: self.show(task, [self.verdict('approved')]))
        self.assertEqual(len(events), 1)
        self.assertIn('approved', events[0][1])


class RunIntegrationTests(unittest.TestCase):
    def test_run_combines_sources_and_dedups_across_runs(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            directory = root / 'programs' / 'acme' / 'findings' / 'f1'
            directory.mkdir(parents=True)
            (directory / 'submission.json').write_text(json.dumps(dict(
                type='submission_blocker', kind='submission_only_human_action', code='submission_login',
                severity='high', report_id='F1', action='Submit report F1', detail='2FA required',
                updated_at='2026-11-12T03:00:00+00:00')))
            state = root / 'state' / 'watch.json'
            out1, out2 = io.StringIO(), io.StringIO()
            watch.run(lambda: [], lambda _: {}, state, out=out1, root=root,
                      execution_id='exec-1', ledger=root / 'none.db', now=lambda: 1000.0)
            watch.run(lambda: [], lambda _: {}, state, out=out2, root=root,
                      execution_id='exec-2', ledger=root / 'none.db', now=lambda: 1001.0)
            self.assertIn('ACTION NEEDED', out1.getvalue())
            self.assertEqual(out2.getvalue(), '')

    def test_unreadable_program_tree_is_a_failure_not_silence(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / 'programs' / 'acme').mkdir(parents=True)
            (root / 'programs' / 'acme').chmod(0o000)
            try:
                with contextlib.redirect_stderr(io.StringIO()):
                    out = io.StringIO()
                    code = watch.run(lambda: [], lambda _: {}, root / 'watch.json', out=out, root=root)
                self.assertEqual(out.getvalue(), '')
                if code == 0:
                    self.skipTest('running as root; permissions are not enforced')
                self.assertEqual(code, 1)
            finally:
                (root / 'programs' / 'acme').chmod(0o755)


class DeliveryReceiptTests(unittest.TestCase):
    """stdout is not a receipt: pending/inflight/ack across runs, fail closed otherwise."""

    def blocker(self, report='F1'):
        return dict(type='submission_blocker', kind='submission_only_human_action',
                    code='submission_login', severity='high', report_id=report,
                    action='Submit report ' + report, detail='Owner 2FA',
                    updated_at='2026-11-12T03:00:00+00:00')

    def make_root(self, temp, report='F1'):
        root = Path(temp)
        directory = root / 'programs' / 'acme' / 'findings' / 'f1'
        directory.mkdir(parents=True)
        (directory / 'submission.json').write_text(json.dumps(dict(self.blocker(report), status='draft')))
        return root

    def ledger(self, temp, execution_id, outcome):
        path = Path(temp) / 'executions.db'
        import sqlite3
        with sqlite3.connect(path) as conn:
            conn.execute('CREATE TABLE IF NOT EXISTS executions (id TEXT PRIMARY KEY, delivery_outcome TEXT)')
            conn.execute('INSERT OR REPLACE INTO executions (id, delivery_outcome) VALUES (?, ?)',
                         (execution_id, outcome))
        return path

    def test_printed_event_is_inflight_not_acked(self):
        with tempfile.TemporaryDirectory() as temp:
            root = self.make_root(temp)
            state = root / 'watch.json'
            out = io.StringIO()
            watch.run(lambda: [], lambda _: {}, state, out=out, root=root,
                      execution_id='exec-1', ledger=Path(temp) / 'none.db')
            data = json.loads(state.read_text())
            self.assertEqual(data['seen'], {})
            self.assertEqual(len(data['inflight']), 1)
            self.assertEqual(next(iter(data['inflight'].values()))['execution_id'], 'exec-1')

    def test_delivered_outcome_acks_and_stops_reprinting(self):
        with tempfile.TemporaryDirectory() as temp:
            root = self.make_root(temp)
            state = root / 'watch.json'
            watch.run(lambda: [], lambda _: {}, state, out=io.StringIO(), root=root,
                      execution_id='exec-1', ledger=Path(temp) / 'none.db', now=lambda: 1000.0)
            ledger = self.ledger(temp, 'exec-1', 'delivered')
            second = io.StringIO()
            watch.run(lambda: [], lambda _: {}, state, out=second, root=root,
                      execution_id='exec-2', ledger=ledger, now=lambda: 1001.0)
            self.assertEqual(second.getvalue(), '')
            data = json.loads(state.read_text())
            self.assertEqual(data['inflight'], {})
            self.assertEqual(len(data['seen']), 1)

    def test_failed_outcome_is_retried_on_next_run(self):
        with tempfile.TemporaryDirectory() as temp:
            root = self.make_root(temp)
            state = root / 'watch.json'
            watch.run(lambda: [], lambda _: {}, state, out=io.StringIO(), root=root,
                      execution_id='exec-1', ledger=Path(temp) / 'none.db')
            ledger = self.ledger(temp, 'exec-1', 'failed')
            second = io.StringIO()
            watch.run(lambda: [], lambda _: {}, state, out=second, root=root,
                      execution_id='exec-2', ledger=ledger)
            self.assertIn('ACTION NEEDED', second.getvalue())
            data = json.loads(state.read_text())
            self.assertEqual(next(iter(data['inflight'].values()))['execution_id'], 'exec-2')

    def test_missing_ledger_row_is_retried_after_grace(self):
        with tempfile.TemporaryDirectory() as temp:
            root = self.make_root(temp)
            state = root / 'watch.json'
            watch.run(lambda: [], lambda _: {}, state, out=io.StringIO(), root=root,
                      execution_id='exec-1', ledger=Path(temp) / 'none.db', now=lambda: 1000.0)
            second = io.StringIO()
            watch.run(lambda: [], lambda _: {}, state, out=second, root=root,
                      execution_id='exec-2', ledger=Path(temp) / 'none.db',
                      now=lambda: 1000.0 + watch.RETRY_AFTER_SECONDS + 1)
            self.assertIn('ACTION NEEDED', second.getvalue())

    def test_missing_ledger_row_within_grace_is_not_reprinted(self):
        with tempfile.TemporaryDirectory() as temp:
            root = self.make_root(temp)
            state = root / 'watch.json'
            watch.run(lambda: [], lambda _: {}, state, out=io.StringIO(), root=root,
                      execution_id='exec-1', ledger=Path(temp) / 'none.db', now=lambda: 1000.0)
            second = io.StringIO()
            watch.run(lambda: [], lambda _: {}, state, out=second, root=root,
                      execution_id='exec-2', ledger=Path(temp) / 'none.db', now=lambda: 1001.0)
            self.assertEqual(second.getvalue(), '')

    def test_suppressed_outcome_is_retried(self):
        with tempfile.TemporaryDirectory() as temp:
            root = self.make_root(temp)
            state = root / 'watch.json'
            watch.run(lambda: [], lambda _: {}, state, out=io.StringIO(), root=root,
                      execution_id='exec-1', ledger=Path(temp) / 'none.db')
            ledger = self.ledger(temp, 'exec-1', 'suppressed')
            second = io.StringIO()
            watch.run(lambda: [], lambda _: {}, state, out=second, root=root,
                      execution_id='exec-2', ledger=ledger)
            self.assertIn('ACTION NEEDED', second.getvalue())

    def board_show(self, task):
        runs = [dict(id=1, status='completed', outcome='completed',
                     summary='Submitted report 12345 to HackerOne',
                     metadata={'submitted': True, 'url': 'https://hackerone.com/reports/12345'})]
        return {'task': task, 'events': [], 'runs': runs, 'comments': []}

    def test_submitted_alert_uses_the_same_durable_receipt_path(self):
        task = dict(id='t_s9', assignee='bounty-submitter', status='done', title='Submit F9')
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            state = root / 'watch.json'
            first = io.StringIO()
            watch.run(lambda: [task], self.board_show, state, out=first, root=root,
                      execution_id='exec-1', ledger=root / 'none.db', now=lambda: 1000.0)
            self.assertIn('SUBMITTED', first.getvalue())
            data = json.loads(state.read_text())
            self.assertEqual(data['seen'], {})
            self.assertEqual(len(data['inflight']), 1)
            # Not acked until the ledger says delivered.
            ledger = self.ledger(temp, 'exec-1', 'delivered')
            second = io.StringIO()
            watch.run(lambda: [task], self.board_show, state, out=second, root=root,
                      execution_id='exec-2', ledger=ledger, now=lambda: 1001.0)
            self.assertEqual(second.getvalue(), '')
            data = json.loads(state.read_text())
            self.assertEqual(data['inflight'], {})
            self.assertEqual(len(data['seen']), 1)

    def test_summary_only_claim_never_becomes_a_pending_alert(self):
        task = dict(id='t_s10', assignee='bounty-submitter', status='done', title='Submit F10')
        def show(_):
            return {'task': task, 'events': [], 'comments': [],
                    'runs': [dict(id=1, status='completed', outcome='completed',
                                  summary='Submitted report 12345 to HackerOne',
                                  metadata={'submitted': True})]}
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            state = root / 'watch.json'
            out = io.StringIO()
            watch.run(lambda: [task], show, state, out=out, root=root,
                      execution_id='exec-1', ledger=root / 'none.db')
            self.assertEqual(out.getvalue(), '')
            data = json.loads(state.read_text())
            self.assertEqual(data['inflight'], {})
            self.assertEqual(data['seen'], {})

    def test_unreadable_ledger_fails_closed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = self.make_root(temp)
            state = root / 'watch.json'
            bad = Path(temp) / 'executions.db'
            import sqlite3
            with sqlite3.connect(bad) as conn:
                conn.execute('CREATE TABLE unrelated (x TEXT)')
            with contextlib.redirect_stderr(io.StringIO()):
                out = io.StringIO()
                code = watch.run(lambda: [], lambda _: {}, state, out=out, root=root,
                                 execution_id='exec-2', ledger=bad)
            self.assertEqual(code, 1)
            self.assertEqual(out.getvalue(), '')

    def test_no_execution_id_keeps_event_pending_for_retry(self):
        with tempfile.TemporaryDirectory() as temp:
            root = self.make_root(temp)
            state = root / 'watch.json'
            watch.run(lambda: [], lambda _: {}, state, out=io.StringIO(), root=root,
                      execution_id=None, ledger=Path(temp) / 'none.db', now=lambda: 1000.0)
            data = json.loads(state.read_text())
            self.assertIsNone(next(iter(data['inflight'].values()))['execution_id'])
            second = io.StringIO()
            watch.run(lambda: [], lambda _: {}, state, out=second, root=root,
                      execution_id=None, ledger=Path(temp) / 'none.db',
                      now=lambda: 1000.0 + watch.RETRY_AFTER_SECONDS + 1)
            self.assertIn('ACTION NEEDED', second.getvalue())

    def test_write_failure_before_print_emits_nothing(self):
        with tempfile.TemporaryDirectory() as temp:
            root = self.make_root(temp)
            state = root / 'watch.json'
            original = watch.save_state
            def broken(path, data):
                raise OSError('disk full')
            watch.save_state = broken
            try:
                with contextlib.redirect_stderr(io.StringIO()):
                    out = io.StringIO()
                    code = watch.run(lambda: [], lambda _: {}, state, out=out, root=root,
                                     execution_id='exec-1', ledger=Path(temp) / 'none.db')
            finally:
                watch.save_state = original
            self.assertEqual(code, 1)
            self.assertEqual(out.getvalue(), '')

    def test_legacy_state_without_pending_keys_still_loads(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'watch.json'
            path.write_text(json.dumps({'seen': {'abc': 1.0}}))
            data = watch.load_state(path)
            self.assertEqual(data['seen'], {'abc': 1.0})
            self.assertEqual(data['inflight'], {})

    def test_execution_id_from_environment(self):
        import os
        saved = os.environ.get('_HERMES_CRON_EXTERNAL_WORKER')
        os.environ['_HERMES_CRON_EXTERNAL_WORKER'] = 'cron-exec-7'
        try:
            self.assertEqual(watch.execution_id_from_env(), 'cron-exec-7')
        finally:
            if saved is None:
                os.environ.pop('_HERMES_CRON_EXTERNAL_WORKER', None)
            else:
                os.environ['_HERMES_CRON_EXTERNAL_WORKER'] = saved

    def test_ledger_defaults_to_active_profile_home(self):
        import os
        saved = {k: os.environ.get(k) for k in ('HERMES_HOME', 'HERMES_PROFILE')}
        try:
            os.environ['HERMES_HOME'] = '/tmp/fake-profile'
            self.assertEqual(watch._default_ledger(), Path('/tmp/fake-profile/cron/executions.db'))
            os.environ.pop('HERMES_HOME')
            os.environ['HERMES_PROFILE'] = 'bounty'
            self.assertEqual(watch._default_ledger(),
                             Path.home() / '.hermes' / 'profiles' / 'bounty' / 'cron' / 'executions.db')
        finally:
            for key, value in saved.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value

    def test_default_ledger_is_the_real_profile_ledger(self):
        # Guards against the doubled profiles/<name>/profiles/<name> path.
        self.assertNotIn('/profiles/bounty/profiles/', str(watch.LEDGER))

    def test_execution_id_survives_a_real_subprocess(self):
        """The cron worker sets _HERMES_CRON_EXTERNAL_WORKER in os.environ; the script
        must still see it after the scheduler's env sanitizer builds the child env."""
        import os
        import subprocess
        script = ('import sys; sys.path.insert(0, %r); import bounty_progress_watch as w;'
                  ' print(w.execution_id_from_env())' % str(Path(watch.__file__).parent))
        env = dict(os.environ, _HERMES_CRON_EXTERNAL_WORKER='cron-exec-42')
        result = subprocess.run([os.sys.executable, '-c', script], capture_output=True,
                                text=True, env=env, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), 'cron-exec-42')


if __name__ == '__main__':
    unittest.main()
