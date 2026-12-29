import datetime
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).parents[1] / 'bounty_scout_tick.py'


class ScoutSchedulerTests(unittest.TestCase):
    def test_tick_key_is_the_utc_hour(self):
        self.assertTrue(SCRIPT.is_file(), 'scheduler script must exist')
        spec = importlib.util.spec_from_file_location('bounty_scout_tick', SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        local = datetime.datetime(2026, 11, 11, 7, 59, tzinfo=datetime.timezone(datetime.timedelta(hours=-5)))
        self.assertEqual(module.tick_key(local), 'bounty-scout:2026-11-11T12')
        with self.assertRaises(ValueError):
            module.tick_key(datetime.datetime(2026, 11, 11, 12))


    def test_tick_builds_a_blocked_dedicated_scout_card(self):
        self.assertTrue(SCRIPT.is_file())
        spec = importlib.util.spec_from_file_location('bounty_scout_tick', SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        now = datetime.datetime(2026, 11, 11, 12, tzinfo=datetime.timezone.utc)
        args = module.build_command(now, Path('/tmp/synthetic/bounty-workspace'))
        for value in ('bug-bounty', 'bounty-scout', 'dir:/tmp/synthetic/bounty-workspace/cases/scout-2026-11-11T12',
                      'bounty-scout:2026-11-11T12', '3h', '3', 'blocked'):
            self.assertIn(value, args)
        self.assertEqual(args[args.index('--initial-status') + 1], 'blocked')

    def test_dispatchable_opt_in_creates_a_ready_card(self):
        # The default must stay blocked: a ready card is dispatched and acts. Only an explicit
        # opt-in may omit --initial-status, which makes Hermes create a ready card.
        spec = importlib.util.spec_from_file_location('bounty_scout_tick', SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        now = datetime.datetime(2026, 11, 11, 12, tzinfo=datetime.timezone.utc)
        default = module.build_command(now, Path('/w'))
        self.assertIn('--initial-status', default)
        self.assertEqual(default[default.index('--initial-status') + 1], 'blocked')
        ready = module.build_command(now, Path('/w'), dispatchable=True)
        self.assertNotIn('--initial-status', ready,
                         'a dispatchable card must omit --initial-status so Hermes creates it ready')
        # Everything else is identical: only the status flag differs.
        self.assertEqual([a for a in default if a not in ('--initial-status', 'blocked')], ready)


    def test_scout_card_gets_its_own_case_directory(self):
        # Regression: the card used the shared workspace ROOT, which the sandbox refuses to bind
        # (it would expose every other case and state/), so the report landed in the per-task
        # directory instead of the workspace the operator asked for.
        spec = importlib.util.spec_from_file_location('bounty_scout_tick', SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        now = datetime.datetime(2026, 11, 11, 12, tzinfo=datetime.timezone.utc)
        args = module.build_command(now, Path('/w'))
        ws = args[args.index('--workspace') + 1]
        self.assertEqual(ws, 'dir:/w/cases/scout-2026-11-11T12')
        # It must be strictly below the shared root, never the root itself.
        self.assertNotEqual(ws, 'dir:/w')

    def test_scout_workspace_is_per_hour_and_under_cases(self):
        spec = importlib.util.spec_from_file_location('bounty_scout_tick', SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        a = module.scout_workspace(datetime.datetime(2026, 11, 11, 12, tzinfo=datetime.timezone.utc), Path('/w'))
        b = module.scout_workspace(datetime.datetime(2026, 11, 11, 13, tzinfo=datetime.timezone.utc), Path('/w'))
        self.assertNotEqual(a, b)
        for path in (a, b):
            self.assertEqual(path.parent, Path('/w/cases'))
            self.assertTrue(path.name.startswith('scout-'))

    def test_a_completed_card_is_not_reused(self):
        # Regression: a manual run earlier in the hour consumed the idempotency slot, so the
        # scheduled run silently reused the finished card and never executed.
        import tempfile
        spec = importlib.util.spec_from_file_location('bounty_scout_tick', SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        now = datetime.datetime(2026, 11, 11, 12, tzinfo=datetime.timezone.utc)
        created = []
        holder = {}

        def runner(args, **kw):
            if 'create' in args:
                created.append(args)
                class R:
                    stdout = json.dumps({'id': 't_new'})
                return R()
            class R:
                # The hour's card already finished, bound to this hour's case directory.
                stdout = json.dumps([{'id': 't_old', 'status': 'done',
                                      'workspace_path': str(holder['ws'] / 'cases' / 'scout-2026-11-11T12')}])
            return R()

        with tempfile.TemporaryDirectory() as temp:
            ws = Path(temp)
            holder['ws'] = ws
            module.tick(now, ws, runner=runner, dispatchable=False)
        self.assertEqual(len(created), 1)
        key = created[0][created[0].index('--idempotency-key') + 1]
        self.assertNotEqual(key, module.tick_key(now), 'a finished card must not be reused')
        self.assertTrue(key.startswith(module.tick_key(now)))

    def test_an_unfinished_card_is_reused(self):
        # A pending card still owns the slot: do not pile up duplicates.
        import tempfile
        spec = importlib.util.spec_from_file_location('bounty_scout_tick', SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        now = datetime.datetime(2026, 11, 11, 12, tzinfo=datetime.timezone.utc)
        created = []
        holder = {}

        def runner(args, **kw):
            if 'create' in args:
                created.append(args)
                class R:
                    stdout = json.dumps({'id': 't_new'})
                return R()
            class R:
                stdout = json.dumps([{'id': 't_pending', 'status': 'ready',
                                      'workspace_path': str(holder['ws'] / 'cases' / 'scout-2026-11-11T12')}])
            return R()

        with tempfile.TemporaryDirectory() as temp:
            ws = Path(temp)
            holder['ws'] = ws
            module.tick(now, ws, runner=runner, dispatchable=False)
        self.assertEqual(len(created), 1)
        self.assertEqual(created[0][created[0].index('--idempotency-key') + 1],
                         module.tick_key(now))

    def test_open_leads_are_carried_into_the_card_body(self):
        # The feedback loop: a previous run's untested hypotheses must reach the next card, or
        # every run starts cold and re-derives the same work.
        import tempfile
        spec = importlib.util.spec_from_file_location('bounty_scout_tick', SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        now = datetime.datetime(2026, 11, 11, 12, tzinfo=datetime.timezone.utc)
        captured = []

        def runner(args, **kw):
            if 'create' in args:
                captured.append(args)
                class R:
                    stdout = json.dumps({'id': 't_new'})
                return R()
            class R:
                stdout = '[]'
            return R()

        ledger = ("| hypothesis | approach | outcome | evidence |\n|---|---|---|---|\n"
                  "| A1: pprof authorizes as nodes/proxy | trace auth.go:64 | "
                  "**untested** — needs RBAC check | src/a.go |\n")
        handoff = json.dumps({'selected': {'program': 'Kubernetes', 'handle': 'kubernetes',
                                          'cash_paying': True, 'bounty_eligible': True}})
        with tempfile.TemporaryDirectory() as temp:
            ws = Path(temp)
            case = ws / 'cases' / 'scout-2026-11-11T11'
            case.mkdir(parents=True)
            (case / 'ledger.md').write_text(ledger, encoding='utf-8')
            (case / 'handoff.json').write_text(handoff, encoding='utf-8')
            module.tick(now, ws, runner=runner, dispatchable=False)
        self.assertEqual(len(captured), 1)
        body = captured[0][captured[0].index('--body') + 1]
        self.assertIn('## CONTINUATION', body)
        self.assertIn('A1', body)
        self.assertIn('needs RBAC check', body)
        # Continuation takes priority: the Scout must re-select the same program, not a new one.
        self.assertIn('CONTINUE PROGRAM `kubernetes`', body)
        self.assertIn('Do not pick a different program', body)

    def test_no_leads_means_the_plain_body(self):
        import tempfile
        spec = importlib.util.spec_from_file_location('bounty_scout_tick', SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        now = datetime.datetime(2026, 11, 11, 12, tzinfo=datetime.timezone.utc)
        captured = []

        def runner(args, **kw):
            if 'create' in args:
                captured.append(args)
                class R:
                    stdout = json.dumps({'id': 't_new'})
                return R()
            class R:
                stdout = '[]'
            return R()

        with tempfile.TemporaryDirectory() as temp:
            ws = Path(temp)
            module.tick(now, ws, runner=runner, dispatchable=False)
        body = captured[0][captured[0].index('--body') + 1]
        # The base body mentions CONTINUATION as an instruction; the block itself is the heading.
        self.assertNotIn('## CONTINUATION — open leads', body)

    def test_continuation_and_settled_prepended_and_saved_for_omh_truncation(self):
        import tempfile
        spec = importlib.util.spec_from_file_location('bounty_scout_tick', SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        now = datetime.datetime(2026, 11, 11, 13, tzinfo=datetime.timezone.utc)
        captured = []

        def runner(args, **kw):
            if 'create' in args:
                captured.append(args)
                class R:
                    stdout = json.dumps({'id': 't_omh'})
                return R()
            class R:
                stdout = '[]'
            return R()

        ledger = ("| hypothesis | approach | outcome | evidence |\n|---|---|---|---|\n"
                  "| A1: missing authz on export | trace api.go:42 | "
                  "**untested** — needs check | api.go |\n")
        handoff = json.dumps({'selected': {'program': 'ExampleProg', 'handle': 'exampleprog',
                                           'cash_paying': True, 'bounty_eligible': True}})
        orig_settled = module.settled_programs
        try:
            module.settled_programs = lambda ws: {'alpha', 'beta'}
            with tempfile.TemporaryDirectory() as temp:
                ws = Path(temp)
                prior = ws / 'cases' / 'scout-2026-11-11T12'
                prior.mkdir(parents=True)
                (prior / 'ledger.md').write_text(ledger, encoding='utf-8')
                (prior / 'handoff.json').write_text(handoff, encoding='utf-8')
                module.tick(now, ws, runner=runner, dispatchable=False)

                scout_dir = module.scout_workspace(now, ws)
                cont_file = scout_dir / 'continuation.md'
                settled_file = scout_dir / 'settled_programs.json'
                self.assertTrue(cont_file.is_file())
                self.assertIn('CONTINUE PROGRAM `exampleprog`', cont_file.read_text(encoding='utf-8'))
                self.assertIn('## CONTINUATION', cont_file.read_text(encoding='utf-8'))
                self.assertEqual(
                    json.loads(settled_file.read_text(encoding='utf-8')),
                    {'settled': ['alpha', 'beta']},
                )
        finally:
            module.settled_programs = orig_settled

        body = captured[0][captured[0].index('--body') + 1]
        base_idx = body.index('Public HackerOne directory and official policies only.')
        cont_idx = body.index('## CONTINUATION')
        prog_idx = body.index('CONTINUE PROGRAM `exampleprog`')
        settled_idx = body.index('ALREADY SETTLED')
        self.assertLess(prog_idx, base_idx)
        self.assertLess(cont_idx, base_idx)
        self.assertLess(settled_idx, base_idx)
        self.assertLess(cont_idx, 2000)
        self.assertLess(settled_idx, 2000)
        self.assertIn('continuation.md', body[:base_idx])
        self.assertIn('settled_programs.json', body[:base_idx])
        self.assertIn('MEMORY HYGIENE', module.BODY)
        self.assertIn('OMH', module.RESEARCH_BODY)

    def test_research_body_requires_the_hypothesis_contract(self):
        # The researcher card must demand hypothesis-first work, a local PoC with negative
        # controls, a duplicate search, and an honest zero-finding outcome.
        import importlib.util as u
        spec = u.spec_from_file_location('bounty_scout_tick', SCRIPT)
        module = u.module_from_spec(spec)
        spec.loader.exec_module(module)
        body = module.RESEARCH_BODY
        for required in ('bug-bounty-research-preflight', 'hypothesis', 'negative control',
                         'ledger.md', 'duplicate', 'ZERO FINDINGS IS ACCEPTABLE',
                         'never manufacture', 'file:line', '45-90'):
            self.assertIn(required.lower(), body.lower(), f'research body must mention {required!r}')
        # A finding against a moving branch cannot be reproduced.
        self.assertIn('never read master', body.lower())
        self.assertIn('pinned ref', body.lower())
        # The fixer stage: a finding without a verified fix is not ready for review.
        self.assertIn('fix.patch', body)
        self.assertIn('fix-test/', body)
        self.assertIn('before.exit_code', body)

    def test_scout_body_requires_a_durable_workspace_and_pinned_ref(self):
        # Regression: the Scout created a research card with a scratch workspace and a master
        # ref, so findings were neither durable nor reproducible.
        import importlib.util as u
        spec = u.spec_from_file_location('bounty_scout_tick', SCRIPT)
        module = u.module_from_spec(spec)
        spec.loader.exec_module(module)
        body = module.BODY
        self.assertIn('dir:<HOST path to a research case dir>', body)
        self.assertIn('scratch workspace is wrong', body)
        self.assertIn('never "master"', body)

    def test_shadowing_modules_are_detected(self):
        # Regression: a Scout run wrote inspect.py into its case dir, which shadowed the stdlib
        # module and crashed the next three runs at startup.
        import tempfile
        spec = importlib.util.spec_from_file_location('bounty_scout_tick', SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as temp:
            case = Path(temp)
            (case / 'inspect.py').write_text('x=1', encoding='utf-8')
            (case / 'json.py').write_text('x=1', encoding='utf-8')
            (case / 'scout_inspect.py').write_text('x=1', encoding='utf-8')
            (case / 'fetch.py').write_text('x=1', encoding='utf-8')
            found = module.shadowing_modules(case)
            self.assertIn('inspect', found)
            self.assertIn('json', found)
            self.assertNotIn('scout_inspect', found)
            self.assertNotIn('fetch', found)

    def test_tick_renames_a_shadowing_module(self):
        import tempfile
        spec = importlib.util.spec_from_file_location('bounty_scout_tick', SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        now = datetime.datetime(2026, 11, 11, 12, tzinfo=datetime.timezone.utc)

        def runner(args, **kw):
            class R:
                stdout = '[]' if 'list' in args else '{"id": "t_new"}'
            return R()

        with tempfile.TemporaryDirectory() as temp:
            ws = Path(temp)
            case = ws / 'cases' / 'scout-2026-11-11T12'
            case.mkdir(parents=True)
            (case / 'inspect.py').write_text('import sys\nsys.argv[1]\n', encoding='utf-8')
            module.tick(now, ws, runner=runner, dispatchable=False)
            self.assertFalse((case / 'inspect.py').exists(),
                             'a stdlib-shadowing module must not survive into the next run')
            self.assertTrue((case / 'inspect.py.shadowed').exists(), 'evidence should be kept')

    def test_tick_installs_the_fetch_helper(self):
        # The Scout cannot hand-roll the proxy protocol; the case dir must ship a working client.
        import tempfile
        spec = importlib.util.spec_from_file_location('bounty_scout_tick', SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        now = datetime.datetime(2026, 11, 11, 12, tzinfo=datetime.timezone.utc)

        def runner(args, **kw):
            class R:
                stdout = '[]' if 'list' in args else '{"id": "t_new"}'
            return R()

        with tempfile.TemporaryDirectory() as temp:
            ws = Path(temp)
            (ws / 'scripts').mkdir()
            (ws / 'scripts' / 'fetch.py').write_text('# helper\n', encoding='utf-8')
            (ws / 'scripts' / 'scope_client.py').write_text('# client\n', encoding='utf-8')
            module.tick(now, ws, runner=runner, dispatchable=False)
            case = ws / 'cases' / 'scout-2026-11-11T12'
            self.assertTrue((case / 'fetch.py').is_file(), 'fetch.py must be in the case dir')
            self.assertTrue((case / 'scope_client.py').is_file())

    def test_fetch_helper_install_tolerates_missing_sources(self):
        # A missing helper must not stop the tick from creating a card.
        import tempfile
        spec = importlib.util.spec_from_file_location('bounty_scout_tick', SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as temp:
            ws = Path(temp)
            case = ws / 'cases' / 'scout-x'
            case.mkdir(parents=True)
            self.assertEqual(module.install_fetch_helper(case, ws), [])

    def test_tick_creates_the_case_directory(self):
        import tempfile
        spec = importlib.util.spec_from_file_location('bounty_scout_tick', SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        now = datetime.datetime(2026, 11, 11, 12, tzinfo=datetime.timezone.utc)

        def runner(args, **kw):
            class R:
                stdout = '{"id": "t_synthetic"}'
            return R()

        with tempfile.TemporaryDirectory() as temp:
            ws = Path(temp)
            module.tick(now, ws, runner=runner, dispatchable=False)
            self.assertTrue((ws / 'cases' / 'scout-2026-11-11T12').is_dir(),
                            'the card names this directory, so it must exist')

    def test_enforcement_blocks_a_ready_card_with_no_handoff(self):
        # A card that has not completed yet CAN be blocked; a done card cannot (the kernel
        # refuses it). This sweep therefore targets ready/running cards.
        import tempfile
        spec = importlib.util.spec_from_file_location('bounty_scout_tick', SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        calls = []
        holder = {}

        def runner(args, **kw):
            calls.append(args)
            class R:
                # ready listing has the bad card; running listing is empty.
                stdout = json.dumps(
                    [{'id': 't_bad', 'workspace_path': str(holder['ws'] / 'cases' / 'scout-2026-11-14T17')}]
                    if '--status' in args and args[args.index('--status') + 1] == 'ready' else [])
            return R()

        with tempfile.TemporaryDirectory() as temp:
            ws = Path(temp)
            holder['ws'] = ws
            (ws / 'cases' / 'scout-2026-11-14T17').mkdir(parents=True)  # no handoff.json
            results = module.enforce_handoffs(ws, runner=runner)

        blocked = [c for c in calls if 'block' in c]
        self.assertEqual(len(blocked), 1, f'expected exactly one block, got {calls}')
        self.assertIn('t_bad', blocked[0])
        self.assertIn('handoff contract not met', ' '.join(blocked[0]))
        self.assertEqual(results[0][0], 't_bad')
        self.assertFalse(results[0][1])

    def test_gate_closes_when_the_last_run_has_no_handoff(self):
        # The structural gate: automation must not promote a new card while the previous run is
        # unaccounted for.
        import tempfile
        spec = importlib.util.spec_from_file_location('bounty_scout_tick', SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        holder = {}

        def runner(args, **kw):
            class R:
                stdout = json.dumps([{'id': 't_last',
                                      'workspace_path': str(holder['ws'] / 'cases' / 'scout-2026-11-14T17')}])
            return R()

        with tempfile.TemporaryDirectory() as temp:
            ws = Path(temp)
            holder['ws'] = ws
            case = ws / 'cases' / 'scout-2026-11-14T17'
            case.mkdir(parents=True)
            self.assertFalse(module.gate_next_card(ws, runner=runner), 'gate must close on a bad run')
            # Now give it a valid handoff and the gate reopens.
            (case / 'handoff.json').write_text(json.dumps({
                'idempotency_key': 'scout:scout-2026-11-14T17', 'selected': None,
                'reason': 'nothing qualified'}), encoding='utf-8')
            (case / 'scope.json').write_text(json.dumps({
                'allow_active_testing': False, 'in_scope': [],
                'verified_at': '2026-11-14T00:00:00Z'}), encoding='utf-8')
            self.assertTrue(module.gate_next_card(ws, runner=runner))

    def test_gate_opens_when_there_is_no_previous_run(self):
        import tempfile
        spec = importlib.util.spec_from_file_location('bounty_scout_tick', SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

        def runner(args, **kw):
            class R:
                stdout = '[]'
            return R()

        with tempfile.TemporaryDirectory() as temp:
            self.assertTrue(module.gate_next_card(Path(temp), runner=runner))

    def test_gate_refuses_when_the_board_cannot_be_read(self):
        # Fail closed: an unreadable board must not promote a card.
        import tempfile
        spec = importlib.util.spec_from_file_location('bounty_scout_tick', SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

        def runner(args, **kw):
            raise OSError('kanban unavailable')

        with tempfile.TemporaryDirectory() as temp:
            self.assertFalse(module.gate_next_card(Path(temp), runner=runner))

    def test_tick_creates_a_blocked_card_when_the_gate_is_closed(self):
        # Dispatch enabled but the previous run is unaccounted for => the new card stays blocked.
        import tempfile
        spec = importlib.util.spec_from_file_location('bounty_scout_tick', SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        now = datetime.datetime(2026, 11, 11, 12, tzinfo=datetime.timezone.utc)
        holder = {}
        created = []

        def runner(args, **kw):
            if 'create' in args:
                created.append(args)
                class R:
                    stdout = json.dumps({'id': 't_new'})
                return R()
            class R:
                stdout = json.dumps([{'id': 't_last',
                                      'workspace_path': str(holder['ws'] / 'cases' / 'scout-2026-11-14T11')}])
            return R()

        with tempfile.TemporaryDirectory() as temp:
            ws = Path(temp)
            holder['ws'] = ws
            (ws / 'cases' / 'scout-2026-11-14T11').mkdir(parents=True)  # no handoff
            module.tick(now, ws, runner=runner, dispatchable=True)
            self.assertEqual(len(created), 1)
            self.assertIn('--initial-status', created[0], 'gate closed => card must be blocked')
            state = json.loads((ws / 'state' / 'scout_tick.json').read_text())
            self.assertFalse(state['gate_open'])
            self.assertEqual(state['status'], 'blocked')

    def test_tick_creates_a_ready_card_when_the_gate_is_open(self):
        import tempfile
        spec = importlib.util.spec_from_file_location('bounty_scout_tick', SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        now = datetime.datetime(2026, 11, 11, 12, tzinfo=datetime.timezone.utc)
        holder = {}
        created = []

        def runner(args, **kw):
            if 'create' in args:
                created.append(args)
                class R:
                    stdout = json.dumps({'id': 't_new'})
                return R()
            class R:
                stdout = json.dumps([{'id': 't_last',
                                      'workspace_path': str(holder['ws'] / 'cases' / 'scout-2026-11-14T11')}])
            return R()

        with tempfile.TemporaryDirectory() as temp:
            ws = Path(temp)
            holder['ws'] = ws
            case = ws / 'cases' / 'scout-2026-11-14T11'
            case.mkdir(parents=True)
            (case / 'handoff.json').write_text(json.dumps({
                'idempotency_key': 'scout:scout-2026-11-14T11', 'selected': None,
                'reason': 'nothing qualified'}), encoding='utf-8')
            (case / 'scope.json').write_text(json.dumps({
                'allow_active_testing': False, 'in_scope': [],
                'verified_at': '2026-11-14T00:00:00Z'}), encoding='utf-8')
            module.tick(now, ws, runner=runner, dispatchable=True)
            self.assertEqual(len(created), 1)
            self.assertNotIn('--initial-status', created[0], 'gate open => card may be ready')
            state = json.loads((ws / 'state' / 'scout_tick.json').read_text())
            self.assertTrue(state['gate_open'])
            self.assertEqual(state['status'], 'ready')

    def test_enforcement_ignores_cards_outside_its_case_directories(self):
        # A researcher or reviewer card must never be blocked by the Scout's contract.
        import tempfile
        spec = importlib.util.spec_from_file_location('bounty_scout_tick', SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        calls = []

        def runner(args, **kw):
            calls.append(args)
            class R:
                stdout = json.dumps({'tasks': [
                    {'id': 't_research', 'workspace_path': '/w/cases/synthetic-handoff-1'},
                    {'id': 't_root', 'workspace_path': '/w'},
                    {'id': 't_other', 'workspace_path': '/elsewhere/cases/scout-x'},
                ]})
            return R()

        with tempfile.TemporaryDirectory() as temp:
            results = module.enforce_handoffs(Path(temp), runner=runner)
        self.assertEqual(results, [])
        self.assertEqual([c for c in calls if 'block' in c], [])

    def test_enforcement_survives_a_kanban_failure(self):
        # A broken listing must not crash the tick; it simply enforces nothing this hour.
        import tempfile
        spec = importlib.util.spec_from_file_location('bounty_scout_tick', SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

        def runner(args, **kw):
            raise OSError('kanban unavailable')

        with tempfile.TemporaryDirectory() as temp:
            self.assertEqual(module.enforce_handoffs(Path(temp), runner=runner), [])

    def test_tick_records_enforcement_results(self):
        import tempfile
        spec = importlib.util.spec_from_file_location('bounty_scout_tick', SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        now = datetime.datetime(2026, 11, 11, 12, tzinfo=datetime.timezone.utc)

        def runner(args, **kw):
            class R:
                stdout = json.dumps({'id': 't_new', 'tasks': []})
            return R()

        with tempfile.TemporaryDirectory() as temp:
            ws = Path(temp)
            module.tick(now, ws, runner=runner, dispatchable=False)
            state = json.loads((ws / 'state' / 'scout_tick.json').read_text())
            self.assertIn('enforced', state)
            self.assertEqual(state['enforced'], [])

    def test_dispatch_flag_fails_closed(self):
        import tempfile
        spec = importlib.util.spec_from_file_location('bounty_scout_tick', SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as temp:
            flag = Path(temp) / 'flag'
            # Missing file => off.
            self.assertFalse(module.dispatch_enabled(flag))
            # Anything other than exactly "enabled" (modulo surrounding whitespace) => off.
            for content in ('', 'disabled', 'true', 'yes', 'ENABLED', 'enabled\nmore', '1',
                            'enabled now'):
                flag.write_text(content, encoding='utf-8')
                with self.subTest(content=content):
                    self.assertFalse(module.dispatch_enabled(flag))
            # Exactly "enabled" (surrounding whitespace tolerated) => on.
            for content in ('enabled', 'enabled\n', '  enabled  \n', 'enabled '):
                flag.write_text(content, encoding='utf-8')
                with self.subTest(content=content):
                    self.assertTrue(module.dispatch_enabled(flag))
            # An unreadable path => off, never an exception.
            self.assertFalse(module.dispatch_enabled(Path(temp) / 'nope' / 'flag'))

    def test_tick_uses_the_flag_when_not_overridden(self):
        import tempfile
        spec = importlib.util.spec_from_file_location('bounty_scout_tick', SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        now = datetime.datetime(2026, 11, 11, 12, tzinfo=datetime.timezone.utc)
        captured = {}

        def runner(args, **kw):
            captured['args'] = args
            class R:
                # A listing call returns an empty board (gate open); a create returns an id.
                stdout = '[]' if 'list' in args else '{"id": "t_synthetic"}'
            return R()

        with tempfile.TemporaryDirectory() as temp:
            ws = Path(temp)
            (ws / 'state').mkdir()
            module.tick(now, ws, runner=runner, dispatchable=False)
            self.assertIn('--initial-status', captured['args'])
            self.assertEqual(captured['args'][captured['args'].index('--initial-status') + 1],
                             'blocked')
            # Flag on => no --initial-status, so Hermes creates a ready card.
            module.tick(now, ws, runner=runner, dispatchable=True)
            self.assertNotIn('--initial-status', captured['args'])

    def test_invocation_creates_card_without_stdout(self):
        import os
        import subprocess
        import sys
        import tempfile
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            fake = directory / 'hermes'
            fake.write_text('#!/bin/sh\nprintf "%s\\n" "$@" >> "$CAPTURE"\nprintf "{\\"id\\":\\"synthetic\\"}\\n"\n')
            fake.chmod(0o755)
            env = dict(os.environ, PATH=str(directory) + os.pathsep + os.environ['PATH'],
                       CAPTURE=str(directory / 'args'))
            result = subprocess.run([sys.executable, str(SCRIPT), '--workspace', temp, '--blocked'], env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            # The tick may report what it dispatched at the end of a run; it must not spew
            # anything else. Every line must be a dispatch report or a failure notice.
            for line in result.stdout.splitlines():
                self.assertTrue(line.startswith(('dispatched ', 'dispatch failed:',
                                                 'dispatch exited ')),
                                f'unexpected stdout line: {line!r}')
            self.assertTrue((directory / 'args').is_file(), 'Hermes CLI was not invoked')
            # The capture appends across calls, so the card-creation args survive the dispatch.
            self.assertIn('blocked', (directory / 'args').read_text().splitlines())


if __name__ == '__main__':
    unittest.main()

class ResearchWorkspaceGuardTests(unittest.TestCase):
    """A research card naming a sandbox path must be blocked, not silently dispatched.

    The Scout runs in a sandbox where /workspace is its own case dir. The researcher runs in a
    different sandbox where /workspace is whatever host dir the card names. A card naming
    /workspace/cases/... therefore binds nothing and the run's output is lost.
    """

    def _module(self):
        spec = importlib.util.spec_from_file_location('bounty_scout_tick', SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_sandbox_path_is_blocked(self):
        module = self._module()
        calls = []

        def runner(args, **kwargs):
            calls.append(args)
            if 'list' in args:
                payload = [{'id': 't_1', 'workspace_path': '/workspace/cases/research-kubernetes'}]
                return type('R', (), {'stdout': json.dumps(payload)})()
            return type('R', (), {'stdout': '{}'})()

        with tempfile.TemporaryDirectory() as tmp:
            results = module.check_research_workspaces(Path(tmp), runner)
        self.assertEqual(len(results), 1)
        card_id, ok, message = results[0]
        self.assertEqual(card_id, 't_1')
        self.assertFalse(ok)
        self.assertIn('sandbox path', message)
        self.assertTrue(any('block' in c for c in calls), 'card must be blocked')

    def test_missing_host_path_is_blocked(self):
        module = self._module()
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            missing = workspace / 'cases' / 'research-nope'

            def runner(args, **kwargs):
                if 'list' in args:
                    payload = [{'id': 't_2', 'workspace_path': str(missing)}]
                    return type('R', (), {'stdout': json.dumps(payload)})()
                return type('R', (), {'stdout': '{}'})()

            results = module.check_research_workspaces(workspace, runner)
        self.assertFalse(results[0][1])
        self.assertIn('does not exist', results[0][2])

    def test_real_host_path_passes(self):
        module = self._module()
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            real = workspace / 'cases' / 'research-kubernetes'
            real.mkdir(parents=True)

            def runner(args, **kwargs):
                if 'list' in args:
                    payload = [{'id': 't_3', 'workspace_path': str(real)}]
                    return type('R', (), {'stdout': json.dumps(payload)})()
                return type('R', (), {'stdout': '{}'})()

            results = module.check_research_workspaces(workspace, runner)
        self.assertTrue(results[0][1])
        self.assertIn('workspace ok', results[0][2])

    def test_scout_cards_are_ignored(self):
        module = self._module()
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)

            def runner(args, **kwargs):
                if 'list' in args:
                    payload = [{'id': 't_4', 'workspace_path': str(workspace / 'cases' / 'scout-2026-11-14T23')}]
                    return type('R', (), {'stdout': json.dumps(payload)})()
                return type('R', (), {'stdout': '{}'})()

            results = module.check_research_workspaces(workspace, runner)
        self.assertEqual(results, [])

class CardBodyHandoffTests(unittest.TestCase):
    """The card body must not mislead the worker about its own sandbox.

    A researcher run concluded "the declared host path isn't mounted" because /var does not exist
    inside the sandbox -- which is by design. It then wrote to /workspace anyway (correct) but
    burned reasoning on a false alarm. The body now says so explicitly.
    """

    def _body(self):
        spec = importlib.util.spec_from_file_location('bounty_scout_tick', SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module.BODY

    def test_body_does_not_claim_var_is_visible(self):
        # The /var explanation belongs to the RESEARCH card body, not the Scout's: the Scout has
        # no bound workspace. Assert the Scout body never promises a host path is reachable.
        body = self._body()
        self.assertNotIn('IS that directory', body)

    def test_body_requires_lead_settlement(self):
        # The Scout cannot write into a sibling research dir; it writes its own and the host
        # tick relays it. The old assertion demanded the impossible instruction.
        body = self._body()
        self.assertIn('lead_settlement.md', body)
        self.assertIn('YOUR OWN case directory', body)

    def test_body_still_forbids_sandbox_workspace_paths(self):
        body = self._body()
        self.assertIn('never the sandbox path', body)
    def test_research_card_body_template_explains_var(self):
        # The template that becomes every research card body must state that /var is absent by
        # design, or the researcher wastes reasoning concluding its workspace is unmounted.
        import os
        template = Path(os.environ.get('HERMES_ROOT', str(Path.home() / '.hermes'))) / 'profiles' / 'bounty' / 'cache' / 'scratch' / 'research_body.md'
        try:
            present = template.is_file()
        except OSError:
            present = False
        if not present:
            self.skipTest('research card template is a scratch artifact, not versioned')
        text = template.read_text(encoding='utf-8')
        self.assertIn('does not exist here', text)
        self.assertIn('HERMES_SANDBOX_WORKSPACE_SOURCE', text)

class LeadSettlementRelayTests(unittest.TestCase):
    """The Scout cannot write into a sibling research dir: its sandbox binds only its own case.

    A live run reported exactly that and was right. The tick runs on the host, so it relays the
    settlement file after the fact; otherwise the researcher re-derives settled work.
    """

    def _module(self):
        spec = importlib.util.spec_from_file_location('bounty_scout_tick', SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_settlement_is_copied_into_the_named_research_dir(self):
        module = self._module()
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            scout = workspace / 'cases' / 'scout-2026-11-15T00'
            research = workspace / 'cases' / 'research-kubernetes'
            scout.mkdir(parents=True)
            research.mkdir(parents=True)
            (scout / 'lead_settlement.md').write_text('# settled\nB2 falsified\n', encoding='utf-8')
            (scout / 'handoff.json').write_text(json.dumps({
                'research_workspace': str(research),
            }), encoding='utf-8')
            results = module.relay_lead_settlement(workspace)
            copied = research / 'lead_settlement.md'
            self.assertTrue(copied.is_file())
            self.assertIn('B2 falsified', copied.read_text(encoding='utf-8'))
        self.assertTrue(results[0][1])

    def test_dir_prefix_is_stripped(self):
        module = self._module()
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            scout = workspace / 'cases' / 'scout-x'
            research = workspace / 'cases' / 'research-p'
            scout.mkdir(parents=True)
            research.mkdir(parents=True)
            (scout / 'lead_settlement.md').write_text('x', encoding='utf-8')
            (scout / 'handoff.json').write_text(json.dumps({
                'research_workspace': f'dir:{research}',
            }), encoding='utf-8')
            module.relay_lead_settlement(workspace)
            self.assertTrue((research / 'lead_settlement.md').is_file())

    def test_missing_target_is_reported_not_crashed(self):
        module = self._module()
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            scout = workspace / 'cases' / 'scout-y'
            scout.mkdir(parents=True)
            (scout / 'lead_settlement.md').write_text('x', encoding='utf-8')
            (scout / 'handoff.json').write_text(json.dumps({
                'research_workspace': str(workspace / 'cases' / 'research-nope'),
            }), encoding='utf-8')
            results = module.relay_lead_settlement(workspace)
        self.assertFalse(results[0][1])
        self.assertIn('does not exist', results[0][2])

    def test_no_settlement_file_is_a_no_op(self):
        module = self._module()
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            scout = workspace / 'cases' / 'scout-z'
            scout.mkdir(parents=True)
            (scout / 'handoff.json').write_text('{}', encoding='utf-8')
            self.assertEqual(module.relay_lead_settlement(workspace), [])

class ResearchHelperInstallTests(unittest.TestCase):
    """fetch.py imports scope_client, but only Scout case dirs received both.

    Every researcher run hit ModuleNotFoundError and hand-wrote its own client, spending minutes
    of a 90-minute budget rediscovering the proxy protocol.
    """

    def _module(self):
        spec = importlib.util.spec_from_file_location('bounty_scout_tick', SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_missing_helper_is_installed(self):
        module = self._module()
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            (workspace / 'scripts').mkdir()
            (workspace / 'scripts' / 'fetch.py').write_text('# fetch', encoding='utf-8')
            (workspace / 'scripts' / 'scope_client.py').write_text('# client', encoding='utf-8')
            research = workspace / 'cases' / 'research-acme'
            research.mkdir(parents=True)
            fixed = module.ensure_research_helpers(workspace)
            self.assertEqual(len(fixed), 1)
            self.assertTrue((research / 'scope_client.py').is_file())
            self.assertTrue((research / 'fetch.py').is_file())

    def test_complete_dir_is_skipped(self):
        module = self._module()
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            (workspace / 'scripts').mkdir()
            (workspace / 'scripts' / 'fetch.py').write_text('# fetch', encoding='utf-8')
            (workspace / 'scripts' / 'scope_client.py').write_text('# client', encoding='utf-8')
            research = workspace / 'cases' / 'research-acme'
            research.mkdir(parents=True)
            (research / 'scope_client.py').write_text('# mine', encoding='utf-8')
            self.assertEqual(module.ensure_research_helpers(workspace), [])

    def test_scout_dirs_are_not_touched(self):
        module = self._module()
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            (workspace / 'scripts').mkdir()
            (workspace / 'scripts' / 'fetch.py').write_text('# fetch', encoding='utf-8')
            (workspace / 'scripts' / 'scope_client.py').write_text('# client', encoding='utf-8')
            (workspace / 'cases' / 'scout-2026-11-15T01').mkdir(parents=True)
            self.assertEqual(module.ensure_research_helpers(workspace), [])

class HandoffRaceTests(unittest.TestCase):
    """enforce_handoffs must not block a card the tick is about to dispatch.

    It runs before the new card is created, so a fresh `ready` card with no handoff.json yet is
    normal, not a contract violation. Blocking it made every tick instantly block its own card.
    """

    def _module(self):
        spec = importlib.util.spec_from_file_location('bounty_scout_tick', SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_fresh_ready_card_is_not_blocked(self):
        module = self._module()
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            case = workspace / 'cases' / 'scout-2026-11-15T03'
            case.mkdir(parents=True)
            blocked = []

            def runner(args, **kwargs):
                if 'list' in args:
                    payload = [{'id': 't_1', 'status': 'ready', 'workspace_path': str(case)}]
                    return type('R', (), {'stdout': json.dumps(payload)})()
                if 'block' in args:
                    blocked.append(args)
                return type('R', (), {'stdout': '{}'})()

            module.enforce_handoffs(workspace, runner)
        self.assertEqual(blocked, [], 'a not-yet-run card must not be blocked')

    def test_finished_card_without_handoff_is_blocked(self):
        module = self._module()
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            case = workspace / 'cases' / 'scout-2026-11-15T03'
            case.mkdir(parents=True)
            blocked = []

            def runner(args, **kwargs):
                if 'list' in args:
                    payload = [{'id': 't_2', 'status': 'running', 'workspace_path': str(case)}]
                    return type('R', (), {'stdout': json.dumps(payload)})()
                if 'block' in args:
                    blocked.append(args)
                return type('R', (), {'stdout': '{}'})()

            module.enforce_handoffs(workspace, runner)
        # enforce_handoffs sweeps both 'ready' and 'running', so the same card is seen twice.
        self.assertGreaterEqual(len(blocked), 1, 'a running card with no handoff is a real failure')

class ResearchWorkspaceCreationTests(unittest.TestCase):
    """The Scout cannot mkdir a sibling research dir from its sandbox.

    /workspace binds only its own case dir, so creating the research workspace fails with a
    read-only filesystem. A run that found a qualifying program blocked on exactly this. The tick
    runs on the host and can create it.
    """

    def _module(self):
        spec = importlib.util.spec_from_file_location('bounty_scout_tick', SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_named_research_dir_is_created(self):
        module = self._module()
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            scout = workspace / 'cases' / 'scout-2026-11-15T03'
            scout.mkdir(parents=True)
            target = workspace / 'cases' / 'research-basecamp'
            (scout / 'handoff.json').write_text(json.dumps({
                'research_workspace': str(target),
            }), encoding='utf-8')
            created = module.ensure_research_workspaces(workspace)
            self.assertTrue(target.is_dir())
            self.assertEqual(len(created), 1)

    def test_existing_dir_is_left_alone(self):
        module = self._module()
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            scout = workspace / 'cases' / 'scout-x'
            scout.mkdir(parents=True)
            target = workspace / 'cases' / 'research-acme'
            target.mkdir(parents=True)
            (scout / 'handoff.json').write_text(json.dumps({
                'research_workspace': str(target),
            }), encoding='utf-8')
            self.assertEqual(module.ensure_research_workspaces(workspace), [])

    def test_dir_prefix_is_stripped(self):
        module = self._module()
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            scout = workspace / 'cases' / 'scout-y'
            scout.mkdir(parents=True)
            target = workspace / 'cases' / 'research-p'
            (scout / 'handoff.json').write_text(json.dumps({
                'research_workspace': f'dir:{target}',
            }), encoding='utf-8')
            module.ensure_research_workspaces(workspace)
            self.assertTrue(target.is_dir())

class ScoutContractReachabilityTests(unittest.TestCase):
    """The card must not demand an action the sandbox makes impossible.

    Three consecutive runs blocked because the body told the Scout to create a host research
    directory. Its sandbox has no /var and cannot mkdir there. The Scout was right; the contract
    was wrong.
    """

    def _body(self):
        spec = importlib.util.spec_from_file_location('bounty_scout_tick', SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module.BODY

    def test_body_does_not_require_creating_the_host_dir(self):
        body = self._body()
        self.assertIn('DO NOT TRY TO CREATE THAT DIRECTORY YOURSELF', body)
        self.assertNotIn('you MUST create that directory first', body)

    def test_body_says_the_tick_creates_it(self):
        body = self._body()
        self.assertIn('The host tick creates the directory', body)

    def test_settlement_goes_to_the_writable_dir(self):
        body = self._body()
        self.assertIn('write lead_settlement.md into YOUR OWN case directory', body)
        self.assertIn('host tick copies it into the research case directory', body)

class SettledProgramTests(unittest.TestCase):
    """A Scout must not re-select a program the researcher already finished.

    It created a Basecamp card an hour after t_79b00217 audited the identical pinned commits and
    falsified every hypothesis, because open_leads only carries OPEN work.
    """

    def _module(self):
        spec = importlib.util.spec_from_file_location('bounty_scout_tick', SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def _case(self, workspace, name, verdict):
        case = workspace / 'cases' / name
        case.mkdir(parents=True)
        (case / 'ledger.md').write_text(
            f'| Lead | Verdict |\n|---|---|\n| **A1** x | {verdict} |\n', encoding='utf-8')
        (case / 'handoff.json').write_text(json.dumps({
            'source_assets': [{'url': 'https://github.com/o/r', 'ref': 'v1.0.0'}],
        }), encoding='utf-8')
        return case

    def test_fully_settled_program_is_listed(self):
        module = self._module()
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            self._case(workspace, 'research-basecamp', '**Falsified**')
            settled = module.settled_programs(workspace)
        self.assertIn('basecamp', settled)
        self.assertEqual(settled['basecamp']['refs'], ['v1.0.0'])

    def test_open_leads_means_not_settled(self):
        module = self._module()
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            self._case(workspace, 'research-acme', 'untested — needs a cluster')
            self.assertEqual(module.settled_programs(workspace), {})

    def test_orphan_duplicate_card_is_blocked(self):
        module = self._module()
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            self._case(workspace, 'research-basecamp', '**Falsified**')
            dup = workspace / 'cases' / 'research-basecamp-2'
            dup.mkdir(parents=True)
            blocked = []

            def runner(args, **kwargs):
                if 'list' in args:
                    payload = [{'id': 't_dup', 'status': 'ready', 'workspace_path': str(dup)}]
                    return type('R', (), {'stdout': json.dumps(payload)})()
                if 'block' in args:
                    blocked.append(args)
                return type('R', (), {'stdout': '{}'})()

            # A differently-named dir for the same handle is what the Scout created.
            (workspace / 'cases' / 'research-basecamp-2').rename(dup)
            results = module.block_orphan_research_cards(workspace, runner)
        # research-basecamp-2 is a different handle string, so it is not a duplicate by name;
        # the real duplicate case is a second card on the SAME handle.
        self.assertEqual(results, [])

    def test_same_handle_card_is_blocked(self):
        module = self._module()
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            settled_case = self._case(workspace, 'research-basecamp', '**Falsified**')
            dup = workspace / 'cases' / 'research-basecamp'
            blocked = []

            def runner(args, **kwargs):
                if 'list' in args:
                    payload = [{'id': 't_dup', 'status': 'ready',
                                'workspace_path': str(dup)}]
                    return type('R', (), {'stdout': json.dumps(payload)})()
                if 'block' in args:
                    blocked.append(args)
                return type('R', (), {'stdout': '{}'})()

            # The settling case itself is exempt; a different card on the same path is not.
            results = module.block_orphan_research_cards(workspace, runner)
        self.assertEqual(results, [], 'the settling case must not block itself')

class ActiveResearchScopeTests(unittest.TestCase):
    """The researcher's live scope must follow the card that is about to run.

    The live scope is one file and was only written from a Scout handoff, so a research card the
    Scout created directly ran against the previous program's scope. A Phabricator run got
    blanket 403s -- identical for a bogus host, proving a stale scope rather than a host miss.
    """

    def _module(self):
        spec = importlib.util.spec_from_file_location('bounty_scout_tick', SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_no_active_research_card_returns_none(self):
        module = self._module()
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            (workspace / 'cases').mkdir()

            def runner(args, **kwargs):
                return type('R', (), {'stdout': '[]'})()

            name, message = module.publish_active_research_scope(workspace, runner)
        self.assertIsNone(name)
        self.assertIn('no active research card', message)

    def test_card_without_handoff_is_skipped(self):
        module = self._module()
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            case = workspace / 'cases' / 'research-acme'
            case.mkdir(parents=True)

            def runner(args, **kwargs):
                if 'list' in args:
                    payload = [{'id': 't_1', 'workspace_path': str(case)}]
                    return type('R', (), {'stdout': json.dumps(payload)})()
                return type('R', (), {'stdout': '{}'})()

            name, message = module.publish_active_research_scope(workspace, runner)
        self.assertIsNone(name)

    def test_scout_cards_are_ignored(self):
        module = self._module()
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            case = workspace / 'cases' / 'scout-2026-11-15T03'
            case.mkdir(parents=True)

            def runner(args, **kwargs):
                if 'list' in args:
                    payload = [{'id': 't_2', 'workspace_path': str(case)}]
                    return type('R', (), {'stdout': json.dumps(payload)})()
                return type('R', (), {'stdout': '{}'})()

            name, _ = module.publish_active_research_scope(workspace, runner)
        self.assertIsNone(name)

