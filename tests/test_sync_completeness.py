"""Every local module a cron script imports must exist in the crew scripts directory.

Three outages in one week came from exactly this: a new module added to the pipeline, missed by the
hand-maintained copy list in sync_profiles.sh, and failing only inside cron with
ModuleNotFoundError — exposure_checks.py, advisory_miner.py, class_sweep.py. The sync script now
copies every scripts/*.py, and this test keeps it honest by resolving each cron entry point's local
imports against the crew copy.
"""
import ast
import os
import sys
import unittest
from pathlib import Path

WORKSPACE = Path(__file__).parents[1]
SCRIPTS = WORKSPACE / 'scripts'
CREW = Path(os.environ.get('HERMES_ROOT', str(Path.home() / '.hermes'))) / 'profiles' / 'crew' / 'scripts'


def _crew_present() -> bool:
    try:
        return CREW.is_dir()
    except OSError:
        return False

CRON_ENTRYPOINTS = [
    'exposure_tick.py', 'bounty_scout_tick.py', 'discovery_pass.py', 'miner_tick.py',
    'finding_alert.py', 'bounty_phone_status.py', 'bounty_progress_watch.py',
]


def local_imports(path: Path) -> set[str]:
    """Module names imported by a script that correspond to a file in the same package."""
    tree = ast.parse(path.read_text(encoding='utf-8'))
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name.split('.')[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module.split('.')[0])
    return {n for n in names if (SCRIPTS / f'{n}.py').exists()}


@unittest.skipUnless(_crew_present(), 'crew profile not present')
class SyncCompletenessTests(unittest.TestCase):
    def test_every_local_import_exists_in_the_crew_copy(self):
        missing = []
        for entry in CRON_ENTRYPOINTS:
            source = SCRIPTS / entry
            if not source.exists():
                source = WORKSPACE / entry
            if not source.exists():
                missing.append(f'{entry} (entry point missing)')
                continue
            for module in local_imports(source):
                if not (CREW / f'{module}.py').exists():
                    missing.append(f'{entry} -> {module}.py')
        self.assertEqual(missing, [], f'modules missing from the crew copy: {missing}')

    def test_copies_are_byte_identical(self):
        stale = [p.name for p in SCRIPTS.glob('*.py')
                 if (CREW / p.name).exists() and (CREW / p.name).read_bytes() != p.read_bytes()]
        self.assertEqual(stale, [], f'crew copies out of date: {stale}')
