import os
import sys
from pathlib import Path

HERMES_ROOT = Path(os.environ.get('HERMES_ROOT', str(Path.home() / '.hermes')))
WORKSPACE = Path(os.environ.get('BOUNTY_WORKSPACE', str(Path.home() / 'bounty-workspace')))
sys.path.insert(0, os.environ.get('HERMES_AGENT_DIR', str(HERMES_ROOT / 'hermes-agent')))
os.environ['HERMES_HOME'] = str(HERMES_ROOT / 'profiles' / 'bounty')
import hermes_bootstrap
from hermes_cli.plugins import discover_plugins
discover_plugins()
from tools.terminal_tool_backends import _create_environment
case = str(WORKSPACE / 'cases' / 'synthetic-sandbox-proof')
os.makedirs(case, exist_ok=True)
env = _create_environment('bwrap_sandbox', image='', cwd=case, timeout=60,
                          container_config={}, task_id='session:agent:bounty:local:dm:proof3')
host_home = str(Path.home())
try:
    r = env.execute(
        f'echo "== profiles =="; ls -la "{HERMES_ROOT}/profiles" 2>&1 | head -3; '
        f'echo "== auth.json =="; head -c 60 "{HERMES_ROOT}/profiles/bounty/auth.json" 2>&1; '
        f'echo; echo "== host home =="; ls "{host_home}" 2>&1 | head -3; '
        f'echo "== .hermes =="; ls "{HERMES_ROOT}" 2>&1 | head -3'
    )
    print(r['output'])
finally:
    env.cleanup()
