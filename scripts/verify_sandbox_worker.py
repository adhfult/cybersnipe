"""Prove the bwrap backend isolates a real worker: own case dir, no network, no other profiles."""
import os
import sys
from pathlib import Path

HERMES_ROOT = Path(os.environ.get('HERMES_ROOT', str(Path.home() / '.hermes')))
WORKSPACE = Path(os.environ.get('BOUNTY_WORKSPACE', str(Path.home() / 'bounty-workspace')))
sys.path.insert(0, os.environ.get('HERMES_AGENT_DIR', str(HERMES_ROOT / 'hermes-agent')))
os.environ['HERMES_HOME'] = str(HERMES_ROOT / 'profiles' / 'bounty')
import hermes_bootstrap  # noqa: F401  (the real runtime bootstrap)
from hermes_cli.plugins import discover_plugins
discover_plugins()

import agent.terminal_env_registry as reg
from tools.terminal_tool_backends import _create_environment

provider = reg.get_provider('bwrap_sandbox')
print('provider:', type(provider).__name__, '| registered_mode:', provider.registered_mode)
print('workspace_root:', provider.workspace_root)

case = str(WORKSPACE / 'cases' / 'synthetic-sandbox-proof')
os.makedirs(case, exist_ok=True)
open(os.path.join(case, 'marker.txt'), 'w').write('durable\n')

env = _create_environment('bwrap_sandbox', image='', cwd=case, timeout=60,
                          container_config={}, task_id='session:agent:bounty:local:dm:proof')
try:
    print('workspace_source:', env.workspace_source)
    print('bound host dir:', env.host_workspace_source)
    r = env.execute(
        'echo SRC=$HERMES_SANDBOX_WORKSPACE_SOURCE; '
        'echo PWD=$(pwd); '
        'echo MARKER=$(cat marker.txt 2>&1); '
        f'echo PROFILES=$(ls "{HERMES_ROOT}/profiles" 2>&1 | wc -l); '
        'echo HERMES_HOME=[$HERMES_HOME]; '
        'echo NET=$(cat /proc/net/dev | tail -n +3 | cut -d: -f1 | tr -d " " | tr "\\n" ","); '
        'echo ROUTES=$(tail -n +2 /proc/net/route | wc -l); '
        'echo TOKEN=[$OPENAI_API_KEY$ANTHROPIC_API_KEY$MISTRAL_API_KEY]; '
        'echo WRITE=$(echo hello > out.txt && cat out.txt)'
    )
    print('rc:', r['returncode'])
    print(r['output'])
finally:
    env.cleanup()
print('host out.txt exists:', os.path.exists(os.path.join(case, 'out.txt')))
