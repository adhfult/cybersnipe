"""Prove a sandboxed write to a relative path lands in the bound workspace, not a scratch dir.

This is the regression test for the Chainlink run, which wrote its ledger, verdict and PoCs to
/sandbox/home/case because HOME pointed outside the bound workspace. The agent resolves relative
write paths against $HOME, so HOME must be the workspace.
"""
import os
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sandbox_backend as sb

root = Path(tempfile.mkdtemp(prefix='sbx-home-', dir=os.environ.get('TMPDIR', '/tmp')))
case = root / 'case'
case.mkdir()

print(f"host case dir: {case}")
print(f"available: {[n for n in dir(sb) if 'Sandbox' in n][:8]}")
