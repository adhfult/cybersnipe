"""Exercise the local Bubblewrap command builder with disposable fixtures only."""

import secrets
import subprocess
import sys
import tempfile
from pathlib import Path

# Require a readable bound input before accepting any negative isolation check.
_PROBE = """
import os
import sys
from pathlib import Path

if Path.cwd() != Path('/workspace') or os.environ.get('HOME') != '/workspace':
    sys.exit(1)
token = Path('input').read_bytes()
if not token or 'SANDBOX_PRIVATE_SENTINEL' in os.environ:
    sys.exit(1)
try:
    Path(sys.argv[1]).lstat()
except FileNotFoundError:
    pass
else:
    sys.exit(1)
interfaces = Path('/proc/net/dev').read_text().splitlines()[2:]
routes = Path('/proc/net/route').read_text().splitlines()
ipv6 = Path('/proc/net/ipv6_route').read_text().splitlines()
if len(interfaces) != 1 or not interfaces[0].strip().startswith('lo:'):
    sys.exit(1)
if len(routes) != 1 or not routes[0].startswith('Iface') or any(r.split()[-1] != 'lo' for r in ipv6):
    sys.exit(1)
os.chdir(os.environ['HOME'])
Path('receipt').write_bytes(token)
"""


def _verify(root: Path) -> bool:
    from bounty_hunter.sandboxes.bwrap import WORKSPACE_BOUND, build_bwrap_argv

    case, home, tmp, empty = (root / name for name in ('case', 'home', 'tmp', 'empty'))
    for directory in (case, home, tmp, empty):
        directory.mkdir()
    token = secrets.token_bytes(32)
    (case / 'input').write_bytes(token)
    private = root / 'private'
    private.write_bytes(secrets.token_bytes(32))
    argv = build_bwrap_argv('/usr/bin/bwrap', case, home, tmp, WORKSPACE_BOUND,
                            toolchains=empty, helpers_dir=empty)
    if '--unshare-all' not in argv or '--share-net' in argv:
        return False
    result = subprocess.run(
        [*argv, '/usr/bin/python3', '-IS', '-c', _PROBE, str(private)],
        cwd=root, stdin=subprocess.DEVNULL, capture_output=True, timeout=60,
        env={'PATH': '/usr/bin:/bin', 'SANDBOX_PRIVATE_SENTINEL': 'synthetic'},
    )
    receipt = case / 'receipt'
    return (result.returncode == 0 and result.stdout == result.stderr == b''
            and private.is_file() and not receipt.is_symlink()
            and receipt.is_file() and receipt.read_bytes() == token)


def main() -> int:
    try:
        with tempfile.TemporaryDirectory(prefix='sandbox-proof-') as directory:
            passed = _verify(Path(directory).resolve())
    except Exception:
        # Diagnostics can contain host paths or child output. Never relay them.
        passed = False
    print('PASS' if passed else 'FAIL')
    return 0 if passed else 1
