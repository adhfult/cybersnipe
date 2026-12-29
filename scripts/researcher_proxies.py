"""One scope proxy per running research case.

Why this exists
---------------
The researcher proxy used to be a single process with a single scope file. Two research cards
running at once against different programs therefore shared one scope: whichever program was
published last won, and the other card's hosts were denied. A Gutenberg run had its pin
verification fail because the live scope still named Nuxt.

A scope is per-program by nature, so the proxy must be per-case. This module keeps one proxy
alive for each running research card, each on its own unix socket, each enforcing that case's
own ``researcher-scope.json``.

The socket path is derived from the case directory name, so the mapping is stable and a worker
can be told exactly where to look. Nothing here decides what is in scope: it only runs a proxy
over a scope file that ``researcher_scope`` already derived and validated.
"""
from __future__ import annotations

import hashlib
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

WORKSPACE = Path(os.environ.get('BOUNTY_WORKSPACE', str(Path.home() / 'bounty-workspace')))
CASES = WORKSPACE / 'cases'
STATE = WORKSPACE / 'state' / 'researcher-proxies'
SCOPE_NAME = 'researcher-scope.json'
PROXY = Path(__file__).resolve().parent / 'scope_proxy.py'
PYTHON = os.environ.get('BOUNTY_PYTHON', sys.executable)


SOCKET_NAME = 'proxy.sock'


def socket_dir_for(case_name: str, state: Path = STATE) -> Path:
    """The directory that holds exactly one case's proxy socket.

    The sandbox exposes the socket's *directory* (a socket file cannot be bound portably) and it
    refuses to start when that directory holds anything but that one socket. With every case's
    socket in a single ``run/`` directory, two concurrent research cards collided and the second
    worker died before it could call a single tool:

        SandboxIsolationError: proxy socket directory must hold only the socket,
        found: research-krisp-20261117T19.sock, research-sorare.sock

    One directory per case makes that collision impossible, and it is also what the sandbox
    requirement literally asks for.

    AF_UNIX paths are capped near 108 bytes, so long names are shortened with a stable hash.
    """
    safe = ''.join(ch if ch.isalnum() or ch in '-_' else '-' for ch in case_name)
    run = Path(state) / 'run'
    candidate = run / safe
    # sun_path is 108 bytes including the terminator; leave headroom for the sandbox's own prefix.
    if len(str(candidate / SOCKET_NAME)) > 96:
        digest = hashlib.sha1(safe.encode('utf-8')).hexdigest()[:10]
        keep = 96 - len(str(run)) - len('proxy.sock') - len(digest) - 3  # two slashes and a dash
        candidate = run / f'{safe[:max(8, keep)]}-{digest}'
    if len(os.fsencode(candidate / SOCKET_NAME)) > 96:
        raise ValueError("socket path exceeds 96 bytes; use a shorter workspace path")
    return candidate


def socket_for(case_name: str, state: Path = STATE) -> Path:
    """The proxy socket for one research case. Stable, and derived only from the case name."""
    return socket_dir_for(case_name, state) / SOCKET_NAME


def legacy_socket_for(case_name: str, state: Path = STATE) -> Path:
    """Where this case's socket lived before sockets got a directory of their own."""
    safe = ''.join(ch if ch.isalnum() or ch in '-_' else '-' for ch in case_name)
    run = Path(state) / 'run'
    candidate = run / f'{safe}.sock'
    if len(str(candidate)) > 96:
        digest = hashlib.sha1(safe.encode('utf-8')).hexdigest()[:10]
        keep = 96 - len(str(run)) - len(digest) - len('.sock') - 2
        candidate = run / f'{safe[:max(8, keep)]}-{digest}.sock'
    return candidate


def _adopt_legacy_socket(case_name: str, sock: Path) -> None:
    """Move a pre-fix ``run/<case>.sock`` into its own directory, keeping the listener alive.

    rename(2) on a unix socket keeps the bound inode reachable at the new path, so a proxy the old
    layout started keeps serving after the move: no restart, no interrupted run.
    """
    legacy = legacy_socket_for(case_name, sock.parents[2])
    if legacy == sock or not _is_socket(legacy):
        return
    try:
        os.replace(legacy, sock)
    except OSError:
        pass


def _clear_socket_dir(sock: Path) -> None:
    """Leave nothing in the socket's directory but the case's own socket.

    A leftover socket from an earlier run of the same case is removed; anything else is removed
    too, because the sandbox refuses to start a worker whose proxy directory is not exclusive.
    """
    try:
        entries = list(sock.parent.iterdir())
    except OSError:
        return
    for entry in entries:
        if entry.name == sock.name:
            continue
        try:
            entry.unlink()
        except OSError:
            pass



def pidfile_for(case_name: str, state: Path = STATE) -> Path:
    safe = ''.join(ch if ch.isalnum() or ch in '-_' else '-' for ch in case_name)
    return Path(state) / f'{safe}.pid'


def audit_for(case_name: str, state: Path = STATE) -> Path:
    safe = ''.join(ch if ch.isalnum() or ch in '-_' else '-' for ch in case_name)
    return Path(state) / f'{safe}-audit.jsonl'


def state_for(case_dir: Path) -> Path:
    """The state root that belongs to the workspace this case lives in.

    Cases always sit in ``<workspace>/cases/<name>``, so the proxy state follows the workspace
    rather than a hardcoded path -- which also keeps tests out of the real state directory.
    """
    case_dir = Path(case_dir)
    if case_dir.parent.name == 'cases':
        return case_dir.parent.parent / 'state' / 'researcher-proxies'
    return STATE


def _is_socket(path: Path) -> bool:
    try:
        import stat
        return stat.S_ISSOCK(os.lstat(path).st_mode)
    except OSError:
        return False


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except (OSError, ValueError):
        return False


def running_case_dirs(workspace: Path = WORKSPACE) -> list[Path]:
    """Research case dirs that have a derived scope on disk.

    The board is the authority on what is *running*, but a case dir with a scope is what the
    proxy can actually serve. Callers pass the running set; this only filters to usable dirs.
    """
    cases = Path(workspace) / 'cases'
    if not cases.is_dir():
        return []
    return sorted((p for p in cases.iterdir()
                   if p.is_dir() and p.name.startswith('research-')
                   and (p / SCOPE_NAME).is_file()),
                  key=lambda p: p.stat().st_mtime, reverse=True)


def ensure_proxy(case_dir: Path, *, spawn: bool = True) -> tuple[bool, str]:
    """Make sure one proxy is serving ``case_dir``'s scope. Returns ``(ok, message)``.

    Idempotent: a live proxy for this case is left alone. A stale socket with no live pid is
    removed and replaced.
    """
    case_dir = Path(case_dir)
    scope = case_dir / SCOPE_NAME
    if not scope.is_file():
        return False, f'{case_dir.name}: no {SCOPE_NAME}'
    state = state_for(case_dir)
    sock = socket_for(case_dir.name, state)
    pidfile = pidfile_for(case_dir.name, state)
    sock.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    # A socket the old shared layout created keeps serving after the move to its own directory.
    _adopt_legacy_socket(case_dir.name, sock)
    # The sandbox binds this directory wholesale, so any stray entry in it would block every run.
    _clear_socket_dir(sock)

    if pidfile.is_file():
        try:
            pid = int(pidfile.read_text().strip())
        except (OSError, ValueError):
            pid = 0
        if pid and _alive(pid) and _is_socket(sock):
            return True, f'{case_dir.name}: already serving (pid {pid})'
        # Stale pid or missing socket: clean up before starting a replacement.
        if pid and _alive(pid):
            try:
                os.kill(pid, signal.SIGTERM)
                time.sleep(0.2)
            except OSError:
                pass
        try:
            pidfile.unlink()
        except OSError:
            pass
    if _is_socket(sock):
        try:
            sock.unlink()
        except OSError:
            pass

    if not spawn:
        return False, f'{case_dir.name}: not running (spawn disabled)'

    argv = [PYTHON, str(PROXY), str(scope),
            '--socket', str(sock),
            '--directory-path', '/',
            '--registry',
            '--audit', str(audit_for(case_dir.name, state))]
    try:
        proc = subprocess.Popen(argv, cwd=str(WORKSPACE), stdout=subprocess.DEVNULL,
                                stderr=subprocess.PIPE, start_new_session=True)
    except OSError as exc:
        return False, f'{case_dir.name}: spawn failed: {exc}'

    # Wait briefly for the socket: the proxy binds before it prints, so this is a short poll.
    for _ in range(50):
        if _is_socket(sock):
            break
        if proc.poll() is not None:
            err = (proc.stderr.read() or b'').decode('utf-8', 'replace')[-300:] if proc.stderr else ''
            return False, f'{case_dir.name}: proxy exited: {err}'
        time.sleep(0.1)
    if not _is_socket(sock):
        return False, f'{case_dir.name}: proxy did not bind {sock}'
    pidfile.write_text(str(proc.pid), encoding='utf-8')
    return True, f'{case_dir.name}: serving on {sock.name} (pid {proc.pid})'


def reap_orphans(keep: set[str], *, workspace: Path = WORKSPACE) -> list[str]:
    """Stop proxies for cases no longer running. Returns the case names stopped."""
    stopped = []
    state = Path(workspace) / 'state' / 'researcher-proxies'
    if not state.is_dir():
        return stopped
    for pidfile in state.glob('*.pid'):
        name = pidfile.stem
        if name in keep:
            continue
        try:
            pid = int(pidfile.read_text().strip())
        except (OSError, ValueError):
            pid = 0
        if pid and _alive(pid):
            try:
                os.kill(pid, signal.SIGTERM)
            except OSError:
                pass
        # Report every orphan cleaned, not only the ones whose process was still alive: a dead
        # pid's files are just as much an orphan, and silently leaving them out hides the cleanup.
        stopped.append(name)
        for path in (pidfile, socket_for(name, state), legacy_socket_for(name, state)):
            try:
                path.unlink()
            except OSError:
                pass
        # The socket's directory is per-case now; an empty one is just litter.
        try:
            socket_dir_for(name, state).rmdir()
        except OSError:
            pass
    return stopped


def sync(running: list[str], *, workspace: Path = WORKSPACE, spawn: bool = True) -> list[tuple[bool, str]]:
    """Reconcile proxies with the set of running research case names."""
    results = []
    for name in running:
        case_dir = Path(workspace) / 'cases' / name
        results.append(ensure_proxy(case_dir, spawn=spawn))
    reap_orphans(set(running), workspace=workspace)
    return results


def main(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description='One scope proxy per running research case.')
    ap.add_argument('cases', nargs='*', help='research case names (default: all with a scope)')
    ap.add_argument('--workspace', type=Path, default=WORKSPACE)
    ap.add_argument('--no-spawn', action='store_true')
    args = ap.parse_args(argv)
    names = args.cases or [p.name for p in running_case_dirs(args.workspace)]
    for ok, message in sync(names, workspace=args.workspace, spawn=not args.no_spawn):
        print(('OK   ' if ok else 'FAIL ') + message)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
