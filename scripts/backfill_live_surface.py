"""Backfill ``has_live_surface`` on eligible cache entries screened before the field existed.

The Scout screens incrementally and never re-screens a handle, so the 149 eligible entries written
before the ranking change carry no live-surface signal and cannot be reordered. This walks only
the eligible entries, re-fetches each program's policy JSON through the scope proxy, and recomputes
the two ranking signals in place.

It is idempotent: entries that already carry the field are skipped unless --force is given.
Nothing is contacted except hackerone.com program pages, which the scout proxy already allows.
"""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / 'scripts'))
import program_discovery as pd

CACHE = Path('state/program_cache.json')


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument('--force', action='store_true', help='recompute entries that already have it')
    ap.add_argument('--limit', type=int, default=0, help='stop after N entries (0 = all)')
    ap.add_argument('--dry-run', action='store_true', help='report what would change, write nothing')
    args = ap.parse_args(argv)

    cache = pd.load_cache(CACHE)
    targets = [h for h, v in cache.items()
               if isinstance(v, dict) and v.get('eligible')
               and (args.force or 'has_live_surface' not in v)]
    print(f"cache entries: {len(cache)}")
    print(f"eligible needing backfill: {len(targets)}")
    if args.limit:
        targets = targets[:args.limit]
        print(f"limited to: {len(targets)}")

    # Reuse the scout's own fetch path so the proxy and its allowlist apply unchanged.
    socket_path = str(Path('state/scout-proxy/run/proxy.sock').resolve())

    def fetch(url):
        import os
        import scope_client
        old = os.environ.get('HERMES_SCOPE_PROXY_SOCKET')
        os.environ['HERMES_SCOPE_PROXY_SOCKET'] = socket_path
        try:
            status, _h, body = scope_client.get(url)
        finally:
            if old is None:
                os.environ.pop('HERMES_SCOPE_PROXY_SOCKET', None)
            else:
                os.environ['HERMES_SCOPE_PROXY_SOCKET'] = old
        return body.decode('utf-8', 'replace')

    changed = live = errors = 0
    for i, handle in enumerate(targets, 1):
        try:
            record = json.loads(fetch(f"https://hackerone.com/{handle}?format=json"))
            policy = record.get('policy') or ''
            value = pd.has_live_surface(policy)
        except Exception as exc:  # noqa: BLE001
            errors += 1
            print(f"  [{i}/{len(targets)}] {handle}: ERROR {str(exc)[:70]}")
            continue
        cache[handle]['has_live_surface'] = value
        cache[handle].setdefault('bootable_stack', None)
        changed += 1
        if value:
            live += 1
            print(f"  [{i}/{len(targets)}] {handle}: LIVE "
                  f"max=${cache[handle].get('max_payout')} "
                  f"reports={cache[handle].get('resolved_report_count')}")

    print(f"\nupdated: {changed}  live: {live}  errors: {errors}")
    if args.dry_run:
        print("dry run: cache not written")
        return 0
    pd.save_cache(CACHE, cache)
    print(f"wrote {CACHE}")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
