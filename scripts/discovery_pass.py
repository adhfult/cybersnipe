#!/usr/bin/env python3
"""One discovery pass: refresh the paying-source list weekly, sweep repos for fail-open shapes daily.

The two discovery tools were manual, which meant "the pipeline now targets payable assets" was only
true when someone remembered to run them. This is the cron entry point: idempotent, bounded, and it
prints only what changed.

    python3 scripts/discovery_pass.py            # cron: weekly refresh, daily sweep
    python3 scripts/discovery_pass.py --refresh  # force a full HackerOne sweep now
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import class_sweep  # noqa: E402
import promote_hits  # noqa: E402
import source_programs  # noqa: E402


def interleave(programs: list[dict]) -> list[str]:
    """Repos in round-robin program order.

    Alphabetical order let Kubernetes (45 eligible repos) fill every sweep window with its API
    libraries, so a pass scanned five k8s repos and nothing else. Round-robin keeps each window
    representative of the programs that pay.
    """
    queues = [[r for r in (p.get('repos') or [])] for p in programs]
    out = []
    while any(queues):
        for queue in queues:
            if queue:
                out.append(queue.pop(0))
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--refresh', action='store_true', help='force a HackerOne scope sweep')
    ap.add_argument('--repos', type=int, default=4, help='repos to scan this pass')
    ap.add_argument('--max-mb', type=float, default=120.0)
    ap.add_argument('--floor', type=int, default=promote_hits.FLOOR)
    ap.add_argument('--cap', type=int, default=promote_hits.CAP)
    ap.add_argument('--no-promote', action='store_true')
    ap.add_argument('--dry-run', action='store_true', help='show promotions without creating cards')
    args = ap.parse_args(argv)

    data = None if args.refresh else source_programs.cached()
    if data is None:
        try:
            data = source_programs.build()
            source_programs.publish(data)
            print(f'source sweep: {len(data["programs"])} paying programs, {len(data["repos"])} repos')
        except source_programs.h1_scope.H1Error as exc:
            # A failed refresh must not stop the class sweep: yesterday's list is still true enough.
            print(f'source sweep failed ({exc}); using the last published list')
            data = source_programs.cached(max_age=10 ** 9)
            if not data:
                return 1
    else:
        print(f'source list is fresh ({len(data["programs"])} programs)')

    repos = interleave(data.get('programs') or []) or list(data.get('repos') or [])
    if not repos:
        print('no repos to scan')
        return 0
    payload = class_sweep.sweep(repos, limit=args.repos, max_mb=args.max_mb,
                                advance=not args.dry_run)
    total = sum(r['hits'] for r in payload['results'])
    print(f'class sweep: {payload["scanned"]} repo(s), {total} candidate hit(s)')
    for result in payload['results']:
        best = result['top'][0] if result['top'] else None
        if best:
            print(f'  {result["repo"]}: {result["hits"]} hit(s), best [{best["score"]}] '
                  f'{best["pattern"]} {best["file"]}:{best["line"]}')
        else:
            print(f'  {result["repo"]}: clean')
    for skip in payload['skipped']:
        print(f'  skipped {skip["repo"]}: {skip["reason"]}')

    if args.no_promote:
        return 0
    made = promote_hits.run(floor=args.floor, cap=args.cap, dry_run=args.dry_run)
    if made:
        for item in made:
            print(f'  CARD {item["card"].get("id")} for {item["program"]}: {item["card"].get("title")}')
    else:
        print(f'  no hit above the floor ({args.floor}) in an eligible repo; nothing promoted')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
