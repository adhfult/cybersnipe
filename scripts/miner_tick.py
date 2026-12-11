#!/usr/bin/env python3
"""Twice-daily advisory miner over the Tier-1 repo list (Gemini audit, 2026-11-26).

Fix-anchored source work is the only mechanism that has ever produced a real bug in this pipeline
(Nitro GHSA bypass, Elastic DLS). Blank-surface sweeps produced none, so the queue is now filled by
this and nothing else. Prints one line; silent when nothing new was queued.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import advisory_miner

if __name__ == '__main__':
    code = advisory_miner.main(['--days', '60', '--limit', '30'])
    try:
        data = json.loads((Path(__file__).parent.parent / 'state' / 'fix_bypass_queue.json')
                          .read_text(encoding='utf-8'))
        fresh = [c for c in data.get('candidates') or [] if not c.get('consumed')]
        if fresh:
            print(f'fix-bypass queue: {len(fresh)} candidate(s), newest {fresh[0].get("repo")} '
                  f'{str(fresh[0].get("sha"))[:10]}')
    except (OSError, ValueError):
        pass
    raise SystemExit(code)
