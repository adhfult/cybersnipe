"""Print the ranked shortlist so the ranking change can be inspected on real cached data."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / 'scripts'))
import program_discovery as pd

cache = pd.load_cache('state/program_cache.json')
print(f"cache entries: {len(cache)}")

ranked = pd.shortlist_from_cache(cache) if hasattr(pd, 'shortlist_from_cache') else None
if hasattr(ranked, '__len__') and not isinstance(ranked, list):
    ranked = ranked[0]
if ranked is None:
    print('no shortlist_from_cache')
    raise SystemExit(0)

print(f"ranked: {len(ranked)}")
live = [r for r in ranked if r.get('has_live_surface') is True]
print(f"with live surface: {len(live)}")
print("\nTOP 12 NOW:")
for r in ranked[:12]:
    print(f"  {str(r.get('handle')):26} live={str(r.get('has_live_surface')):5} "
          f"src={str(r.get('has_source')):5} max=${r.get('max_payout')!s:<7} "
          f"reports={r.get('resolved_report_count')}")
