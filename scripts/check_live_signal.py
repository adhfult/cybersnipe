"""Prove the live-surface signal works on real policy text, and count how many cached programs
would gain it if re-screened.

Reads the cache only; contacts nothing. The re-screen count is what matters: if almost no cached
program has a live surface, the new ranking cannot reorder the existing shortlist and the Scout
must screen new handles for it to take effect.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / 'scripts'))
import program_discovery as pd

# 1. Does the detector fire on policy text that names a testable web asset?
samples = {
    'live + scope': "In scope: https://app.example.test. Testing is permitted on these assets.",
    'repo only': "Source: https://github.com/example/app",
    'marketing url': "Visit https://example.test for info. Source: https://github.com/e/a",
    'empty': "",
}
print("detector on samples:")
for name, text in samples.items():
    print(f"  {name:16} -> {pd.has_live_surface(text)}")

# 2. How many cached entries already carry the field, and how many are live?
cache = pd.load_cache('state/program_cache.json')
eligible = {h: v for h, v in cache.items() if isinstance(v, dict) and v.get('eligible')}
have_field = sum(1 for v in eligible.values() if 'has_live_surface' in v)
live = sum(1 for v in eligible.values() if v.get('has_live_surface') is True)
print(f"\neligible cache entries: {len(eligible)}")
print(f"  already carry has_live_surface: {have_field}")
print(f"  marked live:                    {live}")
print(f"  need re-screening to gain it:   {len(eligible) - have_field}")
