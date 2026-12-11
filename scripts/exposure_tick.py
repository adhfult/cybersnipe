#!/usr/bin/env python3
"""Rotating exposure pass: subdomain takeover across eligible programme wildcards.

Silent unless there is a candidate, so the cron job delivers only when it has something worth a human
look. Two domains per run, advancing an offset so a week covers every programme with wildcard scope.
"""
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import exposure_checks
import source_programs
import takeover_scan

WORKSPACE = Path(os.environ.get('BOUNTY_WORKSPACE', str(Path.home() / 'bounty-workspace')))
ROT = WORKSPACE / 'state' / 'exposure-rotation.json'
SEEN = WORKSPACE / 'state' / 'exposure-seen.json'
PER_RUN = 2
HOSTS_PER_DOMAIN = 60


def main() -> int:
    # The 7-day freshness rule made this a silent no-op: the refresh job is paused, so cached()
    # returned None, the programme list was empty, and every pass exited without scanning anything.
    # The list changes slowly; a stale one is still a true list of paying programmes.
    data = source_programs.cached(max_age=45 * 24 * 3600) or {}
    programs = [p.get('handle') for p in (data.get('programs') or []) if p.get('handle')]
    domains = []
    for handle in programs:
        try:
            domains.extend(takeover_scan.domains_for(handle))
        except Exception:  # noqa: BLE001 - a bad programme record must not stop the pass
            continue
    domains = sorted(set(domains))
    if not domains:
        return 0
    try:
        offset = int(json.loads(ROT.read_text(encoding='utf-8')).get('offset') or 0)
    except (OSError, ValueError, TypeError, AttributeError):
        offset = 0
    batch = [domains[(offset + i) % len(domains)] for i in range(min(PER_RUN, len(domains)))]
    try:
        ROT.write_text(json.dumps({'offset': (offset + len(batch)) % len(domains)}), encoding='utf-8')
    except OSError:
        pass
    debug = bool(os.environ.get('EXPOSURE_DEBUG'))
    try:
        seen = json.loads(SEEN.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        seen = {}
    found = 0
    checked_hosts = 0
    for domain in batch:
        result = takeover_scan.scan(domain, limit=HOSTS_PER_DOMAIN)
        if debug:
            print(f'[debug] {domain}: hosts={result["checked"]} candidates={len(result["candidates"])}')
        for cand in result['candidates']:
            # Unverified candidates were silently dropped, so a fingerprinted CNAME pointing at a
            # 404 was invisible. Report them as SUSPECT: a human can settle it in one request, and a
            # dropped lead is worse than a noisy one.
            key = f'{cand.get("host")}->{cand.get("cname")}'
            if key in seen:
                continue
            seen[key] = {'service': cand.get('service'), 'status': cand.get('status')}
            tag = 'SUSPECT' if cand.get('unverified') else 'TAKEOVER CANDIDATE'
            if not cand.get('unverified'):
                found += 1
            print(f'{tag} {cand.get("host")} -> {cand.get("cname")} ({cand.get("service")}, '
                  f'HTTP {cand.get("status")}) {cand.get("evidence","")[:80]}')
        # Same pass, same budget: CORS and OAuth-redirect checks on the apex and a couple of hosts.
        hosts = [domain] + [h for h in (takeover_scan.subdomains(domain, limit=3) or []) if h != domain]
        for host in hosts[:4]:
            try:
                for hit in exposure_checks.scan_host(host):
                    checked_hosts += 1
                    if hit.get('unverified'):
                        continue
                    found += 1
                    print(f'CANDIDATE {hit["kind"]} {hit["url"]} (HTTP {hit["status"]}) '
                          f'{hit.get("note","")[:80]}')
            except Exception:  # noqa: BLE001 - one host must not stop the pass
                continue
    try:
        SEEN.write_text(json.dumps(seen, indent=1), encoding='utf-8')
    except OSError:
        pass
    if debug:
        print(f'[debug] domains in scope={len(domains)} batch={batch} rotation_next={(offset + len(batch)) % len(domains)}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
